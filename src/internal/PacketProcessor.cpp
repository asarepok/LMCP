#include "PacketProcessor.h"
#include "Messages.h"

#include <limits>
#include <cstring>

namespace LMCP {

namespace {
bool validDataBody(const std::uint8_t* body, std::size_t size) {
    Data data{};
    return readData(body, size, data);
}
}

DuplicateCache::DuplicateCache(DuplicateRecord* records, std::size_t capacity, std::uint32_t retention)
    : records_(records), capacity_(records == nullptr ? 0 : capacity), retention_(retention) {
    clear();
}

void DuplicateCache::clear() {
    for (std::size_t i = 0; i < capacity_; ++i) records_[i] = {0, 0, 0, false};
}

void DuplicateCache::expire(std::uint32_t currentTime) {
    for (std::size_t i = 0; i < capacity_; ++i) {
        if (records_[i].valid && static_cast<std::uint32_t>(currentTime - records_[i].seenAt) >= retention_)
            records_[i].valid = false;
    }
}

bool DuplicateCache::contains(const PacketHeader& header, std::uint32_t currentTime) {
    expire(currentTime);
    for (std::size_t i = 0; i < capacity_; ++i) {
        if (records_[i].valid && records_[i].sourceId == header.sourceId &&
            records_[i].packetId == header.packetId) return true;
    }
    return false;
}

void DuplicateCache::remember(const PacketHeader& header, std::uint32_t currentTime) {
    if (capacity_ == 0) return;
    expire(currentTime);
    for (std::size_t i = 0; i < capacity_; ++i) {
        if (!records_[i].valid) {
            records_[i] = {header.sourceId, header.packetId, currentTime, true};
            return;
        }
    }
    std::size_t oldest = 0;
    for (std::size_t i = 1; i < capacity_; ++i) {
        if (static_cast<std::uint32_t>(currentTime - records_[i].seenAt) >
            static_cast<std::uint32_t>(currentTime - records_[oldest].seenAt)) oldest = i;
    }
    records_[oldest] = {header.sourceId, header.packetId, currentTime, true};
}

PacketIdAllocator::PacketIdAllocator(std::uint16_t first)
    : next_(first), reusableAt_(0), reuseWait_(0), started_(false), waiting_(false),
      reservedEnd_(0), save_(nullptr), saveContext_(nullptr), saveFailed_(false) {}

void PacketIdAllocator::reset() {
    next_ = 0;
    reusableAt_ = 0;
    reuseWait_ = 0;
    started_ = false;
    waiting_ = false;
    reservedEnd_ = 0;
    save_ = nullptr;
    saveContext_ = nullptr;
    saveFailed_ = false;
}

bool PacketIdAllocator::resume(std::uint32_t currentTime, std::uint32_t reuseWait,
                               std::uint16_t resumeAt, SavePacketPosition save, void* context) {
    if (save == nullptr || !start(currentTime, reuseWait)) return false;
    waiting_ = false;
    next_ = resumeAt;
    // Nothing is reserved yet: the first allocation saves a new position.
    reservedEnd_ = resumeAt;
    save_ = save;
    saveContext_ = context;
    return true;
}

bool PacketIdAllocator::saveFailed() const { return saveFailed_; }

bool PacketIdAllocator::start(std::uint32_t currentTime, std::uint32_t reuseWait) {
    if (reuseWait > static_cast<std::uint32_t>(std::numeric_limits<std::int32_t>::max())) return false;
    reuseWait_ = reuseWait;
    reusableAt_ = currentTime + reuseWait;
    started_ = true;
    waiting_ = reuseWait != 0;
    return true;
}

bool PacketIdAllocator::allocate(std::uint32_t currentTime, std::uint16_t& packetId) {
    if (!started_) return false;
    if (waiting_) {
        if (static_cast<std::int32_t>(currentTime - reusableAt_) < 0) return false;
        waiting_ = false;
    }
    saveFailed_ = false;
    if (save_ != nullptr && next_ == reservedEnd_) {
        const std::uint16_t end = static_cast<std::uint16_t>(next_ + PACKET_ID_BLOCK);
        if (!save_(saveContext_, end)) {
            saveFailed_ = true;
            return false;
        }
        reservedEnd_ = end;
    }
    packetId = next_++;
    if (next_ == 0 && reuseWait_ != 0) {
        reusableAt_ = currentTime + reuseWait_;
        waiting_ = true;
    }
    return true;
}

ReceiveCheckResult checkReceivedPacket(const std::uint8_t* packet, std::size_t packetSize,
                                       std::uint16_t networkId, std::uint16_t nodeId,
                                       PacketHeader& header) {
    if (checkPacketFormat(packet, packetSize, networkId, header) != PacketFormatResult::Ok) {
        return ReceiveCheckResult::InvalidPacket;
    }
    if ((header.destinationId == 0xffff && header.nextHopId != 0xffff) ||
        (header.destinationId != 0xffff && header.nextHopId != nodeId)) {
        return ReceiveCheckResult::WrongNextHop;
    }
    return ReceiveCheckResult::Accepted;
}

ProcessResult processReceivedPacket(const std::uint8_t* packet, std::size_t packetSize,
                                    std::uint16_t networkId, std::uint16_t nodeId,
                                    std::uint32_t currentTime, DuplicateCache& duplicates,
                                    Session* session, VerifyControl verifyControl, void* context,
                                    PacketHeader& header, std::uint8_t* body,
                                    std::size_t bodyCapacity, std::size_t& bodySize) {
    PacketHeader checked{};
    const auto format = checkReceivedPacket(packet, packetSize, networkId, nodeId, checked);
    if (format == ReceiveCheckResult::InvalidPacket) return ProcessResult::InvalidPacket;
    if (format == ReceiveCheckResult::WrongNextHop) return ProcessResult::WrongNextHop;

    const auto type = static_cast<MessageType>(checked.messageType);
    const bool broadcastType = type == MessageType::RREQ || type == MessageType::MODI ||
        type == MessageType::SRC;
    if (checked.destinationId == 0xffff && !broadcastType) return ProcessResult::InvalidPacket;
    const bool local = checked.destinationId == nodeId;
    const bool encrypted = type == MessageType::DATA || type == MessageType::DATAI ||
        type == MessageType::ACK || type == MessageType::PING || type == MessageType::PONG;
    const bool signedControl = type == MessageType::AUTHA || type == MessageType::AUTHREP ||
        type == MessageType::AUTHO || type == MessageType::MODI || type == MessageType::SRC;

    std::size_t plainSize = 0;
    std::uint32_t counter = 0;
    bool counterRepeated = false;
    if (encrypted && local) {
        if (session == nullptr || !session->isActive()) return ProcessResult::MissingSession;
        if (!session->matchesPeer(networkId, nodeId, checked.sourceId))
            return ProcessResult::SecurityFailed;
        const auto validate = (type == MessageType::DATA || type == MessageType::DATAI) ? validDataBody : nullptr;
        const auto result = session->decrypt(packet, packetSize, body, bodyCapacity, plainSize, counter, validate);
        if (result == ProtectedPacketResult::TooOld) return ProcessResult::TooOld;
        if (result != ProtectedPacketResult::Accepted && result != ProtectedPacketResult::Repeated)
            return ProcessResult::SecurityFailed;
        counterRepeated = result == ProtectedPacketResult::Repeated;
    } else if (signedControl && (local || broadcastType)) {
        if (verifyControl == nullptr || !verifyControl(context, checked, packet, packetSize))
            return ProcessResult::SecurityFailed;
    }

    const bool repeated = counterRepeated || duplicates.contains(checked, currentTime);
    if (!repeated) duplicates.remember(checked, currentTime);
    header = checked;
    bodySize = encrypted && local ? plainSize : 0;
    return repeated ? ProcessResult::Repeated : ProcessResult::Accepted;
}

PacketActions packetActions(ProcessResult result, const PacketHeader& header,
                            std::uint16_t nodeId, const std::uint8_t* body,
                            std::size_t bodySize, bool alreadyForwarding) {
    PacketActions actions{};
    if (result != ProcessResult::Accepted && result != ProcessResult::Repeated) return actions;
    const bool repeated = result == ProcessResult::Repeated;
    const bool local = header.destinationId == nodeId;
    const bool transit = !local && header.destinationId != 0xffff;
    const auto type = static_cast<MessageType>(header.messageType);
    const bool data = type == MessageType::DATA || type == MessageType::DATAI;
    const bool hack = type == MessageType::DATA || type == MessageType::RREP ||
        type == MessageType::PING || type == MessageType::PONG;
    actions.sendHack = hack;
    if (data && local) {
        Data decoded{};
        if (body == nullptr || !readData(body, bodySize, decoded)) return {};
        actions.process = !repeated;
        actions.sendAck = decoded.acknowledgementRequested;
        return actions;
    }
    if (transit && data) {
        actions.forward = !alreadyForwarding;
        return actions;
    }
    if (repeated) {
        actions.process = local && type == MessageType::AUTHO;
        actions.forward = transit && type == MessageType::AUTHO;
        return actions;
    }
    actions.process = local || header.destinationId == 0xffff || (transit && type == MessageType::RREP);
    actions.forward = transit || header.destinationId == 0xffff;
    return actions;
}

bool makeHopAck(const PacketHeader& received, std::uint16_t ownId,
                std::uint16_t networkId, PacketIdAllocator& ids, std::uint32_t now,
                std::uint8_t* output, std::size_t capacity, std::size_t& outputSize) {
    constexpr std::size_t length = HEADER_SIZE + HACK_BODY_SIZE;
    if (output == nullptr || capacity < length || received.networkId != networkId ||
        received.destinationId == 0xffff || received.nextHopId != ownId ||
        received.currentSenderId == 0xffff || received.currentSenderId == ownId) return false;
    const auto type = static_cast<MessageType>(received.messageType);
    if (type != MessageType::DATA && type != MessageType::RREP &&
        type != MessageType::PING && type != MessageType::PONG) return false;
    std::uint16_t id;
    if (!ids.allocate(now, id)) return false;
    PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(MessageType::HACK);
    header.networkId = networkId;
    header.sourceId = ownId;
    header.destinationId = received.currentSenderId;
    header.nextHopId = received.currentSenderId;
    header.currentSenderId = ownId;
    header.hopLimit = 1;
    header.packetId = id;
    const Hack body{received.sourceId, received.packetId};
    std::uint8_t encoded[length]{};
    if (!writeHeader(header, encoded, length) || !writeHack(body, encoded + HEADER_SIZE, HACK_BODY_SIZE)) return false;
    std::memcpy(output, encoded, length);
    outputSize = length;
    return true;
}

bool makeDeliveryAck(const PacketHeader& received, std::uint16_t ownId,
                     std::uint16_t nextHop, std::uint8_t hopLimit,
                     PacketIdAllocator& ids, std::uint32_t now, Session& session,
                     std::uint8_t* output, std::size_t capacity, std::size_t& outputSize) {
    constexpr std::size_t length = HEADER_SIZE + ACK_BODY_SIZE + ENCRYPTION_COUNTER_SIZE + AUTHENTICATION_TAG_SIZE;
    if (output == nullptr || capacity < length ||
        !session.matchesPeer(received.networkId, ownId, received.sourceId) ||
        received.destinationId != ownId || received.sourceId == ownId ||
        nextHop == 0xffff || hopLimit == 0 ||
        (received.messageType != static_cast<std::uint8_t>(MessageType::DATA) &&
         received.messageType != static_cast<std::uint8_t>(MessageType::DATAI))) return false;
    std::uint16_t id;
    if (!ids.allocate(now, id)) return false;
    PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(MessageType::ACK);
    header.networkId = received.networkId;
    header.sourceId = ownId;
    header.destinationId = received.sourceId;
    header.nextHopId = nextHop;
    header.currentSenderId = ownId;
    header.hopLimit = hopLimit;
    header.packetId = id;
    std::uint8_t encoded[length]{}, body[ACK_BODY_SIZE]{};
    if (!writeHeader(header, encoded, length) || !writeAck({received.packetId}, body, sizeof(body))) return false;
    std::size_t size = 0;
    if (!session.encrypt(body, sizeof(body), encoded, sizeof(encoded), size)) return false;
    std::memcpy(output, encoded, size);
    outputSize = size;
    return true;
}

bool matchesHopAck(const PacketHeader& sent, std::uint16_t expectedNextHop,
                    const PacketHeader& reply, const std::uint8_t* body, std::size_t size) {
    Hack ack{};
    return reply.messageType == static_cast<std::uint8_t>(MessageType::HACK) &&
        reply.networkId == sent.networkId && reply.sourceId == expectedNextHop &&
        reply.currentSenderId == expectedNextHop && reply.destinationId == sent.currentSenderId &&
        reply.nextHopId == sent.currentSenderId && reply.hopLimit == 1 &&
        size == HACK_BODY_SIZE && readHack(body, size, ack) &&
        ack.originalSourceId == sent.sourceId && ack.originalPacketId == sent.packetId;
}

bool matchesForwardedPacket(const std::uint8_t* sent, std::size_t sentSize,
                            const PacketHeader& sentHeader,
                            const std::uint8_t* received, std::size_t receivedSize,
                            const PacketHeader& receivedHeader) {
    if (sent == nullptr || received == nullptr || sentSize != receivedSize ||
        sentSize < HEADER_SIZE || sentHeader.hopLimit == 0 ||
        receivedHeader.nextHopId == 0xffff || receivedHeader.nextHopId == sentHeader.currentSenderId ||
        receivedHeader.messageType != sentHeader.messageType ||
        receivedHeader.networkId != sentHeader.networkId ||
        receivedHeader.sourceId != sentHeader.sourceId ||
        receivedHeader.destinationId != sentHeader.destinationId ||
        receivedHeader.packetId != sentHeader.packetId ||
        receivedHeader.currentSenderId != sentHeader.nextHopId ||
        receivedHeader.hopLimit != sentHeader.hopLimit - 1) return false;
    const auto type = static_cast<MessageType>(sentHeader.messageType);
    if (type == MessageType::RREP) {
        // The relay adds one to the hop count; the sequence number is unchanged. See §5.2.2.
        Rrep before{}, after{};
        return readRrep(sent + HEADER_SIZE, sentSize - HEADER_SIZE, before) &&
            readRrep(received + HEADER_SIZE, receivedSize - HEADER_SIZE, after) &&
            before.hopCount != 0xff &&
            after.destinationSequenceNumber == before.destinationSequenceNumber &&
            after.hopCount == before.hopCount + 1;
    }
    if (type != MessageType::DATA && type != MessageType::PING && type != MessageType::PONG)
        return false;
    return std::memcmp(sent + HEADER_SIZE, received + HEADER_SIZE, sentSize - HEADER_SIZE) == 0;
}

bool matchesDeliveryAck(const PacketHeader& sent, const PacketHeader& reply,
                         const std::uint8_t* body, std::size_t size) {
    Ack ack{};
    return reply.messageType == static_cast<std::uint8_t>(MessageType::ACK) &&
        reply.networkId == sent.networkId && reply.sourceId == sent.destinationId &&
        reply.destinationId == sent.sourceId && size == ACK_BODY_SIZE &&
        readAck(body, size, ack) && ack.originalPacketId == sent.packetId;
}

PendingPacket::PendingPacket(std::uint8_t* storage, std::size_t capacity)
    : storage_(storage), capacity_(storage == nullptr ? 0 : capacity), size_(0) {}

bool PendingPacket::store(const std::uint8_t* packet, std::size_t size) {
    if (packet == nullptr || size < HEADER_SIZE || size > MAX_PACKET_SIZE || size > capacity_) return false;
    std::memmove(storage_, packet, size);
    size_ = size;
    return true;
}

bool PendingPacket::copy(std::uint8_t* output, std::size_t capacity, std::size_t& size) const {
    if (size_ == 0 || output == nullptr || capacity < size_) return false;
    std::memmove(output, storage_, size_);
    size = size_;
    return true;
}

void PendingPacket::clear() { size_ = 0; }

} // namespace LMCP
