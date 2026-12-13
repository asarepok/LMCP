#include "Routing.h"
#include "ByteOrder.h"
#include "monocypher/monocypher-ed25519.h"

#include <cstring>
#include <limits>

namespace lmcp {

RoutingTable::RoutingTable(RouteEntry* entries, std::size_t capacity)
    : entries_(entries), capacity_(entries == nullptr ? 0 : capacity) { clear(); }

void RoutingTable::clear() {
    for (std::size_t i = 0; i < capacity_; ++i) entries_[i] = {};
}

RouteEntry* RoutingTable::findMutable(std::uint16_t destinationId, RouteType type) {
    for (std::size_t i = 0; i < capacity_; ++i)
        if (entries_[i].valid && entries_[i].destinationId == destinationId && entries_[i].type == type)
            return entries_ + i;
    return nullptr;
}

const RouteEntry* RoutingTable::find(std::uint16_t destinationId, RouteType type) const {
    for (std::size_t i = 0; i < capacity_; ++i)
        if (entries_[i].valid && entries_[i].destinationId == destinationId && entries_[i].type == type)
            return entries_ + i;
    return nullptr;
}

const RouteEntry* RoutingTable::select(std::uint16_t destinationId) const {
    const RouteEntry* fixed = find(destinationId, RouteType::Static);
    return fixed == nullptr ? find(destinationId, RouteType::Dynamic) : fixed;
}

RouteEntry* RoutingTable::freeEntry() {
    for (std::size_t i = 0; i < capacity_; ++i)
        if (!entries_[i].valid) return entries_ + i;
    return nullptr;
}

bool RoutingTable::acceptDynamic(std::uint16_t destinationId, std::uint16_t nextHopId,
                                 std::uint8_t hopCount, std::uint32_t sequenceNumber) {
    if (destinationId == 0xffff || nextHopId == 0xffff || hopCount == 0) return false;
    RouteEntry* entry = findMutable(destinationId, RouteType::Dynamic);
    if (entry != nullptr && (sequenceNumber < entry->destinationSequenceNumber ||
        (sequenceNumber == entry->destinationSequenceNumber && hopCount >= entry->hopCount))) return false;
    if (entry == nullptr) entry = freeEntry();
    if (entry == nullptr) return false;
    *entry = {destinationId, nextHopId, hopCount, sequenceNumber, RouteType::Dynamic, true};
    return true;
}

bool RoutingTable::installStatic(std::uint16_t destinationId, std::uint16_t nextHopId,
                                 std::uint8_t hopCount) {
    if (destinationId == 0xffff || nextHopId == 0xffff || hopCount == 0) return false;
    RouteEntry* entry = findMutable(destinationId, RouteType::Static);
    if (entry == nullptr) entry = freeEntry();
    if (entry == nullptr) return false;
    *entry = {destinationId, nextHopId, hopCount, 0, RouteType::Static, true};
    return true;
}

bool RoutingTable::canInstallStatic(std::uint16_t destinationId) const {
    if (destinationId == 0xffff) return false;
    if (find(destinationId, RouteType::Static) != nullptr) return true;
    for (std::size_t i = 0; i < capacity_; ++i)
        if (!entries_[i].valid) return true;
    return false;
}

bool RoutingTable::canInstallStaticPair(std::uint16_t firstDestination,
                                        std::uint16_t lastDestination) const {
    if (firstDestination == 0xffff || lastDestination == 0xffff ||
        firstDestination == lastDestination) return false;
    std::size_t freeCount = 0;
    for (std::size_t i = 0; i < capacity_; ++i)
        if (!entries_[i].valid) ++freeCount;
    const std::size_t needed =
        (find(firstDestination, RouteType::Static) == nullptr ? 1 : 0) +
        (find(lastDestination, RouteType::Static) == nullptr ? 1 : 0);
    return freeCount >= needed;
}

bool RoutingTable::installStaticPair(std::uint16_t firstDestination,
                                     std::uint16_t firstNextHop, std::uint8_t firstHopCount,
                                     std::uint16_t lastDestination,
                                     std::uint16_t lastNextHop, std::uint8_t lastHopCount) {
    if (!canInstallStaticPair(firstDestination, lastDestination) ||
        firstNextHop == 0xffff || lastNextHop == 0xffff ||
        firstHopCount == 0 || lastHopCount == 0) return false;
    RouteEntry* first = findMutable(firstDestination, RouteType::Static);
    RouteEntry* last = findMutable(lastDestination, RouteType::Static);
    for (std::size_t i = 0; i < capacity_; ++i) {
        if (entries_[i].valid) continue;
        if (first == nullptr) first = &entries_[i];
        else if (last == nullptr && &entries_[i] != first) last = &entries_[i];
    }
    if (first == nullptr || last == nullptr) return false;
    *first = {firstDestination, firstNextHop, firstHopCount, 0, RouteType::Static, true};
    *last = {lastDestination, lastNextHop, lastHopCount, 0, RouteType::Static, true};
    return true;
}

StaticRouteState::StaticRouteState(StaticCounterRecord* records, std::size_t capacity,
                                   std::uint32_t ownCounter, SaveStaticCounter save, void* context)
    : records_(records), capacity_(records == nullptr ? 0 : capacity), ownCounter_(ownCounter),
      save_(save), context_(context) {}

bool StaticRouteState::advanceOwn(std::uint16_t administratorId, std::uint32_t& counter) {
    if (save_ == nullptr || ownCounter_ == std::numeric_limits<std::uint32_t>::max()) return false;
    const auto next = ownCounter_ + 1;
    if (!save_(context_, administratorId, 0, 0, next)) return false;
    ownCounter_ = next;
    counter = next;
    return true;
}

StaticCounterResult StaticRouteState::accept(std::uint16_t administratorId, std::uint16_t sourceId,
                                             std::uint16_t destinationId, std::uint32_t counter) {
    if (counter == 0 || save_ == nullptr) return StaticCounterResult::StorageFailed;
    if (sourceId > destinationId) {
        const auto first = sourceId;
        sourceId = destinationId;
        destinationId = first;
    }
    StaticCounterRecord* entry = nullptr;
    StaticCounterRecord* free = nullptr;
    for (std::size_t i = 0; i < capacity_; ++i) {
        auto& record = records_[i];
        if (record.valid && record.administratorId == administratorId &&
            record.sourceId == sourceId && record.destinationId == destinationId) {
            entry = &record;
            break;
        }
        if (!record.valid && free == nullptr) free = &record;
    }
    if (entry != nullptr && counter <= entry->counter) return StaticCounterResult::Old;
    if (entry == nullptr) entry = free;
    if (entry == nullptr) return StaticCounterResult::Full;
    if (!save_(context_, administratorId, sourceId, destinationId, counter))
        return StaticCounterResult::StorageFailed;
    *entry = {administratorId, sourceId, destinationId, counter, true};
    return StaticCounterResult::New;
}

std::uint32_t StaticRouteState::ownCounter() const { return ownCounter_; }

namespace {
constexpr std::size_t maxSrcSignedSize = 10 + SRC_FIXED_BODY_SIZE - SIGNATURE_SIZE +
                                         2 * MAX_STATIC_ROUTE_NODES;

bool srcSignedBytes(const std::uint8_t* packet, std::size_t size,
                    std::uint8_t (&signedBytes)[maxSrcSignedSize], std::size_t& signedSize) {
    if (packet == nullptr || size < HEADER_SIZE + srcBodySize(2) || size > MAX_PACKET_SIZE) return false;
    PacketHeader header{};
    Src body{};
    if (!readHeader(packet, size, header) ||
        header.version != PROTOCOL_VERSION ||
        header.messageType != static_cast<std::uint8_t>(MessageType::SRC) ||
        header.destinationId != 0xffff || header.nextHopId != 0xffff ||
        !readSrc(packet + HEADER_SIZE, size - HEADER_SIZE, body)) return false;
    signedBytes[0] = header.version;
    signedBytes[1] = header.messageType;
    detail::writeUint16(signedBytes + 2, header.networkId);
    detail::writeUint16(signedBytes + 4, header.sourceId);
    detail::writeUint16(signedBytes + 6, header.destinationId);
    detail::writeUint16(signedBytes + 8, header.packetId);
    signedSize = 10 + size - HEADER_SIZE - SIGNATURE_SIZE;
    std::memcpy(signedBytes + 10, packet + HEADER_SIZE, size - HEADER_SIZE - SIGNATURE_SIZE);
    return true;
}

bool validSrcPath(const Src& body) {
    if (body.configurationCounter == 0 || srcBodySize(body.nodeCount) == 0) return false;
    for (std::size_t i = 0; i < body.nodeCount; ++i) {
        if (body.nodeIds[i] == 0xffff) return false;
        for (std::size_t j = 0; j < i; ++j)
            if (body.nodeIds[i] == body.nodeIds[j]) return false;
    }
    return true;
}
} // namespace

bool signSrcPacket(std::uint8_t* packet, std::size_t size,
                   const std::uint8_t (&privateKey)[SIGNING_PRIVATE_KEY_SIZE]) {
    std::uint8_t signedBytes[maxSrcSignedSize]{};
    std::size_t signedSize = 0;
    if (!srcSignedBytes(packet, size, signedBytes, signedSize)) return false;
    crypto_ed25519_sign(packet + size - SIGNATURE_SIZE, privateKey, signedBytes, signedSize);
    return true;
}

bool verifySrcPacket(const std::uint8_t* packet, std::size_t size,
                     std::uint16_t networkId, const std::uint8_t* rootPublicKey,
                     IdentityStore& identities, Src& body) {
    if (rootPublicKey == nullptr) return false;
    PacketHeader header{};
    if (checkPacketFormat(packet, size, networkId, header) != PacketFormatResult::Ok ||
        header.messageType != static_cast<std::uint8_t>(MessageType::SRC)) return false;
    Src parsed{};
    if (!readSrc(packet + HEADER_SIZE, size - HEADER_SIZE, parsed) || !validSrcPath(parsed) ||
        parsed.administrator.nodeId != header.sourceId ||
        (parsed.administrator.roles & ROLE_ADMINISTRATOR) == 0 ||
        !verifyPeerIdentity(parsed.administrator, rootPublicKey, networkId, header.sourceId)) return false;
    const auto known = identities.find(header.sourceId);
    if (known != nullptr && (parsed.administrator.recordVersion < known->recordVersion ||
        (parsed.administrator.recordVersion == known->recordVersion &&
         parsed.administrator.roles != known->roles))) return false;
    std::uint8_t signedBytes[maxSrcSignedSize]{};
    std::size_t signedSize = 0;
    if (!srcSignedBytes(packet, size, signedBytes, signedSize) ||
        crypto_ed25519_check(parsed.signature, parsed.administrator.publicSigningKey,
                             signedBytes, signedSize) != 0) return false;
    if (identities.accept(parsed.administrator, rootPublicKey, networkId, header.sourceId) !=
        IdentityResult::Accepted) return false;
    body = parsed;
    return true;
}

bool RoutingTable::remove(std::uint16_t destinationId, RouteType type) {
    RouteEntry* entry = findMutable(destinationId, type);
    if (entry == nullptr) return false;
    entry->valid = false;
    return true;
}

RouteFailure RoutingTable::failSelected(std::uint16_t destinationId,
                                        std::uint16_t failedNextHopId) {
    const RouteEntry* selected = select(destinationId);
    if (selected == nullptr || selected->nextHopId != failedNextHopId) return RouteFailure::None;
    const RouteType type = selected->type;
    if (!remove(destinationId, type)) return RouteFailure::None;
    return type == RouteType::Static ? RouteFailure::Static : RouteFailure::Dynamic;
}

DestinationSequence::DestinationSequence(std::uint32_t retained) : value_(retained) {}

bool DestinationSequence::advance(std::uint32_t& value) {
    if (value_ == std::numeric_limits<std::uint32_t>::max()) return false;
    value = ++value_;
    return true;
}

std::uint32_t DestinationSequence::value() const { return value_; }

bool makeRouteRequest(std::uint16_t ownId, std::uint16_t networkId,
                      std::uint16_t destinationId, std::uint8_t hopLimit,
                      DestinationSequence& sequence, PacketIdAllocator& ids,
                      std::uint32_t now, std::uint8_t* output,
                      std::size_t capacity, std::size_t& outputSize) {
    constexpr std::size_t length = HEADER_SIZE + RREQ_BODY_SIZE;
    if (output == nullptr || capacity < length || destinationId == ownId ||
        destinationId == 0xffff || hopLimit == 0 ||
        sequence.value() == std::numeric_limits<std::uint32_t>::max()) return false;
    std::uint16_t packetId;
    if (!ids.allocate(now, packetId)) return false;
    std::uint32_t sequenceNumber;
    if (!sequence.advance(sequenceNumber)) return false;
    PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(MessageType::RREQ);
    header.networkId = networkId;
    header.sourceId = ownId;
    header.destinationId = 0xffff;
    header.nextHopId = 0xffff;
    header.currentSenderId = ownId;
    header.hopLimit = hopLimit;
    header.packetId = packetId;
    const Rreq body{destinationId, sequenceNumber, 0};
    if (!writeHeader(header, output, length) || !writeRreq(body, output + HEADER_SIZE, RREQ_BODY_SIZE)) return false;
    outputSize = length;
    return true;
}

RouteMessageAction handleRouteRequest(const PacketHeader& received, const Rreq& body,
                                      std::uint16_t ownId, bool relayEnabled,
                                      RoutingTable& routes, DestinationSequence& sequence,
                                      PacketIdAllocator& ids, std::uint32_t now,
                                      std::uint8_t replyHopLimit, std::uint8_t* output,
                                      std::size_t capacity, std::size_t& outputSize) {
    if (received.messageType != static_cast<std::uint8_t>(MessageType::RREQ) ||
        received.destinationId != 0xffff || received.nextHopId != 0xffff ||
        received.sourceId == ownId || received.currentSenderId == ownId ||
        body.destinationId == 0xffff || body.hopCount == 0xff) return RouteMessageAction::Dropped;
    const std::uint8_t hops = static_cast<std::uint8_t>(body.hopCount + 1);
    routes.acceptDynamic(received.sourceId, received.currentSenderId,
                         hops, body.requesterSequenceNumber);
    const RouteEntry* back = routes.select(received.sourceId);
    if (back == nullptr) return RouteMessageAction::Dropped;

    if (body.destinationId == ownId) {
        constexpr std::size_t length = HEADER_SIZE + RREP_BODY_SIZE;
        if (output == nullptr || capacity < length || replyHopLimit == 0 ||
            sequence.value() == std::numeric_limits<std::uint32_t>::max()) return RouteMessageAction::Dropped;
        std::uint16_t packetId;
        if (!ids.allocate(now, packetId)) return RouteMessageAction::Dropped;
        std::uint32_t sequenceNumber;
        if (!sequence.advance(sequenceNumber)) return RouteMessageAction::Dropped;
        PacketHeader reply{};
        reply.messageType = static_cast<std::uint8_t>(MessageType::RREP);
        reply.networkId = received.networkId;
        reply.sourceId = ownId;
        reply.destinationId = received.sourceId;
        reply.nextHopId = back->nextHopId;
        reply.currentSenderId = ownId;
        reply.hopLimit = replyHopLimit;
        reply.packetId = packetId;
        const Rrep replyBody{sequenceNumber, 0};
        if (!writeHeader(reply, output, length) || !writeRrep(replyBody, output + HEADER_SIZE, RREP_BODY_SIZE))
            return RouteMessageAction::Dropped;
        outputSize = length;
        return RouteMessageAction::Reply;
    }
    if (!relayEnabled || received.hopLimit <= 1 || output == nullptr ||
        capacity < HEADER_SIZE + RREQ_BODY_SIZE) return RouteMessageAction::Accepted;
    PacketHeader forward = received;
    forward.currentSenderId = ownId;
    --forward.hopLimit;
    const Rreq forwardBody{body.destinationId, body.requesterSequenceNumber, hops};
    if (!writeHeader(forward, output, HEADER_SIZE + RREQ_BODY_SIZE) ||
        !writeRreq(forwardBody, output + HEADER_SIZE, RREQ_BODY_SIZE)) return RouteMessageAction::Dropped;
    outputSize = HEADER_SIZE + RREQ_BODY_SIZE;
    return RouteMessageAction::Forward;
}

RouteMessageAction handleRouteReply(const PacketHeader& received, const Rrep& body,
                                    std::uint16_t ownId, RoutingTable& routes,
                                    std::uint8_t* output, std::size_t capacity,
                                    std::size_t& outputSize) {
    if (received.messageType != static_cast<std::uint8_t>(MessageType::RREP) ||
        received.destinationId == 0xffff || received.nextHopId != ownId ||
        received.sourceId == ownId || received.currentSenderId == ownId ||
        body.hopCount == 0xff) return RouteMessageAction::Dropped;
    const bool local = received.destinationId == ownId;
    const std::uint8_t hops = static_cast<std::uint8_t>(body.hopCount + 1);
    routes.acceptDynamic(received.sourceId, received.currentSenderId,
                         hops, body.destinationSequenceNumber);
    if (routes.select(received.sourceId) == nullptr) return RouteMessageAction::Dropped;
    if (local) return RouteMessageAction::Accepted;
    const RouteEntry* back = routes.select(received.destinationId);
    if (back == nullptr || received.hopLimit <= 1 ||
        output == nullptr || capacity < HEADER_SIZE + RREP_BODY_SIZE)
        return RouteMessageAction::Dropped;
    PacketHeader forward = received;
    forward.nextHopId = back->nextHopId;
    forward.currentSenderId = ownId;
    --forward.hopLimit;
    const Rrep forwardBody{body.destinationSequenceNumber, hops};
    if (!writeHeader(forward, output, HEADER_SIZE + RREP_BODY_SIZE) ||
        !writeRrep(forwardBody, output + HEADER_SIZE, RREP_BODY_SIZE)) return RouteMessageAction::Dropped;
    outputSize = HEADER_SIZE + RREP_BODY_SIZE;
    return RouteMessageAction::Forward;
}

bool forwardUnicast(const std::uint8_t* received, std::size_t packetSize,
                    const PacketHeader& header, std::uint16_t ownId, bool relayEnabled,
                    const RoutingTable& routes, std::uint8_t* output,
                    std::size_t capacity) {
    const auto type = static_cast<MessageType>(header.messageType);
    if (((type == MessageType::DATA || type == MessageType::DATAI) && !relayEnabled) ||
        received == nullptr || output == nullptr ||
        packetSize < HEADER_SIZE || packetSize > MAX_PACKET_SIZE || capacity < packetSize ||
        header.destinationId == ownId || header.destinationId == 0xffff ||
        header.nextHopId != ownId || header.hopLimit <= 1) return false;
    const RouteEntry* route = routes.select(header.destinationId);
    if (route == nullptr) return false;
    std::memmove(output, received, packetSize);
    PacketHeader forward = header;
    forward.nextHopId = route->nextHopId;
    forward.currentSenderId = ownId;
    --forward.hopLimit;
    return writeHeader(forward, output, packetSize);
}

} // namespace lmcp
