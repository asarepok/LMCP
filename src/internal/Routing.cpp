#include "Routing.h"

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
