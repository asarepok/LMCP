#include "LMCP.h"

#include <cstring>

namespace lmcp {

Node::Node(std::uint16_t nodeId, std::uint16_t networkId, bool relayEnabled,
           std::uint8_t initialHopLimit,
           RouteEntry* routeStorage, std::size_t routeCapacity,
           DuplicateRecord* duplicateStorage, std::size_t duplicateCapacity,
           std::uint32_t duplicateRetention, std::uint32_t retainedSequence,
           SaveSequence saveSequence, void* storageContext,
           Session* session, VerifyControl verifyControl, void* verifyContext)
    : nodeId_(nodeId), networkId_(networkId), relayEnabled_(relayEnabled),
      initialHopLimit_(initialHopLimit),
      routes_(routeStorage, routeCapacity),
      duplicates_(duplicateStorage, duplicateCapacity, duplicateRetention),
      sequence_(retainedSequence), saveSequence_(saveSequence), storageContext_(storageContext),
      ids_(), session_(session),
      verifyControl_(verifyControl), verifyContext_(verifyContext),
      pendingBytes_{}, pending_(pendingBytes_, sizeof(pendingBytes_)),
      pendingHeader_{}, hasPending_(false) {}

bool Node::start(std::uint32_t now, std::uint32_t packetIdReuseWait) {
    return initialHopLimit_ != 0 && ids_.start(now, packetIdReuseWait);
}

RoutingTable& Node::routes() { return routes_; }

std::uint32_t Node::destinationSequence() const { return sequence_.value(); }

bool Node::requestRoute(std::uint16_t destinationId, std::uint8_t hopLimit,
                        std::uint32_t now, OutgoingPacket& output) {
    output.size = 0;
    if (!makeRouteRequest(nodeId_, networkId_, destinationId, hopLimit,
                          sequence_, ids_, now, output.bytes, sizeof(output.bytes), output.size)) return false;
    if (saveSequence_ == nullptr || !saveSequence_(storageContext_, sequence_.value())) {
        output.size = 0;
        return false;
    }
    PacketHeader header{};
    if (!readHeader(output.bytes, output.size, header)) return false;
    duplicates_.remember(header, now);
    return true;
}

ReceiveOutcome Node::receive(const std::uint8_t* packet, std::size_t packetSize,
                             std::uint32_t now, bool alreadyForwarding,
                             OutgoingPacket (&output)[2],
                             std::uint8_t* plaintext, std::size_t plaintextCapacity) {
    output[0].size = output[1].size = 0;
    ReceiveOutcome outcome{ProcessResult::InvalidPacket, 0, false, 0, false};
    PacketHeader header{};
    std::size_t bodySize = 0;
    outcome.check = processReceivedPacket(packet, packetSize, networkId_, nodeId_, now,
        duplicates_, session_, verifyControl_, verifyContext_, header,
        plaintext, plaintextCapacity, bodySize);
    if (outcome.check != ProcessResult::Accepted && outcome.check != ProcessResult::Repeated)
        return outcome;

    const auto type = static_cast<MessageType>(header.messageType);
    if (type == MessageType::HACK) {
        if (hasPending_ && matchesHopAck(pendingHeader_, pendingHeader_.nextHopId,
            header, packet + HEADER_SIZE, packetSize - HEADER_SIZE)) {
            pending_.clear();
            hasPending_ = false;
            outcome.hopAcknowledged = true;
        }
        return outcome;
    }

    if (type == MessageType::RREQ) {
        if (outcome.check == ProcessResult::Repeated) return outcome;
        Rreq request{};
        if (!readRreq(packet + HEADER_SIZE, packetSize - HEADER_SIZE, request)) return outcome;
        const auto action = handleRouteRequest(header, request, nodeId_, relayEnabled_,
            routes_, sequence_, ids_, now, initialHopLimit_, output[0].bytes,
            sizeof(output[0].bytes), output[0].size);
        if (action == RouteMessageAction::Reply &&
            (saveSequence_ == nullptr || !saveSequence_(storageContext_, sequence_.value()))) {
            output[0].size = 0;
            return outcome;
        }
        if (action == RouteMessageAction::Forward || action == RouteMessageAction::Reply)
            outcome.outgoingCount = 1;
        return outcome;
    }

    if (type == MessageType::RREP) {
        if (outcome.check == ProcessResult::Repeated) {
            if (header.destinationId != nodeId_ &&
                (header.hopLimit <= 1 || routes_.select(header.destinationId) == nullptr)) return outcome;
            if (makeHopAck(header, nodeId_, networkId_, ids_, now,
                output[0].bytes, sizeof(output[0].bytes), output[0].size))
                outcome.outgoingCount = 1;
            return outcome;
        }
        Rrep reply{};
        if (!readRrep(packet + HEADER_SIZE, packetSize - HEADER_SIZE, reply)) return outcome;
        const auto action = handleRouteReply(header, reply, nodeId_, routes_,
            output[1].bytes, sizeof(output[1].bytes), output[1].size);
        if (action == RouteMessageAction::Dropped) return outcome;
        if (!makeHopAck(header, nodeId_, networkId_, ids_, now,
            output[0].bytes, sizeof(output[0].bytes), output[0].size)) {
            output[1].size = 0;
            return outcome;
        }
        outcome.outgoingCount = action == RouteMessageAction::Forward ? 2 : 1;
        return outcome;
    }

    const PacketActions actions = packetActions(outcome.check, header, nodeId_,
        plaintext, bodySize, alreadyForwarding);
    const bool local = header.destinationId == nodeId_;
    const bool broadcast = header.destinationId == 0xffff;
    if (local && (type == MessageType::DATA || type == MessageType::DATAI)) {
        outcome.deliverData = actions.process;
        outcome.dataSize = actions.process && bodySize != 0 ? bodySize - 1 : 0;
        if (actions.sendHack && makeHopAck(header, nodeId_, networkId_, ids_, now,
            output[0].bytes, sizeof(output[0].bytes), output[0].size)) outcome.outgoingCount = 1;
        if (actions.sendAck && session_ != nullptr) {
            const RouteEntry* back = routes_.select(header.sourceId);
            if (back != nullptr && makeDeliveryAck(header, nodeId_, back->nextHopId,
                initialHopLimit_, ids_, now, *session_, output[outcome.outgoingCount].bytes,
                sizeof(output[0].bytes), output[outcome.outgoingCount].size)) ++outcome.outgoingCount;
        }
        return outcome;
    }

    if (broadcast) {
        if (actions.forward && header.hopLimit > 1) {
            std::memcpy(output[0].bytes, packet, packetSize);
            PacketHeader forwarded = header;
            forwarded.currentSenderId = nodeId_;
            --forwarded.hopLimit;
            if (writeHeader(forwarded, output[0].bytes, packetSize)) {
                output[0].size = packetSize;
                outcome.outgoingCount = 1;
            }
        }
        return outcome;
    }

    if (!local) {
        const RouteEntry* route = routes_.select(header.destinationId);
        if (route == nullptr || (type == MessageType::DATA || type == MessageType::DATAI) && !relayEnabled_)
            return outcome;
        if (actions.forward && forwardUnicast(packet, packetSize, header, nodeId_, relayEnabled_,
            routes_, output[1].bytes, sizeof(output[1].bytes))) {
            output[1].size = packetSize;
        }
        if (actions.sendHack && header.hopLimit > 1 &&
            makeHopAck(header, nodeId_, networkId_, ids_, now,
                output[0].bytes, sizeof(output[0].bytes), output[0].size)) {
            outcome.outgoingCount = 1;
            if (output[1].size != 0) outcome.outgoingCount = 2;
        } else if (output[1].size != 0) {
            std::memcpy(output[0].bytes, output[1].bytes, output[1].size);
            output[0].size = output[1].size;
            output[1].size = 0;
            outcome.outgoingCount = 1;
        }
        return outcome;
    }

    if (actions.sendHack && makeHopAck(header, nodeId_, networkId_, ids_, now,
        output[0].bytes, sizeof(output[0].bytes), output[0].size)) outcome.outgoingCount = 1;
    return outcome;
}

bool Node::rememberSent(const OutgoingPacket& packet) {
    if (hasPending_ || packet.size > MAX_PACKET_SIZE) return false;
    PacketHeader header{};
    if (!readHeader(packet.bytes, packet.size, header) ||
        header.currentSenderId != nodeId_ || header.destinationId == 0xffff) return false;
    const auto type = static_cast<MessageType>(header.messageType);
    if (type != MessageType::DATA && type != MessageType::RREP &&
        type != MessageType::PING && type != MessageType::PONG) return false;
    if (!pending_.store(packet.bytes, packet.size)) return false;
    pendingHeader_ = header;
    hasPending_ = true;
    return true;
}

bool Node::retryPending(OutgoingPacket& output) const {
    return pending_.copy(output.bytes, sizeof(output.bytes), output.size);
}

RouteFailure Node::failPending() {
    if (!hasPending_) return RouteFailure::None;
    const RouteFailure failure = routes_.failSelected(pendingHeader_.destinationId,
                                                       pendingHeader_.nextHopId);
    pending_.clear();
    hasPending_ = false;
    return failure;
}

} // namespace lmcp
