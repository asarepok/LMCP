#pragma once

#include "internal/Routing.h"

namespace lmcp {

// Caller can keep these buffers outside the MCU stack. A received packet can
// produce a HACK and one forwarded packet. See architecture.md §5.3 and §6.
struct OutgoingPacket {
    std::uint8_t bytes[MAX_PACKET_SIZE];
    std::size_t size;
};

struct ReceiveOutcome {
    ProcessResult check;
    std::uint8_t outgoingCount;
    bool deliverData;
    std::size_t dataSize;
    bool hopAcknowledged;
};

// Return true only after the new value is stored for the next reboot.
// The caller loads the retained value before constructing Node. See §6.3.
using SaveSequence = bool (*)(void* context, std::uint32_t value);

// One node's packet and routing state. Route and duplicate arrays belong to
// the caller. The radio adapter sends packets returned by receive().
class Node {
public:
    Node(std::uint16_t nodeId, std::uint16_t networkId, bool relayEnabled,
         std::uint8_t initialHopLimit,
         RouteEntry* routeStorage, std::size_t routeCapacity,
         DuplicateRecord* duplicateStorage, std::size_t duplicateCapacity,
         std::uint32_t duplicateRetention, std::uint32_t retainedSequence,
         SaveSequence saveSequence, void* storageContext,
         Session* session = nullptr, VerifyControl verifyControl = nullptr,
         void* verifyContext = nullptr);
    Node(const Node&) = delete;
    Node& operator=(const Node&) = delete;

    bool start(std::uint32_t now, std::uint32_t packetIdReuseWait);
    RoutingTable& routes();
    std::uint32_t destinationSequence() const;

    // Saves the advanced sequence before returning a new RREQ. On save failure,
    // no packet is returned. The sender remembers its own RREQ. See §6.3.
    bool requestRoute(std::uint16_t destinationId, std::uint8_t hopLimit,
                      std::uint32_t now, OutgoingPacket& output);

    // Output slots and plaintext storage belong to the caller. DATA payload
    // starts at plaintext[1] when deliverData is true. See §3.4 and §7.1.
    ReceiveOutcome receive(const std::uint8_t* packet, std::size_t packetSize,
                           std::uint32_t now, bool alreadyForwarding,
                           OutgoingPacket (&output)[2],
                           std::uint8_t* plaintext, std::size_t plaintextCapacity);

    // One outstanding HACK-enabled packet is retained exactly for retry.
    // Call after the radio accepts the packet for transmission. See §5.3.2.
    bool rememberSent(const OutgoingPacket& packet);
    bool retryPending(OutgoingPacket& output) const;
    RouteFailure failPending();

private:
    std::uint16_t nodeId_;
    std::uint16_t networkId_;
    bool relayEnabled_;
    std::uint8_t initialHopLimit_;
    RoutingTable routes_;
    DuplicateCache duplicates_;
    DestinationSequence sequence_;
    SaveSequence saveSequence_;
    void* storageContext_;
    PacketIdAllocator ids_;
    Session* session_;
    VerifyControl verifyControl_;
    void* verifyContext_;
    std::uint8_t pendingBytes_[MAX_PACKET_SIZE];
    PendingPacket pending_;
    PacketHeader pendingHeader_;
    bool hasPending_;
};

} // namespace lmcp
