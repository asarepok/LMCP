#pragma once

#include "internal/Routing.h"
#include "internal/Authentication.h"

namespace LMCP {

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
    // Set with deliverData: the sender, and whether the data starts with an
    // application messaging header (Flags bit 1). See §5.6.1 and §8.
    std::uint16_t dataSource;
    bool messaging;
    bool hopAcknowledged;
    bool sessionEstablished;
    bool deliveryAcknowledged;
    bool pongReceived;
    bool staticRouteInstalled;
    bool staticRouteInstallFailed;
    // An AUTHA from the peer this node is authenticating with was ignored
    // because this node has the higher ID. See §4.2.
    bool authenticationIgnored;
};

enum class SendError : std::uint8_t {
    None, NoRoute, NoSession, TooLarge, Busy, NotReady, AuthenticationFailed, StorageFailed
};

// Return true only after the new value is stored for the next reboot.
// The caller loads the retained value before constructing Node. See §6.3.
using SaveSequence = bool (*)(void* context, std::uint32_t value);

// Return true only after the node's own updated identity record is stored for
// the next reboot. Called with the same storage context as SaveSequence. See §4.1.2.
using SaveIdentity = bool (*)(void* context, const IdentityRecord& record);

// One node's packet and routing state. Route, duplicate and session arrays
// belong to the caller. The radio adapter sends packets returned by receive().
// Relay permission comes from the verified own identity record at start().
// Each session slot holds the current session with one peer; sessionCount
// limits how many peers the node can hold sessions with at once. See §4.3.1.
// When authentication is supplied, it must have been constructed with the
// same IdentityRecord object passed as ownIdentity, or start() fails.
class Node {
public:
    Node(std::uint16_t nodeId, std::uint16_t networkId,
         std::uint8_t initialHopLimit,
         RouteEntry* routeStorage, std::size_t routeCapacity,
         DuplicateRecord* duplicateStorage, std::size_t duplicateCapacity,
         std::uint32_t duplicateRetention, std::uint32_t retainedSequence,
         SaveSequence saveSequence, void* storageContext,
         Session* sessions = nullptr, std::size_t sessionCount = 0,
         VerifyControl verifyControl = nullptr,
         void* verifyContext = nullptr, AuthenticationAttempt* authentication = nullptr,
         IdentityStore* identities = nullptr, const std::uint8_t* rootPublicKey = nullptr,
         IdentityRecord* ownIdentity = nullptr, StaticRouteState* staticRoutes = nullptr,
         SaveIdentity saveIdentity = nullptr);
    Node(const Node&) = delete;
    Node& operator=(const Node&) = delete;

    bool start(std::uint32_t now, std::uint32_t packetIdReuseWait);
    // Start without the Packet ID reuse wait by continuing from the position
    // saved before the restart. savePosition is called with storageContext,
    // once per PACKET_ID_BLOCK new packets, before those IDs are used. See §3.1.
    bool start(std::uint32_t now, std::uint32_t packetIdReuseWait, std::uint16_t savedPosition,
               SavePacketPosition savePosition);
    RoutingTable& routes();
    std::uint32_t destinationSequence() const;
    SendError lastSendError() const;
    // Returns true once after a failed save of the node's own identity record
    // or a known identity version. The newer values still apply in memory,
    // because a role update must take effect immediately. See §4.1.2.
    bool takeStorageFailure();
    // The active session with peerId, or nullptr.
    Session* sessionWith(std::uint16_t peerId);
    // Ends sessions whose lifetime is over. Also done when packets are handled;
    // call it regularly so an idle session ends on time. See §4.3.1.
    void expireSessions(std::uint32_t now);

    // For bench tests with every node in one room: drop every packet whose
    // Current Sender ID is nodeId, as if that node were out of range. Packets
    // from that node forwarded by another node still arrive. This is not a
    // security feature: the Current Sender ID is not protected. Returns false
    // when the list is full or nodeId is this node, 0 or broadcast.
    static constexpr std::size_t MAX_IGNORED_NODES = 8;
    static constexpr std::uint32_t DEFAULT_RESPONDER_WAIT_MS = 30000;
    bool ignore(std::uint16_t nodeId);
    void stopIgnoring();
    bool isIgnoring(std::uint16_t nodeId) const;
    std::size_t ignoredCount() const;

    // Saves the advanced sequence before returning a new RREQ. On save failure,
    // no packet is returned. The sender remembers its own RREQ. See §6.3.
    bool requestRoute(std::uint16_t destinationId, std::uint8_t hopLimit,
                      std::uint32_t now, OutgoingPacket& output);

    // The caller sends the returned packet and chooses retry timing. See §4.2 and §4.3.1.
    bool beginAuthentication(std::uint16_t peerId, std::uint32_t now, OutgoingPacket& output);
    bool retryAuthenticationFinish(OutgoingPacket& output) const;
    void cancelAuthentication();
    // Whether this node is answering an AUTHA from peerId and still waits for
    // its AUTHO. See setResponderWait().
    bool respondingTo(std::uint16_t peerId, std::uint32_t now) const;
    // How long this node, having answered an AUTHA, waits for the AUTHO before
    // it gives up and can authenticate again. A new AUTHA from the same node
    // also ends the wait. See §4.2.
    void setResponderWait(std::uint32_t milliseconds);

    // DATA uses hop ACKs; DATAI does not. Both may request a delivery ACK. See §5.6 and §7.1.
    // messaging sets Flags bit 1: data starts with an application messaging header (§8).
    bool sendData(std::uint16_t destinationId, const std::uint8_t* data, std::size_t size,
                  bool hopAcks, bool deliveryAck, std::uint32_t now, OutgoingPacket& output,
                  bool messaging = false);
    bool sendPing(std::uint16_t destinationId, std::uint32_t now, OutgoingPacket& output);
    // Call when the application's wait ends. Delivery is then unknown, not failed. See §7.1.
    bool abandonDeliveryWait();
    bool abandonPingWait();
    // The root signed record may be broadcast by any node. See §4.1.2 and §5.4.2.
    bool broadcastIdentityUpdate(const IdentityRecord& record, std::uint32_t now,
                                 OutgoingPacket& output);
    // A new configuration advances and stores the administrator counter before
    // sending. A retry keeps the counter but uses a new Packet ID. See §5.4.1.
    bool broadcastStaticRoute(const std::uint16_t* path, std::uint8_t nodeCount,
                              const std::uint8_t (&signingKey)[SIGNING_PRIVATE_KEY_SIZE],
                              std::uint32_t now, OutgoingPacket& output);
    bool retryStaticRoute(const OutgoingPacket& previous,
                          const std::uint8_t (&signingKey)[SIGNING_PRIVATE_KEY_SIZE],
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
    // Discards the packet waiting for a hop acknowledgement. Its route is
    // removed unless keepRoute is set, after a likely collision. See §6.4.
    RouteFailure failPending(bool keepRoute = false);

private:
    // Accept a MODI record. A newer record for another node ends the session
    // with that node; a newer own record is applied. See §4.1.2.
    bool acceptIdentityUpdate(const IdentityRecord& record);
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
    Session* sessions_;
    std::size_t sessionCount_;
    VerifyControl verifyControl_;
    void* verifyContext_;
    AuthenticationAttempt* authentication_;
    IdentityStore* identities_;
    const std::uint8_t* rootPublicKey_;
    IdentityRecord* ownIdentity_;
    StaticRouteState* staticRoutes_;
    std::uint8_t authoBytes_[MAX_PACKET_SIZE];
    std::size_t authoSize_;
    std::uint16_t authoPacketId_;
    std::uint32_t respondedAt_;
    std::uint32_t responderWait_;
    PacketHeader deliveryHeader_;
    bool awaitingDelivery_;
    std::uint16_t pingPacketId_;
    std::uint16_t pingPeerId_;
    bool awaitingPong_;
    std::uint8_t pendingBytes_[MAX_PACKET_SIZE];
    PendingPacket pending_;
    PacketHeader pendingHeader_;
    bool hasPending_;
    SendError lastSendError_;
    SaveIdentity saveIdentity_;
    bool storageFailed_;
    std::uint16_t ignored_[MAX_IGNORED_NODES];
    std::size_t ignoredCount_;

    void endStaleResponse(std::uint16_t newPeerId, std::uint32_t now);
    void endSessionsWith(std::uint16_t nodeId);
    bool makeProtected(MessageType type, std::uint16_t destinationId,
                       const std::uint8_t* body, std::size_t bodySize,
                       std::uint32_t now, OutgoingPacket& output);
    bool makePlain(MessageType type, std::uint16_t destinationId,
                   const std::uint8_t* body, std::size_t bodySize,
                   std::uint32_t now, OutgoingPacket& output);
    bool applyStaticRoute(const Src& route, bool& installed);
    // The peer's current slot, so a new session replaces it, or a free slot.
    Session* slotForAuthentication(std::uint16_t peerId);
    void applyOwnIdentity(const IdentityRecord& record);
    // Sets NotReady during the reuse wait, or StorageFailed when the Packet ID
    // position could not be saved.
    bool allocateId(std::uint32_t now, std::uint16_t& id);
};

} // namespace LMCP
