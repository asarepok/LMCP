#pragma once

#include "Packet.h"
#include "Security.h"

namespace LMCP {

enum class ReceiveCheckResult : std::uint8_t {
    Accepted,
    InvalidPacket,
    WrongNextHop
};

struct DuplicateRecord {
    std::uint16_t sourceId;
    std::uint16_t packetId;
    std::uint32_t seenAt;
    bool valid;
};

// Fixed-size duplicate storage for one node. See architecture.md §3.4.
class DuplicateCache {
public:
    DuplicateCache(DuplicateRecord* records, std::size_t capacity, std::uint32_t retention);
    DuplicateCache(const DuplicateCache&) = delete;
    DuplicateCache& operator=(const DuplicateCache&) = delete;

    void clear();
    // The node must call this at least once before the clock can wrap.
    void expire(std::uint32_t currentTime);
    bool contains(const PacketHeader& header, std::uint32_t currentTime);
    void remember(const PacketHeader& header, std::uint32_t currentTime);

private:
    DuplicateRecord* records_;
    std::size_t capacity_;
    std::uint32_t retention_;
};

// Return true only after resumeAt is stored for the next restart. The node
// will not use IDs from resumeAt onward until it saves a later position.
using SavePacketPosition = bool (*)(void* context, std::uint16_t resumeAt);

// IDs reserved by each saved position. One save per this many new packets.
constexpr std::uint16_t PACKET_ID_BLOCK = 1024;

// Allocates Packet IDs for new packets. Retransmissions keep their original ID.
// See architecture.md §3.1.
class PacketIdAllocator {
public:
    explicit PacketIdAllocator(std::uint16_t first = 0);

    void reset();
    // Start after a restart. The caller supplies the deployment's reuse wait.
    // Poll allocate() before half the clock range elapses while waiting. See architecture.md §3.1.
    // Returns false when reuseWait exceeds half the clock range.
    bool start(std::uint32_t currentTime, std::uint32_t reuseWait);
    // Start after a restart without waiting: continue from the saved position,
    // so no recently used ID is reused. Before using each block of
    // PACKET_ID_BLOCK IDs, the position after it is saved. See §3.1.
    bool resume(std::uint32_t currentTime, std::uint32_t reuseWait, std::uint16_t resumeAt,
                SavePacketPosition save, void* context);
    bool allocate(std::uint32_t currentTime, std::uint16_t& packetId);
    // True when the last allocate() failed because the position was not saved.
    bool saveFailed() const;

private:
    std::uint16_t next_;
    std::uint32_t reusableAt_;
    std::uint32_t reuseWait_;
    bool started_;
    bool waiting_;
    std::uint16_t reservedEnd_;
    SavePacketPosition save_;
    void* saveContext_;
    bool saveFailed_;
};

// Performs only the format and next-hop checks that precede security checks.
ReceiveCheckResult checkReceivedPacket(const std::uint8_t* packet, std::size_t packetSize,
                                       std::uint16_t networkId, std::uint16_t nodeId,
                                       PacketHeader& header);

enum class ProcessResult : std::uint8_t {
    Accepted, Repeated, InvalidPacket, WrongNextHop, SecurityFailed, TooOld, MissingSession,
    // Sent by a node on the receiver's ignore list (Node::ignore), for bench tests.
    Ignored
};

// The message handler checks signatures and identity records for the visible
// control messages that require them. See architecture.md §4.2 and §5.
using VerifyControl = bool (*)(void* context, const PacketHeader& header,
                               const std::uint8_t* packet, std::size_t packetSize);

// Applies the receive checks in architecture.md §3.4. The caller handles the
// message and any repeat ACK or forwarding rule after this function returns.
// A relay checks only the visible header of transit packets; only their
// destination can check the session tag or authentication transcript.
ProcessResult processReceivedPacket(const std::uint8_t* packet, std::size_t packetSize,
                                    std::uint16_t networkId, std::uint16_t nodeId,
                                    std::uint32_t currentTime, DuplicateCache& duplicates,
                                    Session* session, VerifyControl verifyControl, void* context,
                                    PacketHeader& header, std::uint8_t* body,
                                    std::size_t bodyCapacity, std::size_t& bodySize);

struct PacketActions {
    bool process;
    bool forward;
    bool sendHack;
    bool sendAck;
};

// Decides what to do after processReceivedPacket() accepts a packet.
// The sender still needs a route and a new Packet ID for each ACK. A relay
// sends HACK only when it can accept the packet for forwarding. See architecture.md §5.3 and §7.1.
PacketActions packetActions(ProcessResult result, const PacketHeader& header,
                            std::uint16_t nodeId, const std::uint8_t* body,
                            std::size_t bodySize, bool alreadyForwarding);

// Build the direct, unprotected hop acknowledgement in architecture.md §5.3.2.
bool makeHopAck(const PacketHeader& received, std::uint16_t ownId,
                std::uint16_t networkId, PacketIdAllocator& ids, std::uint32_t now,
                std::uint8_t* output, std::size_t capacity, std::size_t& outputSize);

// Build a protected delivery acknowledgement. nextHop comes from routing.
// See architecture.md §5.3.1 and §7.1.
bool makeDeliveryAck(const PacketHeader& received, std::uint16_t ownId,
                     std::uint16_t nextHop, std::uint8_t hopLimit,
                     PacketIdAllocator& ids, std::uint32_t now, Session& session,
                     std::uint8_t* output, std::size_t capacity, std::size_t& outputSize);

// Match only after the received packet has passed its required security checks.
bool matchesHopAck(const PacketHeader& sent, std::uint16_t expectedNextHop,
                    const PacketHeader& reply, const std::uint8_t* body, std::size_t size);
// True when received is the expected next hop forwarding the packet in sent:
// an implicit hop acknowledgement. Both packets must already have passed the
// format check. See architecture.md §5.3.3.
bool matchesForwardedPacket(const std::uint8_t* sent, std::size_t sentSize,
                            const PacketHeader& sentHeader,
                            const std::uint8_t* received, std::size_t receivedSize,
                            const PacketHeader& receivedHeader);
bool matchesDeliveryAck(const PacketHeader& sent, const PacketHeader& reply,
                         const std::uint8_t* body, std::size_t size);

// Stores one complete packet so a retry keeps its ID, counter and tag. See §3.1 and §7.1.
class PendingPacket {
public:
    PendingPacket(std::uint8_t* storage, std::size_t capacity);
    bool store(const std::uint8_t* packet, std::size_t size);
    bool copy(std::uint8_t* output, std::size_t capacity, std::size_t& size) const;
    void clear();
private:
    std::uint8_t* storage_;
    std::size_t capacity_;
    std::size_t size_;
};

} // namespace LMCP
