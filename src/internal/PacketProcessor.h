#pragma once

#include "Packet.h"

namespace lmcp {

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
    bool allocate(std::uint32_t currentTime, std::uint16_t& packetId);

private:
    std::uint16_t next_;
    std::uint32_t reusableAt_;
    std::uint32_t reuseWait_;
    bool started_;
    bool waiting_;
};

// Performs only the format and next-hop checks that precede security checks.
ReceiveCheckResult checkReceivedPacket(const std::uint8_t* packet, std::size_t packetSize,
                                       std::uint16_t networkId, std::uint16_t nodeId,
                                       PacketHeader& header);

} // namespace lmcp
