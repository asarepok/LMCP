#include "PacketProcessor.h"

#include <limits>

namespace lmcp {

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
    : next_(first), reusableAt_(0), reuseWait_(0), started_(false), waiting_(false) {}

void PacketIdAllocator::reset() {
    next_ = 0;
    reusableAt_ = 0;
    reuseWait_ = 0;
    started_ = false;
    waiting_ = false;
}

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

} // namespace lmcp
