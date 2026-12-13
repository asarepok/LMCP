#include "Monitoring.h"

#include <cstring>

#include "internal/ByteOrder.h"

namespace LMCP {
namespace {

// Totals wrap modulo 2^32 like the counters (§9.1); unsigned arithmetic
// avoids signed overflow.
std::int32_t addWrapping(std::int32_t total, std::int32_t value) {
    return static_cast<std::int32_t>(static_cast<std::uint32_t>(total) + static_cast<std::uint32_t>(value));
}

void writeCounters(const NodeCounters& c, std::uint8_t* out) {
    const std::uint32_t values[NODE_COUNTER_COUNT] = {
        c.packetsSent, c.packetsReceived, c.packetsForwarded, c.securityDrops, c.otherDrops,
        c.routeDiscoveries, c.discoveryFailures, c.airtime, c.channelBusy};
    for (std::size_t i = 0; i < NODE_COUNTER_COUNT; ++i) detail::writeUint32(out + 4 * i, values[i]);
}

void readCounters(const std::uint8_t* in, NodeCounters& c) {
    std::uint32_t* const fields[NODE_COUNTER_COUNT] = {
        &c.packetsSent, &c.packetsReceived, &c.packetsForwarded, &c.securityDrops, &c.otherDrops,
        &c.routeDiscoveries, &c.discoveryFailures, &c.airtime, &c.channelBusy};
    for (std::size_t i = 0; i < NODE_COUNTER_COUNT; ++i) *fields[i] = detail::readUint32(in + 4 * i);
}

} // namespace

Monitor::Monitor(NeighbourStats* neighbours, std::size_t capacity)
    : neighbours_(neighbours), capacity_(neighbours == nullptr ? 0 : capacity), counters_(), startedAt_(0) {
    for (std::size_t i = 0; i < capacity_; ++i) neighbours_[i] = NeighbourStats();
}

void Monitor::start(std::uint32_t now) { startedAt_ = now; }

NeighbourStats* Monitor::find(std::uint16_t nodeId, std::uint32_t now) {
    NeighbourStats* oldest = nullptr;
    for (std::size_t i = 0; i < capacity_; ++i) {
        NeighbourStats& entry = neighbours_[i];
        if (entry.active && entry.nodeId == nodeId) return &entry;
        if (!entry.active) {
            if (oldest == nullptr || oldest->active) oldest = &entry;
        } else if (oldest == nullptr ||
                   (oldest->active && static_cast<std::int32_t>(entry.lastHeard - oldest->lastHeard) < 0)) {
            oldest = &entry;
        }
    }
    if (oldest == nullptr) return nullptr;
    *oldest = NeighbourStats();
    oldest->nodeId = nodeId;
    oldest->lowestSnr = HEALTH_NO_SNR;
    oldest->lastHeard = now;
    oldest->active = true;
    return oldest;
}

void Monitor::heard(std::uint16_t sender, std::int16_t rssi, std::int8_t snr, std::uint32_t now) {
    ++counters_.packetsReceived;
    NeighbourStats* entry = find(sender, now);
    if (entry == nullptr) return;
    // Each packet moves the recent average a quarter of the way. See §6.3.
    entry->recentSnr = entry->packetsHeard == 0
        ? snr : static_cast<std::int16_t>(entry->recentSnr + (snr - entry->recentSnr) / 4);
    ++entry->packetsHeard;
    entry->rssiTotal = addWrapping(entry->rssiTotal, rssi);
    entry->snrTotal = addWrapping(entry->snrTotal, snr);
    if (entry->lowestSnr == HEALTH_NO_SNR || snr < entry->lowestSnr)
        entry->lowestSnr = snr == HEALTH_NO_SNR ? static_cast<std::int8_t>(HEALTH_NO_SNR + 1) : snr;
    entry->lastHeard = now;
}

void Monitor::hopSent(std::uint16_t nextHop, std::uint32_t now) {
    NeighbourStats* entry = find(nextHop, now);
    if (entry == nullptr) return;
    ++entry->hopSends;
    ++entry->hopTransmissions;
}

void Monitor::hopRetransmitted(std::uint16_t nextHop, std::uint32_t now) {
    if (NeighbourStats* entry = find(nextHop, now)) ++entry->hopTransmissions;
}

void Monitor::hopFailed(std::uint16_t nextHop, std::uint32_t now) {
    if (NeighbourStats* entry = find(nextHop, now)) ++entry->hopFailures;
}

bool Monitor::recentSnr(std::uint16_t nodeId, std::int16_t& snr) const {
    for (std::size_t i = 0; i < capacity_; ++i)
        if (neighbours_[i].active && neighbours_[i].nodeId == nodeId && neighbours_[i].packetsHeard != 0) {
            snr = neighbours_[i].recentSnr;
            return true;
        }
    return false;
}

void Monitor::transmitted(std::uint32_t airtimeMs) {
    ++counters_.packetsSent;
    counters_.airtime += airtimeMs;
}

bool Monitor::writeReport(std::uint32_t now, const RouteEntry* routes, std::size_t routeCapacity,
                          std::uint8_t* buffer, std::size_t capacity, std::size_t& size) {
    if (buffer == nullptr || capacity < HEALTH_FIXED_SIZE) return false;
    std::uint8_t* out = buffer;
    *out++ = HEALTH_REPORT_VERSION;
    detail::writeUint32(out, (now - startedAt_) / 1000);
    out += 4;
    writeCounters(counters_, out);
    out += 4 * NODE_COUNTER_COUNT;
    std::size_t room = capacity - HEALTH_FIXED_SIZE;

    // Routes first: they are small and needed to rebuild paths (§9.2).
    std::uint8_t* routeCount = out++;
    *routeCount = 0;
    for (std::size_t i = 0; routes != nullptr && i < routeCapacity; ++i) {
        if (!routes[i].valid || room < HEALTH_ROUTE_SIZE || *routeCount == 255) continue;
        detail::writeUint16(out, routes[i].destinationId);
        detail::writeUint16(out + 2, routes[i].nextHopId);
        out[4] = routes[i].hopCount;
        out += HEALTH_ROUTE_SIZE;
        room -= HEALTH_ROUTE_SIZE;
        ++*routeCount;
    }

    // Then neighbours, most recently heard first.
    std::uint8_t* neighbourCount = out++;
    *neighbourCount = 0;
    bool written[64] = {};
    while (room >= HEALTH_NEIGHBOUR_SIZE) {
        NeighbourStats* next = nullptr;
        std::size_t nextIndex = 0;
        for (std::size_t i = 0; i < capacity_ && i < 64; ++i) {
            NeighbourStats& entry = neighbours_[i];
            if (!entry.active || written[i]) continue;
            if (next == nullptr || static_cast<std::int32_t>(entry.lastHeard - next->lastHeard) > 0) {
                next = &entry;
                nextIndex = i;
            }
        }
        if (next == nullptr) break;
        written[nextIndex] = true;
        const std::uint32_t since = (now - next->lastHeard) / 1000;
        detail::writeUint16(out, next->nodeId);
        detail::writeUint32(out + 2, next->packetsHeard);
        detail::writeUint32(out + 6, static_cast<std::uint32_t>(next->rssiTotal));
        detail::writeUint32(out + 10, static_cast<std::uint32_t>(next->snrTotal));
        out[14] = static_cast<std::uint8_t>(next->lowestSnr);
        detail::writeUint16(out + 15, static_cast<std::uint16_t>(since > 0xffff ? 0xffff : since));
        detail::writeUint32(out + 17, next->hopSends);
        detail::writeUint32(out + 21, next->hopTransmissions);
        detail::writeUint32(out + 25, next->hopFailures);
        out += HEALTH_NEIGHBOUR_SIZE;
        room -= HEALTH_NEIGHBOUR_SIZE;
        ++*neighbourCount;
    }
    // A new period for the lowest SNR, for every neighbour (§9.1).
    for (std::size_t i = 0; i < capacity_; ++i) neighbours_[i].lowestSnr = HEALTH_NO_SNR;
    size = static_cast<std::size_t>(out - buffer);
    return true;
}

bool readHealthReport(const std::uint8_t* bytes, std::size_t size, HealthReport& report) {
    if (bytes == nullptr || size < HEALTH_FIXED_SIZE) return false;
    HealthReport parsed{};
    const std::uint8_t* in = bytes;
    parsed.version = *in++;
    if (parsed.version != HEALTH_REPORT_VERSION) return false;
    parsed.uptime = detail::readUint32(in);
    in += 4;
    readCounters(in, parsed.counters);
    in += 4 * NODE_COUNTER_COUNT;
    const std::uint8_t* end = bytes + size;
    parsed.routeCount = *in++;
    if (parsed.routeCount > sizeof(parsed.routes) / sizeof(parsed.routes[0]) ||
        static_cast<std::size_t>(end - in) < parsed.routeCount * HEALTH_ROUTE_SIZE + 1) return false;
    for (std::uint8_t i = 0; i < parsed.routeCount; ++i, in += HEALTH_ROUTE_SIZE)
        parsed.routes[i] = {detail::readUint16(in), detail::readUint16(in + 2), in[4]};
    parsed.neighbourCount = *in++;
    if (parsed.neighbourCount > sizeof(parsed.neighbours) / sizeof(parsed.neighbours[0]) ||
        static_cast<std::size_t>(end - in) != parsed.neighbourCount * HEALTH_NEIGHBOUR_SIZE) return false;
    for (std::uint8_t i = 0; i < parsed.neighbourCount; ++i, in += HEALTH_NEIGHBOUR_SIZE) {
        NeighbourStats& n = parsed.neighbours[i];
        n.nodeId = detail::readUint16(in);
        n.packetsHeard = detail::readUint32(in + 2);
        n.rssiTotal = static_cast<std::int32_t>(detail::readUint32(in + 6));
        n.snrTotal = static_cast<std::int32_t>(detail::readUint32(in + 10));
        n.lowestSnr = static_cast<std::int8_t>(in[14]);
        n.lastHeard = detail::readUint16(in + 15);
        n.hopSends = detail::readUint32(in + 17);
        n.hopTransmissions = detail::readUint32(in + 21);
        n.hopFailures = detail::readUint32(in + 25);
        n.active = true;
    }
    report = parsed;
    return true;
}

} // namespace LMCP
