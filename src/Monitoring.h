#pragma once

#include <cstddef>
#include <cstdint>

#include "internal/Routing.h"

// Network monitoring: what this node measures and the health report it
// publishes on the reserved topic lmcp.health. See architecture.md §9.
namespace LMCP {

constexpr const char* HEALTH_TOPIC = "lmcp.health";
constexpr std::uint16_t HEALTH_TOPIC_ID = 0x1558;
constexpr std::uint8_t HEALTH_REPORT_VERSION = 1;
constexpr std::size_t HEALTH_FIXED_SIZE = 43;
constexpr std::size_t HEALTH_ROUTE_SIZE = 5;
constexpr std::size_t HEALTH_NEIGHBOUR_SIZE = 29;
// Lowest SNR when no packet was heard since the previous report.
constexpr std::int8_t HEALTH_NO_SNR = -128;

// The node counters of §9.1, in report order. They wrap modulo 2^32.
struct NodeCounters {
    std::uint32_t packetsSent;
    std::uint32_t packetsReceived;
    std::uint32_t packetsForwarded;
    std::uint32_t securityDrops;
    std::uint32_t otherDrops;
    std::uint32_t routeDiscoveries;
    std::uint32_t discoveryFailures;
    std::uint32_t airtime;      // ms
    std::uint32_t channelBusy;
};
constexpr std::size_t NODE_COUNTER_COUNT = 9;

// One neighbour's entry, as kept by the node and as read from a report.
struct NeighbourStats {
    std::uint16_t nodeId;
    std::uint32_t packetsHeard;
    std::int32_t rssiTotal;      // dBm
    std::int32_t snrTotal;       // 0.25 dB
    std::int8_t lowestSnr;       // 0.25 dB, since the previous report
    std::uint32_t lastHeard;     // ms on this node's clock; in a report, seconds since heard
    std::uint32_t hopSends;
    std::uint32_t hopTransmissions;
    std::uint32_t hopFailures;
    // Recent average SNR in 0.25 dB, weighted toward the latest packets, for
    // route discovery (§6.3). Kept by the node, not reported.
    std::int16_t recentSnr;
    bool active;
};

struct HealthRoute {
    std::uint16_t destinationId;
    std::uint16_t nextHopId;
    std::uint8_t hopCount;
};

// A decoded report, for monitors and tests. The arrays hold count entries.
struct HealthReport {
    std::uint8_t version;
    std::uint32_t uptime;   // s
    NodeCounters counters;
    std::uint8_t routeCount;
    HealthRoute routes[(219 - HEALTH_FIXED_SIZE) / HEALTH_ROUTE_SIZE];
    std::uint8_t neighbourCount;
    NeighbourStats neighbours[(219 - HEALTH_FIXED_SIZE) / HEALTH_NEIGHBOUR_SIZE];
};

bool readHealthReport(const std::uint8_t* bytes, std::size_t size, HealthReport& report);

class Monitor {
public:
    // The caller owns the neighbour table; a full table replaces the
    // neighbour heard least recently. See §9.1.
    Monitor(NeighbourStats* neighbours, std::size_t capacity);
    void start(std::uint32_t now);

    // A received packet with a valid header for this network, from another node.
    void heard(std::uint16_t sender, std::int16_t rssi, std::int8_t snrQuarterDb, std::uint32_t now);
    // A packet that needs a hop acknowledgement: its first transmission,
    // each retransmission, and giving up after all attempts.
    void hopSent(std::uint16_t nextHop, std::uint32_t now);
    void hopRetransmitted(std::uint16_t nextHop, std::uint32_t now);
    void hopFailed(std::uint16_t nextHop, std::uint32_t now);
    void transmitted(std::uint32_t airtimeMs);
    // False when this neighbour has not been heard.
    bool recentSnr(std::uint16_t nodeId, std::int16_t& snr) const;

    NodeCounters& counters() { return counters_; }
    const NodeCounters& counters() const { return counters_; }
    const NeighbourStats* neighbours() const { return neighbours_; }
    std::size_t capacity() const { return capacity_; }

    // Writes a report and starts a new lowest-SNR period. Routes are taken
    // first, then the neighbours heard most recently, as many as fit.
    bool writeReport(std::uint32_t now, const RouteEntry* routes, std::size_t routeCapacity,
                     std::uint8_t* buffer, std::size_t capacity, std::size_t& size);

private:
    NeighbourStats* find(std::uint16_t nodeId, std::uint32_t now);
    NeighbourStats* neighbours_;
    std::size_t capacity_;
    NodeCounters counters_;
    std::uint32_t startedAt_;
};

} // namespace LMCP
