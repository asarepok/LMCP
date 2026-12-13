#include "Monitoring.h"
#include "unity.h"

#include <cstring>

// Health reports and link measurements. See architecture.md §9.

void setUp() {}
void tearDown() {}

void test_report_round_trip() {
    LMCP::NeighbourStats table[4];
    LMCP::Monitor monitor(table, 4);
    monitor.start(1000);
    monitor.heard(2, -90, 20, 2000);
    monitor.heard(2, -100, -8, 3000);
    monitor.hopSent(2, 3000);
    monitor.hopRetransmitted(2, 3500);
    monitor.transmitted(120);
    monitor.counters().packetsForwarded = 7;
    LMCP::RouteEntry routes[2]{};
    routes[0] = {9, 2, 3, 5, LMCP::RouteType::Dynamic, true};

    std::uint8_t bytes[219];
    std::size_t size = 0;
    TEST_ASSERT_TRUE(monitor.writeReport(13500, routes, 2, bytes, sizeof(bytes), size));
    TEST_ASSERT_EQUAL_UINT(LMCP::HEALTH_FIXED_SIZE + LMCP::HEALTH_ROUTE_SIZE + LMCP::HEALTH_NEIGHBOUR_SIZE, size);
    LMCP::HealthReport report{};
    TEST_ASSERT_TRUE(LMCP::readHealthReport(bytes, size, report));
    TEST_ASSERT_EQUAL_UINT32(12, report.uptime);
    TEST_ASSERT_EQUAL_UINT32(1, report.counters.packetsSent);
    TEST_ASSERT_EQUAL_UINT32(2, report.counters.packetsReceived);
    TEST_ASSERT_EQUAL_UINT32(7, report.counters.packetsForwarded);
    TEST_ASSERT_EQUAL_UINT32(120, report.counters.airtime);
    TEST_ASSERT_EQUAL_UINT8(1, report.routeCount);
    TEST_ASSERT_EQUAL_UINT16(9, report.routes[0].destinationId);
    TEST_ASSERT_EQUAL_UINT16(2, report.routes[0].nextHopId);
    TEST_ASSERT_EQUAL_UINT8(3, report.routes[0].hopCount);
    TEST_ASSERT_EQUAL_UINT8(1, report.neighbourCount);
    const LMCP::NeighbourStats& n = report.neighbours[0];
    TEST_ASSERT_EQUAL_UINT16(2, n.nodeId);
    TEST_ASSERT_EQUAL_UINT32(2, n.packetsHeard);
    TEST_ASSERT_EQUAL_INT32(-190, n.rssiTotal);
    TEST_ASSERT_EQUAL_INT32(12, n.snrTotal);
    TEST_ASSERT_EQUAL_INT8(-8, n.lowestSnr);
    TEST_ASSERT_EQUAL_UINT32(10, n.lastHeard);  // seconds since heard
    TEST_ASSERT_EQUAL_UINT32(1, n.hopSends);
    TEST_ASSERT_EQUAL_UINT32(2, n.hopTransmissions);
    TEST_ASSERT_EQUAL_UINT32(0, n.hopFailures);

    // The next report starts a new lowest-SNR period.
    TEST_ASSERT_TRUE(monitor.writeReport(14000, routes, 2, bytes, sizeof(bytes), size));
    TEST_ASSERT_TRUE(LMCP::readHealthReport(bytes, size, report));
    TEST_ASSERT_EQUAL_INT8(LMCP::HEALTH_NO_SNR, report.neighbours[0].lowestSnr);
}

void test_full_table_replaces_the_neighbour_heard_least_recently() {
    LMCP::NeighbourStats table[2];
    LMCP::Monitor monitor(table, 2);
    monitor.heard(1, -90, 0, 100);
    monitor.heard(2, -90, 0, 200);
    monitor.heard(1, -90, 0, 300);
    monitor.heard(3, -70, 4, 400);   // replaces 2
    bool seen[4] = {};
    for (const LMCP::NeighbourStats& entry : table) if (entry.active) seen[entry.nodeId] = true;
    TEST_ASSERT_TRUE(seen[1]);
    TEST_ASSERT_FALSE(seen[2]);
    TEST_ASSERT_TRUE(seen[3]);
    for (const LMCP::NeighbourStats& entry : table)
        if (entry.nodeId == 3) TEST_ASSERT_EQUAL_UINT32(1, entry.packetsHeard);
    TEST_ASSERT_EQUAL_UINT32(4, monitor.counters().packetsReceived);
}

void test_report_fits_one_publish() {
    // More routes and neighbours than fit: routes first, then the neighbours
    // heard most recently.
    LMCP::NeighbourStats table[8];
    LMCP::Monitor monitor(table, 8);
    for (std::uint16_t id = 1; id <= 8; ++id) monitor.heard(id, -80, 0, 1000u * id);
    LMCP::RouteEntry routes[8]{};
    for (std::uint16_t i = 0; i < 8; ++i)
        routes[i] = {static_cast<std::uint16_t>(20 + i), 1, 2, 1, LMCP::RouteType::Dynamic, true};
    std::uint8_t bytes[219];
    std::size_t size = 0;
    TEST_ASSERT_TRUE(monitor.writeReport(9000, routes, 8, bytes, sizeof(bytes), size));
    TEST_ASSERT_TRUE(size <= sizeof(bytes));
    LMCP::HealthReport report{};
    TEST_ASSERT_TRUE(LMCP::readHealthReport(bytes, size, report));
    TEST_ASSERT_EQUAL_UINT8(8, report.routeCount);
    TEST_ASSERT_EQUAL_UINT8(4, report.neighbourCount);  // (219 - 43 - 40) / 29
    TEST_ASSERT_EQUAL_UINT16(8, report.neighbours[0].nodeId);
    TEST_ASSERT_EQUAL_UINT16(5, report.neighbours[3].nodeId);
}

void test_totals_wrap_and_snr_floor() {
    LMCP::NeighbourStats table[1];
    LMCP::Monitor monitor(table, 1);
    monitor.heard(4, -128, -128, 0);  // the lowest SNR value never equals the "none" marker
    TEST_ASSERT_EQUAL_INT8(-127, table[0].lowestSnr);
    table[0].rssiTotal = INT32_MIN + 10;
    monitor.heard(4, -100, 0, 10);
    TEST_ASSERT_EQUAL_INT32(INT32_MAX - 89, table[0].rssiTotal);
}

void test_malformed_reports_are_refused() {
    LMCP::NeighbourStats table[2];
    LMCP::Monitor monitor(table, 2);
    monitor.heard(2, -90, 0, 0);
    std::uint8_t bytes[219];
    std::size_t size = 0;
    TEST_ASSERT_TRUE(monitor.writeReport(0, nullptr, 0, bytes, sizeof(bytes), size));
    LMCP::HealthReport report{};
    TEST_ASSERT_FALSE(LMCP::readHealthReport(bytes, size - 1, report));
    TEST_ASSERT_FALSE(LMCP::readHealthReport(bytes, LMCP::HEALTH_FIXED_SIZE - 1, report));
    bytes[0] = 2;
    TEST_ASSERT_FALSE(LMCP::readHealthReport(bytes, size, report));
    bytes[0] = 1;
    bytes[LMCP::HEALTH_FIXED_SIZE - 1] = 3;  // claims 3 neighbours, has 1
    TEST_ASSERT_FALSE(LMCP::readHealthReport(bytes, size, report));
    TEST_ASSERT_FALSE(monitor.writeReport(0, nullptr, 0, bytes, LMCP::HEALTH_FIXED_SIZE - 1, size));
}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_report_round_trip);
    RUN_TEST(test_full_table_replaces_the_neighbour_heard_least_recently);
    RUN_TEST(test_report_fits_one_publish);
    RUN_TEST(test_totals_wrap_and_snr_floor);
    RUN_TEST(test_malformed_reports_are_refused);
    return UNITY_END();
}
