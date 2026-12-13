#include "internal/Routing.h"
#include "unity.h"

#include <cstdint>
#include <cstring>
#include <limits>

namespace {

LMCP::PacketHeader headerOf(const std::uint8_t* packet, std::size_t size) {
    LMCP::PacketHeader header{};
    TEST_ASSERT_TRUE(LMCP::readHeader(packet, size, header));
    return header;
}

LMCP::Rreq requestOf(const std::uint8_t* packet, std::size_t size) {
    LMCP::Rreq body{};
    TEST_ASSERT_TRUE(size >= LMCP::HEADER_SIZE + LMCP::RREQ_BODY_SIZE);
    TEST_ASSERT_TRUE(LMCP::readRreq(packet + LMCP::HEADER_SIZE, LMCP::RREQ_BODY_SIZE, body));
    return body;
}

LMCP::Rrep replyOf(const std::uint8_t* packet, std::size_t size) {
    LMCP::Rrep body{};
    TEST_ASSERT_TRUE(size >= LMCP::HEADER_SIZE + LMCP::RREP_BODY_SIZE);
    TEST_ASSERT_TRUE(LMCP::readRrep(packet + LMCP::HEADER_SIZE, LMCP::RREP_BODY_SIZE, body));
    return body;
}

void test_table_selection_and_failed_next_hop() {
    LMCP::RouteEntry entries[2]{};
    LMCP::RoutingTable routes(entries, 2);
    TEST_ASSERT_TRUE(routes.acceptDynamic(3, 2, 2, 8));
    TEST_ASSERT_FALSE(routes.acceptDynamic(3, 4, 1, 7));
    TEST_ASSERT_FALSE(routes.acceptDynamic(3, 4, 3, 8));
    TEST_ASSERT_EQUAL_UINT16(2, routes.select(3)->nextHopId);
    TEST_ASSERT_TRUE(routes.acceptDynamic(3, 4, 1, 8));
    TEST_ASSERT_EQUAL_UINT16(4, routes.select(3)->nextHopId);
    TEST_ASSERT_TRUE(routes.installStatic(3, 5, 3));
    TEST_ASSERT_EQUAL_UINT16(5, routes.select(3)->nextHopId);
    TEST_ASSERT_FALSE(routes.acceptDynamic(7, 6, 1, 1));
    TEST_ASSERT_TRUE(routes.failSelected(3, 4) == LMCP::RouteFailure::None);
    TEST_ASSERT_TRUE(routes.failSelected(3, 5) == LMCP::RouteFailure::Static);
    TEST_ASSERT_EQUAL_UINT16(4, routes.select(3)->nextHopId);
    TEST_ASSERT_TRUE(routes.failSelected(3, 4) == LMCP::RouteFailure::Dynamic);
    TEST_ASSERT_NULL(routes.select(3));
}

void test_sequence_never_wraps() {
    LMCP::DestinationSequence sequence(std::numeric_limits<std::uint32_t>::max() - 1);
    std::uint32_t next = 0;
    TEST_ASSERT_TRUE(sequence.advance(next));
    TEST_ASSERT_EQUAL_UINT32(std::numeric_limits<std::uint32_t>::max(), next);
    TEST_ASSERT_FALSE(sequence.advance(next));
    TEST_ASSERT_EQUAL_UINT32(std::numeric_limits<std::uint32_t>::max(), sequence.value());
}

void test_three_node_discovery_and_forwarding() {
    LMCP::RouteEntry aStorage[2]{}, bStorage[2]{}, cStorage[2]{};
    LMCP::RoutingTable a(aStorage, 2), b(bStorage, 2), c(cStorage, 2);
    LMCP::DestinationSequence aSequence(0), bSequence(0), cSequence(4);
    LMCP::PacketIdAllocator aIds, bIds, cIds;
    TEST_ASSERT_TRUE(aIds.start(0, 0));
    TEST_ASSERT_TRUE(bIds.start(0, 0));
    TEST_ASSERT_TRUE(cIds.start(0, 0));
    std::uint8_t request[22]{}, fromB[22]{}, reply[20]{}, toA[20]{};
    std::size_t requestSize = 0, fromBSize = 0, replySize = 0, toASize = 0;
    TEST_ASSERT_TRUE(LMCP::makeRouteRequest(1, 0x1234, 3, 4, aSequence, aIds, 0,
        request, sizeof(request), requestSize));
    TEST_ASSERT_EQUAL_UINT32(1, aSequence.value());
    auto requestHeader = headerOf(request, requestSize);
    auto requestBody = requestOf(request, requestSize);
    TEST_ASSERT_EQUAL_UINT8(0, requestBody.hopCount);
    TEST_ASSERT_TRUE(LMCP::handleRouteRequest(requestHeader, requestBody, 2, true,
        b, bSequence, bIds, 0, 4, fromB, sizeof(fromB), fromBSize) == LMCP::RouteMessageAction::Forward);
    TEST_ASSERT_EQUAL_UINT16(1, b.select(1)->destinationId);
    TEST_ASSERT_EQUAL_UINT16(1, b.select(1)->nextHopId);
    TEST_ASSERT_EQUAL_UINT8(1, b.select(1)->hopCount);
    TEST_ASSERT_EQUAL_UINT32(1, b.select(1)->destinationSequenceNumber);
    auto bHeader = headerOf(fromB, fromBSize);
    auto bBody = requestOf(fromB, fromBSize);
    TEST_ASSERT_EQUAL_UINT8(1, bBody.hopCount);
    TEST_ASSERT_EQUAL_UINT8(3, bHeader.hopLimit);
    TEST_ASSERT_EQUAL_UINT16(requestHeader.packetId, bHeader.packetId);
    TEST_ASSERT_TRUE(LMCP::handleRouteRequest(bHeader, bBody, 3, false,
        c, cSequence, cIds, 0, 4, reply, sizeof(reply), replySize) == LMCP::RouteMessageAction::Reply);
    TEST_ASSERT_EQUAL_UINT16(2, c.select(1)->nextHopId);
    TEST_ASSERT_EQUAL_UINT8(2, c.select(1)->hopCount);
    TEST_ASSERT_EQUAL_UINT32(5, cSequence.value());
    auto replyHeader = headerOf(reply, replySize);
    auto replyBody = replyOf(reply, replySize);
    TEST_ASSERT_EQUAL_UINT8(0, replyBody.hopCount);
    TEST_ASSERT_EQUAL_UINT16(2, replyHeader.nextHopId);
    TEST_ASSERT_TRUE(LMCP::handleRouteReply(replyHeader, replyBody, 2,
        b, toA, sizeof(toA), toASize) == LMCP::RouteMessageAction::Forward);
    TEST_ASSERT_EQUAL_UINT16(3, b.select(3)->destinationId);
    TEST_ASSERT_EQUAL_UINT16(3, b.select(3)->nextHopId);
    TEST_ASSERT_EQUAL_UINT8(1, b.select(3)->hopCount);
    auto aReplyHeader = headerOf(toA, toASize);
    auto aReplyBody = replyOf(toA, toASize);
    TEST_ASSERT_EQUAL_UINT8(1, aReplyBody.hopCount);
    TEST_ASSERT_EQUAL_UINT16(1, aReplyHeader.nextHopId);
    TEST_ASSERT_TRUE(LMCP::handleRouteReply(aReplyHeader, aReplyBody, 1,
        a, toA, sizeof(toA), toASize) == LMCP::RouteMessageAction::Accepted);
    TEST_ASSERT_EQUAL_UINT16(2, a.select(3)->nextHopId);
    TEST_ASSERT_EQUAL_UINT8(2, a.select(3)->hopCount);
    TEST_ASSERT_EQUAL_UINT32(5, a.select(3)->destinationSequenceNumber);

    std::uint8_t data[33]{}, forwarded[33]{};
    LMCP::PacketHeader dataHeader{};
    dataHeader.messageType = static_cast<std::uint8_t>(LMCP::MessageType::DATA);
    dataHeader.networkId = 0x1234;
    dataHeader.sourceId = 1;
    dataHeader.destinationId = 3;
    dataHeader.nextHopId = 2;
    dataHeader.currentSenderId = 1;
    dataHeader.hopLimit = 2;
    dataHeader.packetId = 9;
    TEST_ASSERT_TRUE(LMCP::writeHeader(dataHeader, data, sizeof(data)));
    data[20] = 0x54;
    TEST_ASSERT_TRUE(LMCP::forwardUnicast(data, sizeof(data), dataHeader, 2, true,
        b, forwarded, sizeof(forwarded)));
    const auto forwardHeader = headerOf(forwarded, sizeof(forwarded));
    TEST_ASSERT_EQUAL_UINT16(3, forwardHeader.nextHopId);
    TEST_ASSERT_EQUAL_UINT16(2, forwardHeader.currentSenderId);
    TEST_ASSERT_EQUAL_UINT8(1, forwardHeader.hopLimit);
    TEST_ASSERT_EQUAL_UINT16(9, forwardHeader.packetId);
    TEST_ASSERT_EQUAL_HEX8(0x54, forwarded[20]);
    dataHeader.hopLimit = 1;
    TEST_ASSERT_FALSE(LMCP::forwardUnicast(data, sizeof(data), dataHeader, 2, true,
        b, forwarded, sizeof(forwarded)));
    dataHeader.hopLimit = 2;
    TEST_ASSERT_FALSE(LMCP::forwardUnicast(data, sizeof(data), dataHeader, 2, false,
        b, forwarded, sizeof(forwarded)));
    dataHeader.messageType = static_cast<std::uint8_t>(LMCP::MessageType::ACK);
    TEST_ASSERT_TRUE(LMCP::forwardUnicast(data, sizeof(data), dataHeader, 2, false,
        b, forwarded, sizeof(forwarded)));
    TEST_ASSERT_TRUE(b.failSelected(3, 3) == LMCP::RouteFailure::Dynamic);
    TEST_ASSERT_FALSE(LMCP::forwardUnicast(data, sizeof(data), dataHeader, 2, true,
        b, forwarded, sizeof(forwarded)));
}

void test_route_miss_and_no_relay_forward() {
    LMCP::RouteEntry entries[1]{};
    LMCP::RoutingTable routes(entries, 1);
    LMCP::DestinationSequence sequence(0);
    LMCP::PacketIdAllocator ids;
    TEST_ASSERT_TRUE(ids.start(0, 0));
    std::uint8_t request[22]{}, output[22]{};
    std::size_t requestSize = 0, outputSize = 0;
    TEST_ASSERT_TRUE(LMCP::makeRouteRequest(1, 1, 3, 1, sequence, ids, 0,
        request, sizeof(request), requestSize));
    auto header = headerOf(request, requestSize);
    auto body = requestOf(request, requestSize);
    TEST_ASSERT_TRUE(LMCP::handleRouteRequest(header, body, 2, false, routes, sequence,
        ids, 0, 4, output, sizeof(output), outputSize) == LMCP::RouteMessageAction::Accepted);
    TEST_ASSERT_EQUAL_UINT16(1, routes.select(1)->nextHopId);
    TEST_ASSERT_TRUE(LMCP::handleRouteRequest(header, body, 2, true, routes, sequence,
        ids, 0, 4, output, sizeof(output), outputSize) == LMCP::RouteMessageAction::Accepted);
    LMCP::PacketHeader reply{};
    reply.messageType = static_cast<std::uint8_t>(LMCP::MessageType::RREP);
    reply.sourceId = 3;
    reply.destinationId = 1;
    reply.nextHopId = 2;
    reply.currentSenderId = 3;
    reply.hopLimit = 3;
    TEST_ASSERT_TRUE(LMCP::handleRouteReply(reply, {1, 0}, 2, routes,
        output, sizeof(output), outputSize) == LMCP::RouteMessageAction::Dropped);

    LMCP::RouteEntry twoEntries[2]{};
    LMCP::RoutingTable withSpace(twoEntries, 2);
    TEST_ASSERT_TRUE(withSpace.acceptDynamic(1, 1, 1, 1));
    reply.hopLimit = 1;
    TEST_ASSERT_TRUE(LMCP::handleRouteReply(reply, {1, 0}, 2, withSpace,
        output, sizeof(output), outputSize) == LMCP::RouteMessageAction::Dropped);
    TEST_ASSERT_EQUAL_UINT16(3, withSpace.select(3)->nextHopId);
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_table_selection_and_failed_next_hop);
    RUN_TEST(test_sequence_never_wraps);
    RUN_TEST(test_three_node_discovery_and_forwarding);
    RUN_TEST(test_route_miss_and_no_relay_forward);
    return UNITY_END();
}
