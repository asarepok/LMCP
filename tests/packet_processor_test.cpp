#include "internal/PacketProcessor.h"
#include "internal/Messages.h"
#include "unity.h"

#include <array>
#include <cstdint>

namespace {

std::array<std::uint8_t, lmcp::HEADER_SIZE + lmcp::RREQ_BODY_SIZE> makeRequest(std::uint16_t source,
                                                                                std::uint16_t packetId,
                                                                                std::uint16_t nextHop) {
    std::array<std::uint8_t, lmcp::HEADER_SIZE + lmcp::RREQ_BODY_SIZE> packet{};
    lmcp::PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(lmcp::MessageType::RREQ);
    header.networkId = 0x1234;
    header.sourceId = source;
    header.destinationId = 0xffff;
    header.nextHopId = nextHop;
    header.currentSenderId = source;
    header.hopLimit = 3;
    header.packetId = packetId;
    const lmcp::Rreq body{3, 1, 0};
    TEST_ASSERT_TRUE(lmcp::writeHeader(header, packet.data(), packet.size()));
    TEST_ASSERT_TRUE(lmcp::writeRreq(body, packet.data() + lmcp::HEADER_SIZE,
                                     packet.size() - lmcp::HEADER_SIZE));
    return packet;
}

std::array<std::uint8_t, 32> makeData(std::uint16_t source, std::uint16_t packetId,
                                      std::uint16_t nextHop) {
    std::array<std::uint8_t, 32> packet{};
    lmcp::PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(lmcp::MessageType::DATA);
    header.networkId = 0x1234;
    header.sourceId = source;
    header.destinationId = 3;
    header.nextHopId = nextHop;
    header.currentSenderId = source;
    header.hopLimit = 3;
    header.packetId = packetId;
    TEST_ASSERT_TRUE(lmcp::writeHeader(header, packet.data(), packet.size()));
    return packet;
}

std::array<std::uint8_t, 20> makeReply(std::uint16_t source, std::uint16_t packetId,
                                       std::uint16_t nextHop) {
    std::array<std::uint8_t, 20> packet{};
    lmcp::PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(lmcp::MessageType::RREP);
    header.networkId = 0x1234;
    header.sourceId = source;
    header.destinationId = 3;
    header.nextHopId = nextHop;
    header.currentSenderId = source;
    header.hopLimit = 3;
    header.packetId = packetId;
    TEST_ASSERT_TRUE(lmcp::writeHeader(header, packet.data(), packet.size()));
    return packet;
}

void test_receive_checks_format_and_next_hop_before_duplicates() {
    lmcp::DuplicateRecord records[2]{};
    lmcp::DuplicateCache cache(records, 2, 100);
    lmcp::PacketHeader header{};
    auto packet = makeRequest(1, 7, 0xffff);
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(packet.data(), packet.size(), 0x1234, 2, header)
                     == lmcp::ReceiveCheckResult::Accepted);
    cache.remember(header, 0);
    TEST_ASSERT_TRUE(cache.contains(header, 1));
    auto wrongHop = makeData(1, 8, 2);
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(wrongHop.data(), wrongHop.size(), 0x1234, 3, header)
                     == lmcp::ReceiveCheckResult::WrongNextHop);
    auto broadcastHop = makeReply(1, 9, 0xffff);
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(broadcastHop.data(), broadcastHop.size(), 0x1234, 3, header)
                     == lmcp::ReceiveCheckResult::WrongNextHop);
    auto invalidBroadcast = makeReply(1, 10, 2);
    invalidBroadcast[6] = 0xff;
    invalidBroadcast[7] = 0xff;
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(invalidBroadcast.data(), invalidBroadcast.size(), 0x1234, 2, header)
                     == lmcp::ReceiveCheckResult::WrongNextHop);
    packet[0] = 0x7e;
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(packet.data(), packet.size(), 0x1234, 2, header)
                     == lmcp::ReceiveCheckResult::InvalidPacket);
}

void test_duplicate_cache_replaces_oldest_fixed_entry() {
    lmcp::DuplicateRecord records[2]{};
    lmcp::DuplicateCache cache(records, 2, 10);
    lmcp::PacketHeader header{};
    auto first = makeRequest(1, 1, 0xffff);
    auto second = makeRequest(1, 2, 0xffff);
    auto third = makeRequest(1, 3, 0xffff);
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(first.data(), first.size(), 0x1234, 2, header)
                     == lmcp::ReceiveCheckResult::Accepted);
    cache.remember(header, 0);
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(second.data(), second.size(), 0x1234, 2, header)
                     == lmcp::ReceiveCheckResult::Accepted);
    cache.remember(header, 0);
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(third.data(), third.size(), 0x1234, 2, header)
                     == lmcp::ReceiveCheckResult::Accepted);
    cache.remember(header, 0);
    TEST_ASSERT_TRUE(cache.contains(header, 0));
    lmcp::PacketHeader firstHeader{};
    TEST_ASSERT_TRUE(lmcp::readHeader(first.data(), first.size(), firstHeader));
    TEST_ASSERT_TRUE(!cache.contains(firstHeader, 0));

    cache.remember(firstHeader, 20);
    TEST_ASSERT_TRUE(!cache.contains(firstHeader, 30));
}

void test_expired_slot_does_not_evict_fresh_duplicate() {
    lmcp::DuplicateRecord records[3]{};
    lmcp::DuplicateCache cache(records, 3, 10);
    lmcp::PacketHeader a{}, b{}, c{}, d{}, e{};
    a.sourceId = b.sourceId = c.sourceId = d.sourceId = e.sourceId = 1;
    a.packetId = 1; b.packetId = 2; c.packetId = 3; d.packetId = 4; e.packetId = 5;
    cache.remember(a, 0);
    cache.remember(b, 5);
    cache.remember(c, 5);
    cache.remember(d, 11);
    cache.remember(e, 11);
    TEST_ASSERT_TRUE(cache.contains(d, 11));
    TEST_ASSERT_TRUE(cache.contains(e, 11));
    TEST_ASSERT_FALSE(cache.contains(a, 11));
    cache.clear();
    cache.remember(a, 0xfffffffcu);
    TEST_ASSERT_TRUE(cache.contains(a, 2));
    TEST_ASSERT_FALSE(cache.contains(a, 6));
    TEST_ASSERT_FALSE(cache.contains(a, 0xfffffffcu));
}

void test_packet_id_allocator_waits_after_restart_and_wrap() {
    lmcp::PacketIdAllocator allocator;
    std::uint16_t packetId = 0;
    TEST_ASSERT_FALSE(allocator.allocate(0, packetId));
    TEST_ASSERT_TRUE(allocator.start(100, 10));
    TEST_ASSERT_FALSE(allocator.allocate(109, packetId));
    TEST_ASSERT_TRUE(allocator.allocate(110, packetId));
    TEST_ASSERT_EQUAL_HEX16(0, packetId);
    TEST_ASSERT_TRUE(allocator.allocate(111, packetId));
    TEST_ASSERT_EQUAL_HEX16(1, packetId);
    allocator.reset();
    TEST_ASSERT_TRUE(allocator.start(0, 10));
    TEST_ASSERT_TRUE(allocator.allocate(10, packetId));
    TEST_ASSERT_TRUE(allocator.allocate(0x8000000aU, packetId));

    lmcp::PacketIdAllocator wrapping(0xffff);
    TEST_ASSERT_TRUE(wrapping.start(0, 100));
    TEST_ASSERT_TRUE(wrapping.allocate(100, packetId));
    TEST_ASSERT_EQUAL_HEX16(0xffff, packetId);
    TEST_ASSERT_FALSE(wrapping.allocate(199, packetId));
    TEST_ASSERT_TRUE(wrapping.allocate(200, packetId));
    TEST_ASSERT_EQUAL_HEX16(0, packetId);
    wrapping.reset();
    TEST_ASSERT_FALSE(wrapping.allocate(101, packetId));
    TEST_ASSERT_FALSE(wrapping.start(0, 0x80000000u));
    lmcp::PacketIdAllocator clockWrap;
    TEST_ASSERT_TRUE(clockWrap.start(0xfffffffcu, 10));
    TEST_ASSERT_FALSE(clockWrap.allocate(5, packetId));
    TEST_ASSERT_TRUE(clockWrap.allocate(6, packetId));
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_receive_checks_format_and_next_hop_before_duplicates);
    RUN_TEST(test_duplicate_cache_replaces_oldest_fixed_entry);
    RUN_TEST(test_expired_slot_does_not_evict_fresh_duplicate);
    RUN_TEST(test_packet_id_allocator_waits_after_restart_and_wrap);
    return UNITY_END();
}
