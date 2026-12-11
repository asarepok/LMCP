#include "internal/Packet.h"
#include "unity.h"

#include <array>
#include <cstdint>

namespace {

const lmcp::PacketHeader header = {
    0x01, 0x06, 0x1234, 0x0001, 0xffff, 0xffff, 0xabcd, 0x05, 0x1020
};
const std::array<std::uint8_t, lmcp::HEADER_SIZE> encoded = {
    0x01, 0x06, 0x12, 0x34, 0x00, 0x01, 0xff, 0xff,
    0xff, 0xff, 0xab, 0xcd, 0x05, 0x10, 0x20
};

void test_writes_header_in_wire_order() {
    std::array<std::uint8_t, lmcp::HEADER_SIZE + 1> bytes{};
    bytes.back() = 0x7e;
    TEST_ASSERT_TRUE(lmcp::writeHeader(header, bytes.data(), bytes.size()));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(encoded.data(), bytes.data(), encoded.size());
    TEST_ASSERT_EQUAL_HEX8(0x7e, bytes.back());
}

void test_reads_header_fields() {
    lmcp::PacketHeader decoded{};
    TEST_ASSERT_TRUE(lmcp::readHeader(encoded.data(), encoded.size(), decoded));
    TEST_ASSERT_EQUAL_HEX8(header.version, decoded.version);
    TEST_ASSERT_EQUAL_HEX8(header.messageType, decoded.messageType);
    TEST_ASSERT_EQUAL_HEX16(header.networkId, decoded.networkId);
    TEST_ASSERT_EQUAL_HEX16(header.sourceId, decoded.sourceId);
    TEST_ASSERT_EQUAL_HEX16(header.destinationId, decoded.destinationId);
    TEST_ASSERT_EQUAL_HEX16(header.nextHopId, decoded.nextHopId);
    TEST_ASSERT_EQUAL_HEX16(header.currentSenderId, decoded.currentSenderId);
    TEST_ASSERT_EQUAL_HEX8(header.hopLimit, decoded.hopLimit);
    TEST_ASSERT_EQUAL_HEX16(header.packetId, decoded.packetId);
}

void test_short_write_does_not_change_buffer() {
    std::array<std::uint8_t, lmcp::HEADER_SIZE> bytes;
    bytes.fill(0x7e);
    TEST_ASSERT_FALSE(lmcp::writeHeader(header, bytes.data(), bytes.size() - 1));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, bytes.data(), bytes.size());
}

void test_rejects_missing_or_short_buffers() {
    lmcp::PacketHeader decoded{};
    TEST_ASSERT_FALSE(lmcp::writeHeader(header, nullptr, lmcp::HEADER_SIZE));
    TEST_ASSERT_FALSE(lmcp::readHeader(nullptr, lmcp::HEADER_SIZE, decoded));
    TEST_ASSERT_FALSE(lmcp::readHeader(encoded.data(), encoded.size() - 1, decoded));
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_writes_header_in_wire_order);
    RUN_TEST(test_reads_header_fields);
    RUN_TEST(test_short_write_does_not_change_buffer);
    RUN_TEST(test_rejects_missing_or_short_buffers);
    return UNITY_END();
}
