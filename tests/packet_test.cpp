#include "internal/Packet.h"
#include "unity.h"

#include <array>
#include <cstdint>

namespace {

const lmcp::PacketHeader header = {
    lmcp::PROTOCOL_VERSION, 0x06, 0x1234, 0x0001, 0xffff, 0xffff, 0xabcd, 0x05, 0x1020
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

void test_new_header_uses_current_protocol_version() {
    const lmcp::PacketHeader newHeader{};
    TEST_ASSERT_EQUAL_HEX8(lmcp::PROTOCOL_VERSION, newHeader.version);
}

void prepare_packet(std::array<std::uint8_t, 256>& bytes, lmcp::MessageType type, bool broadcast) {
    bytes.fill(0);
    lmcp::PacketHeader packetHeader{};
    packetHeader.messageType = static_cast<std::uint8_t>(type);
    packetHeader.networkId = 0x1234;
    packetHeader.sourceId = 1;
    packetHeader.destinationId = broadcast ? 0xffff : 3;
    packetHeader.nextHopId = broadcast ? 0xffff : 2;
    packetHeader.currentSenderId = 1;
    packetHeader.hopLimit = 3;
    packetHeader.packetId = 5;
    TEST_ASSERT_TRUE(lmcp::writeHeader(packetHeader, bytes.data(), bytes.size()));
}

void test_fixed_message_sizes() {
    struct Case { lmcp::MessageType type; std::size_t size; bool broadcast; };
    const Case cases[] = {
        {lmcp::MessageType::AUTHA, 134, false}, {lmcp::MessageType::AUTHREP, 230, false},
        {lmcp::MessageType::AUTHO, 111, false}, {lmcp::MessageType::RREQ, 22, true},
        {lmcp::MessageType::RREP, 20, false}, {lmcp::MessageType::ACK, 33, false},
        {lmcp::MessageType::HACK, 19, false}, {lmcp::MessageType::MODI, 118, true},
        {lmcp::MessageType::PING, 31, false}, {lmcp::MessageType::PONG, 33, false}
    };
    std::array<std::uint8_t, 256> bytes{};
    for (const auto& item : cases) {
        prepare_packet(bytes, item.type, item.broadcast);
        lmcp::PacketHeader decoded{};
        TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), item.size, 0x1234, decoded) ==
                         lmcp::PacketFormatResult::Ok);
        TEST_ASSERT_EQUAL_HEX8(static_cast<std::uint8_t>(item.type), decoded.messageType);
        TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), item.size - 1, 0x1234, decoded) ==
                         lmcp::PacketFormatResult::InvalidSize);
        TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), item.size + 1, 0x1234, decoded) ==
                         lmcp::PacketFormatResult::InvalidSize);
    }
}

void test_application_data_size_and_address() {
    std::array<std::uint8_t, 256> bytes{};
    for (auto type : {lmcp::MessageType::DATA, lmcp::MessageType::DATAI}) {
        prepare_packet(bytes, type, false);
        lmcp::PacketHeader decoded{};
        TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 31, 0x1234, decoded) ==
                         lmcp::PacketFormatResult::InvalidSize);
        TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 32, 0x1234, decoded) ==
                         lmcp::PacketFormatResult::Ok);
        TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 255, 0x1234, decoded) ==
                         lmcp::PacketFormatResult::Ok);
        bytes[8] = 0xff;
        bytes[9] = 0xff;
        TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 32, 0x1234, decoded) ==
                         lmcp::PacketFormatResult::InvalidAddress);
        prepare_packet(bytes, type, true);
        TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 32, 0x1234, decoded) ==
                         lmcp::PacketFormatResult::InvalidAddress);
    }
}

void test_src_size_follows_node_count() {
    std::array<std::uint8_t, 256> bytes{};
    prepare_packet(bytes, lmcp::MessageType::SRC, true);
    lmcp::PacketHeader decoded{};
    TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 122, 0x1234, decoded) ==
                     lmcp::PacketFormatResult::InvalidSize);
    bytes[122] = 1;
    TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 189, 0x1234, decoded) ==
                     lmcp::PacketFormatResult::InvalidSize);
    bytes[122] = 2;
    TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 191, 0x1234, decoded) ==
                     lmcp::PacketFormatResult::Ok);
    TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 192, 0x1234, decoded) ==
                     lmcp::PacketFormatResult::InvalidSize);
}

void test_rejects_invalid_version_network_and_type() {
    std::array<std::uint8_t, 256> bytes{};
    prepare_packet(bytes, lmcp::MessageType::PING, false);
    lmcp::PacketHeader decoded{};
    decoded.packetId = 0xbeef;
    TEST_ASSERT_TRUE(lmcp::checkPacketFormat(nullptr, 31, 0x1234, decoded) ==
                     lmcp::PacketFormatResult::IncompleteHeader);
    TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 14, 0x1234, decoded) ==
                     lmcp::PacketFormatResult::IncompleteHeader);
    bytes[0] = 0x02;
    TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 30, 0x1234, decoded) ==
                     lmcp::PacketFormatResult::InvalidSize);
    TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 31, 0x1234, decoded) ==
                     lmcp::PacketFormatResult::UnsupportedVersion);
    bytes[0] = lmcp::PROTOCOL_VERSION;
    TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 31, 0x4321, decoded) ==
                     lmcp::PacketFormatResult::WrongNetwork);
    bytes[1] = 0x08;
    TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 31, 0x1234, decoded) ==
                     lmcp::PacketFormatResult::UnknownMessageType);
    TEST_ASSERT_EQUAL_HEX16(0xbeef, decoded.packetId);
}

void test_broadcast_messages_require_broadcast_addresses() {
    std::array<std::uint8_t, 256> bytes{};
    const lmcp::MessageType types[] = {lmcp::MessageType::RREQ, lmcp::MessageType::MODI};
    const std::size_t sizes[] = {22, 118};
    for (std::size_t i = 0; i < 2; ++i) {
        prepare_packet(bytes, types[i], false);
        lmcp::PacketHeader decoded{};
        TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), sizes[i], 0x1234, decoded) ==
                         lmcp::PacketFormatResult::InvalidAddress);
    }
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
    RUN_TEST(test_new_header_uses_current_protocol_version);
    RUN_TEST(test_fixed_message_sizes);
    RUN_TEST(test_application_data_size_and_address);
    RUN_TEST(test_src_size_follows_node_count);
    RUN_TEST(test_rejects_invalid_version_network_and_type);
    RUN_TEST(test_broadcast_messages_require_broadcast_addresses);
    return UNITY_END();
}
