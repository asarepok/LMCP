#include "internal/Packet.h"
#include "internal/Messages.h"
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
        TEST_ASSERT_TRUE(lmcp::checkPacketFormat(bytes.data(), 256, 0x1234, decoded) ==
                         lmcp::PacketFormatResult::InvalidSize);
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

void test_authentication_message_bodies() {
    lmcp::AuthA start{};
    start.identity.networkId = 0x1234;
    start.identity.nodeId = 0x5678;
    start.identity.roles = 5;
    start.identity.recordVersion = 0x9abc;
    for (std::size_t i = 0; i < 32; ++i) start.identity.publicSigningKey[i] = static_cast<std::uint8_t>(i);
    for (std::size_t i = 0; i < 64; ++i) start.identity.rootSignature[i] = static_cast<std::uint8_t>(0x40 + i);
    for (std::size_t i = 0; i < 16; ++i) start.challenge[i] = static_cast<std::uint8_t>(0x80 + i);

    std::array<std::uint8_t, lmcp::AUTHREP_BODY_SIZE + 1> expected{};
    const std::uint8_t prefix[] = {0x12, 0x34, 0x56, 0x78, 0x05, 0x9a, 0xbc};
    for (std::size_t i = 0; i < sizeof(prefix); ++i) expected[i] = prefix[i];
    for (std::size_t i = 0; i < 32; ++i) expected[7 + i] = static_cast<std::uint8_t>(i);
    for (std::size_t i = 0; i < 64; ++i) expected[39 + i] = static_cast<std::uint8_t>(0x40 + i);
    for (std::size_t i = 0; i < 16; ++i) expected[103 + i] = static_cast<std::uint8_t>(0x80 + i);
    for (std::size_t i = 0; i < 32; ++i) expected[119 + i] = static_cast<std::uint8_t>(0xa0 + i);
    for (std::size_t i = 0; i < 64; ++i) expected[151 + i] = static_cast<std::uint8_t>(0xc0 + i);

    lmcp::AuthRep reply{};
    reply.identity = start.identity;
    for (std::size_t i = 0; i < 16; ++i) reply.challenge[i] = start.challenge[i];
    for (std::size_t i = 0; i < 32; ++i) reply.temporaryPublicKey[i] = static_cast<std::uint8_t>(0xa0 + i);
    for (std::size_t i = 0; i < 64; ++i) reply.signature[i] = static_cast<std::uint8_t>(0xc0 + i);
    lmcp::AuthO finish{};
    for (std::size_t i = 0; i < 32; ++i) finish.temporaryPublicKey[i] = reply.temporaryPublicKey[i];
    for (std::size_t i = 0; i < 64; ++i) finish.signature[i] = reply.signature[i];

    std::array<std::uint8_t, lmcp::AUTHREP_BODY_SIZE + 1> output{};
    output.fill(0x7e);
    TEST_ASSERT_TRUE(lmcp::writeAuthA(start, output.data(), output.size()));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), output.data(), lmcp::AUTHA_BODY_SIZE);
    TEST_ASSERT_EQUAL_HEX8(0x7e, output[lmcp::AUTHA_BODY_SIZE]);
    lmcp::AuthA decodedStart{};
    TEST_ASSERT_TRUE(lmcp::readAuthA(expected.data(), lmcp::AUTHA_BODY_SIZE, decodedStart));
    TEST_ASSERT_TRUE(lmcp::writeAuthA(decodedStart, output.data(), 119));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), output.data(), lmcp::AUTHA_BODY_SIZE);

    output.fill(0x7e);
    TEST_ASSERT_TRUE(lmcp::writeAuthRep(reply, output.data(), output.size()));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), output.data(), lmcp::AUTHREP_BODY_SIZE);
    TEST_ASSERT_EQUAL_HEX8(0x7e, output[lmcp::AUTHREP_BODY_SIZE]);
    lmcp::AuthRep decodedReply{};
    TEST_ASSERT_TRUE(lmcp::readAuthRep(expected.data(), lmcp::AUTHREP_BODY_SIZE, decodedReply));
    TEST_ASSERT_TRUE(lmcp::writeAuthRep(decodedReply, output.data(), 215));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), output.data(), lmcp::AUTHREP_BODY_SIZE);

    output.fill(0x7e);
    TEST_ASSERT_TRUE(lmcp::writeAuthO(finish, output.data(), output.size()));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data() + 119, output.data(), lmcp::AUTHO_BODY_SIZE);
    TEST_ASSERT_EQUAL_HEX8(0x7e, output[lmcp::AUTHO_BODY_SIZE]);
    lmcp::AuthO decodedFinish{};
    TEST_ASSERT_TRUE(lmcp::readAuthO(expected.data() + 119, lmcp::AUTHO_BODY_SIZE, decodedFinish));
    TEST_ASSERT_TRUE(lmcp::writeAuthO(decodedFinish, output.data(), 96));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data() + 119, output.data(), lmcp::AUTHO_BODY_SIZE);
}

void test_authentication_bodies_reject_short_and_null_buffers() {
    std::array<std::uint8_t, lmcp::AUTHREP_BODY_SIZE> output;
    output.fill(0x7e);
    lmcp::AuthA start{};
    lmcp::AuthRep reply{};
    lmcp::AuthO finish{};
    TEST_ASSERT_FALSE(lmcp::writeAuthA(start, nullptr, lmcp::AUTHA_BODY_SIZE));
    TEST_ASSERT_FALSE(lmcp::writeAuthA(start, output.data(), lmcp::AUTHA_BODY_SIZE - 1));
    TEST_ASSERT_FALSE(lmcp::writeAuthRep(reply, nullptr, lmcp::AUTHREP_BODY_SIZE));
    TEST_ASSERT_FALSE(lmcp::writeAuthRep(reply, output.data(), lmcp::AUTHREP_BODY_SIZE - 1));
    TEST_ASSERT_FALSE(lmcp::writeAuthO(finish, nullptr, lmcp::AUTHO_BODY_SIZE));
    TEST_ASSERT_FALSE(lmcp::writeAuthO(finish, output.data(), lmcp::AUTHO_BODY_SIZE - 1));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, output.data(), output.size());
    start.identity.nodeId = 0x1234;
    reply.identity.nodeId = 0x5678;
    finish.signature[0] = 0xab;
    TEST_ASSERT_FALSE(lmcp::readAuthA(nullptr, lmcp::AUTHA_BODY_SIZE, start));
    TEST_ASSERT_FALSE(lmcp::readAuthA(output.data(), lmcp::AUTHA_BODY_SIZE - 1, start));
    TEST_ASSERT_FALSE(lmcp::readAuthRep(nullptr, lmcp::AUTHREP_BODY_SIZE, reply));
    TEST_ASSERT_FALSE(lmcp::readAuthRep(output.data(), lmcp::AUTHREP_BODY_SIZE - 1, reply));
    TEST_ASSERT_FALSE(lmcp::readAuthO(nullptr, lmcp::AUTHO_BODY_SIZE, finish));
    TEST_ASSERT_FALSE(lmcp::readAuthO(output.data(), lmcp::AUTHO_BODY_SIZE - 1, finish));
    TEST_ASSERT_EQUAL_HEX16(0x1234, start.identity.nodeId);
    TEST_ASSERT_EQUAL_HEX16(0x5678, reply.identity.nodeId);
    TEST_ASSERT_EQUAL_HEX8(0xab, finish.signature[0]);
}

void test_routing_message_bodies() {
    const std::uint8_t requestBytes[] = {0x12, 0x34, 0x89, 0xab, 0xcd, 0xef, 0x05};
    const std::uint8_t replyBytes[] = {0xfe, 0xdc, 0xba, 0x98, 0x07};
    const lmcp::Rreq request{0x1234, 0x89abcdef, 5};
    const lmcp::Rrep reply{0xfedcba98, 7};
    std::array<std::uint8_t, 8> output;
    output.fill(0x7e);
    TEST_ASSERT_TRUE(lmcp::writeRreq(request, output.data(), 7));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(requestBytes, output.data(), 7);
    TEST_ASSERT_EQUAL_HEX8(0x7e, output[7]);
    lmcp::Rreq decodedRequest{};
    TEST_ASSERT_TRUE(lmcp::readRreq(requestBytes, sizeof(requestBytes), decodedRequest));
    TEST_ASSERT_EQUAL_HEX16(0x1234, decodedRequest.destinationId);
    TEST_ASSERT_EQUAL_HEX32(0x89abcdef, decodedRequest.requesterSequenceNumber);
    TEST_ASSERT_EQUAL_HEX8(5, decodedRequest.hopCount);
    output.fill(0x7e);
    TEST_ASSERT_TRUE(lmcp::writeRrep(reply, output.data(), 5));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(replyBytes, output.data(), 5);
    TEST_ASSERT_EQUAL_HEX8(0x7e, output[5]);
    lmcp::Rrep decodedReply{};
    TEST_ASSERT_TRUE(lmcp::readRrep(replyBytes, sizeof(replyBytes), decodedReply));
    TEST_ASSERT_EQUAL_HEX32(0xfedcba98, decodedReply.destinationSequenceNumber);
    TEST_ASSERT_EQUAL_HEX8(7, decodedReply.hopCount);
}

void test_routing_bodies_reject_missing_and_short_buffers() {
    std::array<std::uint8_t, 7> output;
    output.fill(0x7e);
    lmcp::Rreq request{0x1234, 0x89abcdef, 5};
    lmcp::Rrep reply{0xfedcba98, 7};
    TEST_ASSERT_FALSE(lmcp::writeRreq(request, nullptr, 7));
    TEST_ASSERT_FALSE(lmcp::writeRreq(request, output.data(), 6));
    TEST_ASSERT_FALSE(lmcp::writeRrep(reply, nullptr, 5));
    TEST_ASSERT_FALSE(lmcp::writeRrep(reply, output.data(), 4));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, output.data(), output.size());
    TEST_ASSERT_FALSE(lmcp::readRreq(nullptr, 7, request));
    TEST_ASSERT_FALSE(lmcp::readRreq(output.data(), 6, request));
    TEST_ASSERT_FALSE(lmcp::readRrep(nullptr, 5, reply));
    TEST_ASSERT_FALSE(lmcp::readRrep(output.data(), 4, reply));
    TEST_ASSERT_EQUAL_HEX16(0x1234, request.destinationId);
    TEST_ASSERT_EQUAL_HEX32(0x89abcdef, request.requesterSequenceNumber);
    TEST_ASSERT_EQUAL_HEX8(5, request.hopCount);
    TEST_ASSERT_EQUAL_HEX32(0xfedcba98, reply.destinationSequenceNumber);
    TEST_ASSERT_EQUAL_HEX8(7, reply.hopCount);
}

void test_acknowledgement_message_bodies() {
    const std::uint8_t ackBytes[] = {0xab, 0xcd};
    const std::uint8_t hackBytes[] = {0x12, 0x34, 0xab, 0xcd};
    const lmcp::Ack ack{0xabcd};
    const lmcp::Hack hack{0x1234, 0xabcd};
    std::array<std::uint8_t, 5> output;
    output.fill(0x7e);
    TEST_ASSERT_TRUE(lmcp::writeAck(ack, output.data(), 2));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ackBytes, output.data(), 2);
    TEST_ASSERT_EQUAL_HEX8(0x7e, output[2]);
    lmcp::Ack readAck{};
    TEST_ASSERT_TRUE(lmcp::readAck(ackBytes, sizeof(ackBytes), readAck));
    TEST_ASSERT_EQUAL_HEX16(0xabcd, readAck.originalPacketId);
    output.fill(0x7e);
    TEST_ASSERT_TRUE(lmcp::writeHack(hack, output.data(), 4));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(hackBytes, output.data(), 4);
    TEST_ASSERT_EQUAL_HEX8(0x7e, output[4]);
    lmcp::Hack readHack{};
    TEST_ASSERT_TRUE(lmcp::readHack(hackBytes, sizeof(hackBytes), readHack));
    TEST_ASSERT_EQUAL_HEX16(0x1234, readHack.originalSourceId);
    TEST_ASSERT_EQUAL_HEX16(0xabcd, readHack.originalPacketId);
}

void test_acknowledgement_bodies_reject_missing_and_short_buffers() {
    std::array<std::uint8_t, 4> output;
    output.fill(0x7e);
    lmcp::Ack ack{0xabcd};
    lmcp::Hack hack{0x1234, 0xabcd};
    TEST_ASSERT_FALSE(lmcp::writeAck(ack, nullptr, 2));
    TEST_ASSERT_FALSE(lmcp::writeAck(ack, output.data(), 1));
    TEST_ASSERT_FALSE(lmcp::writeHack(hack, nullptr, 4));
    TEST_ASSERT_FALSE(lmcp::writeHack(hack, output.data(), 3));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, output.data(), output.size());
    TEST_ASSERT_FALSE(lmcp::readAck(nullptr, 2, ack));
    TEST_ASSERT_FALSE(lmcp::readAck(output.data(), 1, ack));
    TEST_ASSERT_FALSE(lmcp::readHack(nullptr, 4, hack));
    TEST_ASSERT_FALSE(lmcp::readHack(output.data(), 3, hack));
    TEST_ASSERT_EQUAL_HEX16(0xabcd, ack.originalPacketId);
    TEST_ASSERT_EQUAL_HEX16(0x1234, hack.originalSourceId);
    TEST_ASSERT_EQUAL_HEX16(0xabcd, hack.originalPacketId);
}

void test_pong_body() {
    const std::uint8_t expected[] = {0xab, 0xcd};
    std::array<std::uint8_t, 3> bytes{{0x7e, 0x7e, 0x7e}};
    lmcp::Pong pong{0xabcd};
    TEST_ASSERT_TRUE(lmcp::writePong(pong, bytes.data(), 2));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, bytes.data(), 2);
    TEST_ASSERT_EQUAL_HEX8(0x7e, bytes[2]);
    lmcp::Pong decoded{};
    TEST_ASSERT_TRUE(lmcp::readPong(expected, sizeof(expected), decoded));
    TEST_ASSERT_EQUAL_HEX16(0xabcd, decoded.pingPacketId);
    bytes.fill(0x7e);
    TEST_ASSERT_FALSE(lmcp::writePong(pong, nullptr, 2));
    TEST_ASSERT_FALSE(lmcp::writePong(pong, bytes.data(), 1));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, bytes.data(), bytes.size());
    TEST_ASSERT_FALSE(lmcp::readPong(nullptr, 2, decoded));
    TEST_ASSERT_FALSE(lmcp::readPong(bytes.data(), 1, decoded));
    TEST_ASSERT_EQUAL_HEX16(0xabcd, decoded.pingPacketId);
    TEST_ASSERT_EQUAL_UINT(0, lmcp::PING_BODY_SIZE);
}

void test_data_bodies() {
    const std::uint8_t payload[] = {0x12, 0x34, 0x56};
    const std::uint8_t expected[] = {1, 0x12, 0x34, 0x56};
    lmcp::Data data{true, payload, sizeof(payload)};
    std::array<std::uint8_t, 225> bytes{};
    bytes.fill(0x7e);
    TEST_ASSERT_TRUE(lmcp::writeData(data, bytes.data(), 4));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, bytes.data(), sizeof(expected));
    TEST_ASSERT_EQUAL_HEX8(0x7e, bytes[4]);
    lmcp::Data decoded{};
    TEST_ASSERT_TRUE(lmcp::readData(expected, sizeof(expected), decoded));
    TEST_ASSERT_TRUE(decoded.acknowledgementRequested);
    TEST_ASSERT_EQUAL_UINT(sizeof(payload), decoded.size);
    TEST_ASSERT_EQUAL_PTR(expected + 1, decoded.data);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, decoded.data, decoded.size);
    data.acknowledgementRequested = false;
    TEST_ASSERT_TRUE(lmcp::writeData(data, bytes.data(), 4));
    TEST_ASSERT_EQUAL_HEX8(0, bytes[0]);
    TEST_ASSERT_TRUE(lmcp::readData(bytes.data(), 4, decoded));
    TEST_ASSERT_FALSE(decoded.acknowledgementRequested);
    // Flags bit 1 marks an application messaging header. See §5.6.1 and §8.1.
    lmcp::Data messaging{true, payload, sizeof(payload), true};
    TEST_ASSERT_TRUE(lmcp::writeData(messaging, bytes.data(), 4));
    TEST_ASSERT_EQUAL_HEX8(3, bytes[0]);
    TEST_ASSERT_TRUE(lmcp::readData(bytes.data(), 4, decoded));
    TEST_ASSERT_TRUE(decoded.messaging);
    TEST_ASSERT_TRUE(decoded.acknowledgementRequested);
    bytes[0] = 4;
    TEST_ASSERT_FALSE(lmcp::readData(bytes.data(), 4, decoded));
    lmcp::Data empty{false, nullptr, 0};
    TEST_ASSERT_TRUE(lmcp::writeData(empty, bytes.data(), 1));
    TEST_ASSERT_TRUE(lmcp::readData(bytes.data(), 1, decoded));
    TEST_ASSERT_EQUAL_UINT(0, decoded.size);

    std::array<std::uint8_t, lmcp::MAX_APPLICATION_DATA_SIZE> maxPayload{};
    maxPayload.fill(0xa5);
    lmcp::Data maximum{false, maxPayload.data(), maxPayload.size()};
    TEST_ASSERT_TRUE(lmcp::writeData(maximum, bytes.data(), 224));
    TEST_ASSERT_TRUE(lmcp::readData(bytes.data(), 224, decoded));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(maxPayload.data(), decoded.data, maxPayload.size());
    TEST_ASSERT_EQUAL_UINT(maxPayload.size(), decoded.size);
    bytes[0] = 0x10; bytes[1] = 0x20; bytes[2] = 0x30;
    lmcp::Data overlap{true, bytes.data(), 3};
    TEST_ASSERT_TRUE(lmcp::writeData(overlap, bytes.data(), 4));
    const std::uint8_t overlapExpected[] = {1, 0x10, 0x20, 0x30};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(overlapExpected, bytes.data(), sizeof(overlapExpected));
}

void test_data_body_rejects_invalid_input() {
    std::array<std::uint8_t, 225> bytes;
    bytes.fill(0x7e);
    const std::uint8_t payload[] = {0x12, 0x34};
    const lmcp::Data data{true, payload, 2};
    const lmcp::Data missing{false, nullptr, 1};
    const lmcp::Data tooLarge{false, payload, 224};
    TEST_ASSERT_FALSE(lmcp::writeData(data, nullptr, 3));
    TEST_ASSERT_FALSE(lmcp::writeData(data, bytes.data(), 2));
    TEST_ASSERT_FALSE(lmcp::writeData(missing, bytes.data(), bytes.size()));
    TEST_ASSERT_FALSE(lmcp::writeData(tooLarge, bytes.data(), bytes.size()));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, bytes.data(), bytes.size());
    lmcp::Data decoded{true, payload, 2};
    TEST_ASSERT_FALSE(lmcp::readData(nullptr, 1, decoded));
    TEST_ASSERT_FALSE(lmcp::readData(bytes.data(), 0, decoded));
    bytes[0] = 0;
    TEST_ASSERT_FALSE(lmcp::readData(bytes.data(), bytes.size(), decoded));
    bytes[0] = 0x7e;
    TEST_ASSERT_FALSE(lmcp::readData(bytes.data(), 1, decoded));
    TEST_ASSERT_TRUE(decoded.acknowledgementRequested);
    TEST_ASSERT_EQUAL_PTR(payload, decoded.data);
    TEST_ASSERT_EQUAL_UINT(2, decoded.size);
}

void test_packet_encryption() {
    std::uint8_t key[16], session[8];
    for (std::size_t i = 0; i < sizeof(key); ++i) key[i] = static_cast<std::uint8_t>(i);
    for (std::size_t i = 0; i < sizeof(session); ++i) session[i] = static_cast<std::uint8_t>(i + 16);
    const std::uint8_t headerBytes[] = {0x01,0x01,0x12,0x34,0x00,0x01,0x00,0x02,
                                        0x00,0x03,0x00,0x01,0x05,0x10,0x20};
    const std::uint8_t plain[] = {0x01,0xde,0xad,0xbe,0xef};
    // Expected ciphertext and tag calculated independently using AES-128-CCM.
    const std::uint8_t expected[] = {0x55,0x0d,0x4f,0x1d,0x29,0x0a,0x0b,0x0c,0x0d,
                                     0x5a,0x60,0xf5,0x26,0xda,0x7f,0x0f,0x51,0x12,0xeb,0xfb,0x4e};
    std::array<std::uint8_t, 256> packet{};
    for (std::size_t i = 0; i < sizeof(headerBytes); ++i) packet[i] = headerBytes[i];
    std::size_t packetSize = 0;
    TEST_ASSERT_TRUE(lmcp::encryptPacket(key, session, 0x0a0b0c0d, plain, sizeof(plain),
                                         packet.data(), packet.size(), packetSize));
    TEST_ASSERT_EQUAL_UINT(36, packetSize);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(headerBytes, packet.data(), sizeof(headerBytes));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, packet.data() + 15, sizeof(expected));
    std::array<std::uint8_t, 36> inPlace{};
    for (std::size_t i = 0; i < sizeof(headerBytes); ++i) inPlace[i] = headerBytes[i];
    for (std::size_t i = 0; i < sizeof(plain); ++i) inPlace[15 + i] = plain[i];
    std::size_t inPlaceSize = 0;
    TEST_ASSERT_TRUE(lmcp::encryptPacket(key, session, 0x0a0b0c0d, inPlace.data() + 15,
                                         sizeof(plain), inPlace.data(), inPlace.size(), inPlaceSize));
    TEST_ASSERT_EQUAL_UINT(36, inPlaceSize);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, inPlace.data() + 15, sizeof(expected));
    std::array<std::uint8_t, 224> decoded{};
    std::size_t decodedSize = 0;
    std::uint32_t counter = 0;
    TEST_ASSERT_TRUE(lmcp::decryptPacket(key, session, packet.data(), packetSize, decoded.data(),
                                         decoded.size(), decodedSize, counter));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(plain, decoded.data(), sizeof(plain));
    TEST_ASSERT_EQUAL_UINT(sizeof(plain), decodedSize);
    TEST_ASSERT_EQUAL_HEX32(0x0a0b0c0d, counter);

    for (std::size_t i : {0u, 1u, 2u, 4u, 6u, 13u, 15u, 20u, 24u}) {
        packet[i] ^= 1;
        decoded.fill(0x7e); decodedSize = 99; counter = 0x12345678;
        TEST_ASSERT_FALSE(lmcp::decryptPacket(key, session, packet.data(), packetSize, decoded.data(),
                                             decoded.size(), decodedSize, counter));
        TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, decoded.data(), decoded.size());
        TEST_ASSERT_EQUAL_UINT(99, decodedSize);
        TEST_ASSERT_EQUAL_HEX32(0x12345678, counter);
        packet[i] ^= 1;
    }
    for (std::size_t i = 8; i <= 12; ++i) packet[i] ^= 1;
    TEST_ASSERT_TRUE(lmcp::decryptPacket(key, session, packet.data(), packetSize, decoded.data(),
                                         decoded.size(), decodedSize, counter));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(plain, decoded.data(), sizeof(plain));
    session[0] ^= 1;
    decoded.fill(0x7e); decodedSize = 99; counter = 0x12345678;
    TEST_ASSERT_FALSE(lmcp::decryptPacket(key, session, packet.data(), packetSize, decoded.data(),
                                          decoded.size(), decodedSize, counter));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, decoded.data(), decoded.size());
    TEST_ASSERT_EQUAL_UINT(99, decodedSize);
    TEST_ASSERT_EQUAL_HEX32(0x12345678, counter);
    session[0] ^= 1;
    key[0] ^= 1;
    TEST_ASSERT_FALSE(lmcp::decryptPacket(key, session, packet.data(), packetSize, decoded.data(),
                                         decoded.size(), decodedSize, counter));
}

void test_packet_encryption_boundaries() {
    const std::uint8_t key[16]{}, session[8]{};
    std::array<std::uint8_t, 256> packet{}, body{};
    body.fill(0xa5);
    std::size_t packetSize = 99, bodySize = 99;
    std::uint32_t counter = 99;
    TEST_ASSERT_FALSE(lmcp::encryptPacket(key, session, 1, body.data(), 225,
                                          packet.data(), packet.size(), packetSize));
    TEST_ASSERT_FALSE(lmcp::encryptPacket(key, session, 1, body.data(), 224,
                                          packet.data(), 254, packetSize));
    TEST_ASSERT_EQUAL_UINT(99, packetSize);
    TEST_ASSERT_TRUE(lmcp::encryptPacket(key, session, 1, body.data(), 224,
                                         packet.data(), 255, packetSize));
    TEST_ASSERT_EQUAL_UINT(255, packetSize);
    TEST_ASSERT_FALSE(lmcp::decryptPacket(key, session, packet.data(), packetSize, body.data(),
                                          223, bodySize, counter));
    body.fill(0x7e);
    TEST_ASSERT_TRUE(lmcp::decryptPacket(key, session, packet.data(), packetSize, body.data(),
                                         224, bodySize, counter));
    TEST_ASSERT_EQUAL_UINT(224, bodySize);
    TEST_ASSERT_EACH_EQUAL_HEX8(0xa5, body.data(), 224);
    TEST_ASSERT_TRUE(lmcp::decryptPacket(key, session, packet.data(), packetSize, packet.data() + 15,
                                         224, bodySize, counter));
    TEST_ASSERT_EACH_EQUAL_HEX8(0xa5, packet.data() + 15, 224);
    TEST_ASSERT_TRUE(lmcp::encryptPacket(key, session, 2, nullptr, 0,
                                         packet.data(), packet.size(), packetSize));
    TEST_ASSERT_EQUAL_UINT(31, packetSize);
    TEST_ASSERT_TRUE(lmcp::decryptPacket(key, session, packet.data(), packetSize, nullptr, 0, bodySize, counter));
    TEST_ASSERT_EQUAL_UINT(0, bodySize);
    TEST_ASSERT_FALSE(lmcp::decryptPacket(key, session, packet.data(), 30, nullptr, 0, bodySize, counter));
    TEST_ASSERT_FALSE(lmcp::decryptPacket(key, session, packet.data(), 256, body.data(), body.size(), bodySize, counter));
}

void test_session_counters() {
    lmcp::SendCounter sender(0xfffffffe);
    std::uint32_t sent = 0;
    TEST_ASSERT_TRUE(sender.take(sent));
    TEST_ASSERT_EQUAL_HEX32(0xfffffffe, sent);
    TEST_ASSERT_TRUE(sender.take(sent));
    TEST_ASSERT_EQUAL_HEX32(0xffffffff, sent);
    TEST_ASSERT_FALSE(sender.take(sent));
    TEST_ASSERT_EQUAL_HEX32(0xffffffff, sent);

    std::uint8_t storage[2]{};
    lmcp::CounterWindow window(storage, sizeof(storage));
    TEST_ASSERT_TRUE(window.isAvailable());
    TEST_ASSERT_TRUE(window.recordAuthenticated(10) == lmcp::ReceivedCounter::New);
    TEST_ASSERT_TRUE(window.recordAuthenticated(10) == lmcp::ReceivedCounter::Repeated);
    TEST_ASSERT_TRUE(window.recordAuthenticated(8) == lmcp::ReceivedCounter::New);
    TEST_ASSERT_TRUE(window.recordAuthenticated(8) == lmcp::ReceivedCounter::Repeated);
    TEST_ASSERT_TRUE(window.recordAuthenticated(20) == lmcp::ReceivedCounter::New);
    TEST_ASSERT_TRUE(window.recordAuthenticated(8) == lmcp::ReceivedCounter::Repeated);
    TEST_ASSERT_TRUE(window.recordAuthenticated(4) == lmcp::ReceivedCounter::TooOld);
    TEST_ASSERT_TRUE(window.recordAuthenticated(5) == lmcp::ReceivedCounter::New);
    TEST_ASSERT_TRUE(window.recordAuthenticated(36) == lmcp::ReceivedCounter::New);
    TEST_ASSERT_TRUE(window.recordAuthenticated(20) == lmcp::ReceivedCounter::TooOld);
    window.clear();
    TEST_ASSERT_TRUE(window.recordAuthenticated(0xffffffff) == lmcp::ReceivedCounter::New);
    TEST_ASSERT_TRUE(window.recordAuthenticated(0) == lmcp::ReceivedCounter::TooOld);
    lmcp::CounterWindow missing(nullptr, 1);
    TEST_ASSERT_FALSE(missing.isAvailable());
    TEST_ASSERT_TRUE(missing.recordAuthenticated(1) == lmcp::ReceivedCounter::Unavailable);
}

void test_tracked_packet_requires_authentication() {
    const std::uint8_t key[16]{}, session[8]{};
    const std::uint8_t plain[] = {0x01, 0x55};
    std::array<std::uint8_t, 64> packet{};
    std::uint8_t storage[1]{};
    lmcp::CounterWindow window(storage, sizeof(storage));
    std::array<std::uint8_t, 8> output{};
    std::size_t packetSize = 0, bodySize = 77;
    std::uint32_t counter = 77;
    TEST_ASSERT_TRUE(lmcp::encryptPacket(key, session, 100, plain, sizeof(plain),
                                         packet.data(), packet.size(), packetSize));
    packet[packetSize - 1] ^= 1;
    output.fill(0x7e);
    TEST_ASSERT_TRUE(lmcp::decryptTrackedPacket(key, session, window, packet.data(), packetSize,
                     output.data(), output.size(), bodySize, counter) == lmcp::ProtectedPacketResult::Invalid);
    TEST_ASSERT_EQUAL_UINT(77, bodySize);
    TEST_ASSERT_EQUAL_UINT32(77, counter);
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, output.data(), output.size());
    packet[packetSize - 1] ^= 1;
    TEST_ASSERT_TRUE(lmcp::decryptTrackedPacket(key, session, window, packet.data(), packetSize,
                     output.data(), output.size(), bodySize, counter) == lmcp::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(plain, output.data(), sizeof(plain));
    TEST_ASSERT_EQUAL_UINT32(100, counter);
    // A forged high counter must not move the accepted range.
    packet[15 + sizeof(plain)] = 0x80;
    TEST_ASSERT_TRUE(lmcp::decryptTrackedPacket(key, session, window, packet.data(), packetSize,
                     output.data(), output.size(), bodySize, counter) == lmcp::ProtectedPacketResult::Invalid);
    packet[15 + sizeof(plain)] = 0;
    TEST_ASSERT_TRUE(lmcp::decryptTrackedPacket(key, session, window, packet.data(), packetSize,
                     output.data(), output.size(), bodySize, counter) == lmcp::ProtectedPacketResult::Repeated);
    packet[packetSize - 1] ^= 1;
    TEST_ASSERT_TRUE(lmcp::decryptTrackedPacket(key, session, window, packet.data(), packetSize,
                     output.data(), output.size(), bodySize, counter) == lmcp::ProtectedPacketResult::Invalid);
    packet[packetSize - 1] ^= 1;
    TEST_ASSERT_TRUE(lmcp::decryptTrackedPacket(key, session, window, packet.data(), packetSize,
                     output.data(), output.size(), bodySize, counter) == lmcp::ProtectedPacketResult::Repeated);
    TEST_ASSERT_TRUE(lmcp::encryptPacket(key, session, 109, plain, sizeof(plain),
                                         packet.data(), packet.size(), packetSize));
    TEST_ASSERT_TRUE(lmcp::decryptTrackedPacket(key, session, window, packet.data(), packetSize,
                     output.data(), output.size(), bodySize, counter) == lmcp::ProtectedPacketResult::Accepted);
    TEST_ASSERT_TRUE(lmcp::encryptPacket(key, session, 100, plain, sizeof(plain),
                                         packet.data(), packet.size(), packetSize));
    output.fill(0x7e); bodySize = 77; counter = 77;
    TEST_ASSERT_TRUE(lmcp::decryptTrackedPacket(key, session, window, packet.data(), packetSize,
                     output.data(), output.size(), bodySize, counter) == lmcp::ProtectedPacketResult::TooOld);
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, output.data(), output.size());
    TEST_ASSERT_EQUAL_UINT(77, bodySize);
    TEST_ASSERT_EQUAL_UINT32(77, counter);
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
    RUN_TEST(test_authentication_message_bodies);
    RUN_TEST(test_authentication_bodies_reject_short_and_null_buffers);
    RUN_TEST(test_routing_message_bodies);
    RUN_TEST(test_routing_bodies_reject_missing_and_short_buffers);
    RUN_TEST(test_acknowledgement_message_bodies);
    RUN_TEST(test_acknowledgement_bodies_reject_missing_and_short_buffers);
    RUN_TEST(test_pong_body);
    RUN_TEST(test_data_bodies);
    RUN_TEST(test_data_body_rejects_invalid_input);
    RUN_TEST(test_packet_encryption);
    RUN_TEST(test_packet_encryption_boundaries);
    RUN_TEST(test_session_counters);
    RUN_TEST(test_tracked_packet_requires_authentication);
    return UNITY_END();
}
