#include "Messaging.h"
#include "internal/Messages.h"
#include "internal/Packet.h"
#include "internal/Security.h"

#include <cstdint>
#include <cstdio>
#include <cstring>

namespace {
void print(const std::uint8_t* bytes, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i) std::printf("%02x", static_cast<unsigned>(bytes[i]));
    std::putchar('\n');
}

// Fixed keys are only for these test packets, never for a real session.
// Prints a session key record (as the simulation logs it) and two encrypted
// DATA packets with messaging headers: a SUBSCRIBE from 1 to 3 and its OK
// RESPONSE from 3 to 1. See architecture.md §4.3.2 and §8.
int session() {
    std::uint8_t forward[lmcp::SESSION_KEY_SIZE], backward[lmcp::SESSION_KEY_SIZE];
    std::uint8_t value[lmcp::SESSION_VALUE_SIZE];
    for (std::uint8_t i = 0; i < sizeof(forward); ++i) {
        forward[i] = static_cast<std::uint8_t>(0x10 + i);
        backward[i] = static_cast<std::uint8_t>(0x20 + i);
    }
    for (std::uint8_t i = 0; i < sizeof(value); ++i) value[i] = static_cast<std::uint8_t>(0xa0 + i);
    std::uint8_t record[46] = {0x12, 0x34, 0x00, 0x01, 0x00, 0x03};
    std::memcpy(record + 6, value, sizeof(value));
    std::memcpy(record + 14, forward, sizeof(forward));
    std::memcpy(record + 30, backward, sizeof(backward));
    print(record, sizeof(record));

    const std::uint16_t telemetry = lmcp::topicId("telemetry");
    std::uint8_t terms[lmcp::SUBSCRIBE_TERMS_SIZE];
    std::uint8_t answer[1 + lmcp::SUBSCRIBE_TERMS_SIZE] = {0};
    if (!lmcp::writeSubscribeTerms({3000, 8000}, terms, sizeof(terms)) ||
        !lmcp::writeSubscribeTerms({3000, 8000}, answer + 1, sizeof(terms))) return 1;
    struct Message {
        std::uint16_t source, destination;
        lmcp::MessageKind kind;
        const std::uint8_t* content;
        std::size_t size;
        const std::uint8_t (&key)[lmcp::SESSION_KEY_SIZE];
        std::uint32_t counter;
    };
    const Message messages[] = {
        {1, 3, lmcp::MessageKind::Subscribe, terms, sizeof(terms), forward, 5},
        {3, 1, lmcp::MessageKind::Response, answer, sizeof(answer), backward, 9},
    };
    for (const Message& message : messages) {
        lmcp::PacketHeader header{};
        header.messageType = static_cast<std::uint8_t>(lmcp::MessageType::DATA);
        header.networkId = 0x1234;
        header.sourceId = message.source;
        header.destinationId = message.destination;
        header.nextHopId = 2;
        header.currentSenderId = message.source;
        header.hopLimit = 3;
        header.packetId = static_cast<std::uint16_t>(0x0200 + message.counter);
        std::uint8_t application[lmcp::MAX_ENCRYPTED_BODY_SIZE];
        std::size_t applicationSize = 0;
        const lmcp::AppMessage app{message.kind, telemetry, 1, message.content, message.size};
        if (!lmcp::writeAppMessage(app, application, sizeof(application), applicationSize)) return 1;
        const lmcp::Data body{true, application, applicationSize, true};
        std::uint8_t encoded[lmcp::MAX_ENCRYPTED_BODY_SIZE];
        std::uint8_t packet[lmcp::MAX_PACKET_SIZE]{};
        std::size_t size = 0;
        if (!lmcp::writeHeader(header, packet, sizeof(packet)) ||
            !lmcp::writeData(body, encoded, 1 + applicationSize) ||
            !lmcp::encryptPacket(message.key, value, message.counter, encoded, 1 + applicationSize,
                                 packet, sizeof(packet), size)) return 1;
        print(packet, size);
    }
    return 0;
}
} // namespace

// Creates LMCP packet bytes for the radio and Wireshark tests.
int main(int argc, char** argv) {
    if (argc == 2 && std::strcmp(argv[1], "session") == 0) return session();
    if (argc != 2 || (std::strcmp(argv[1], "rreq") != 0 && std::strcmp(argv[1], "data") != 0)) {
        std::fprintf(stderr, "Usage: lmcp_packet_fixture rreq|data|session\n");
        return 1;
    }
    const bool request = std::strcmp(argv[1], "rreq") == 0;
    lmcp::PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(request ? lmcp::MessageType::RREQ : lmcp::MessageType::DATA);
    header.networkId = 0x1234;
    header.sourceId = 1;
    header.destinationId = request ? 0xffff : 3;
    header.nextHopId = request ? 0xffff : 2;
    header.currentSenderId = 1;
    header.hopLimit = 3;
    header.packetId = 0x0100;
    std::uint8_t packet[lmcp::MAX_PACKET_SIZE]{};
    std::size_t size = 0;
    if (!lmcp::writeHeader(header, packet, sizeof(packet))) return 1;
    if (request) {
        const lmcp::Rreq body{3, 1, 0};
        if (!lmcp::writeRreq(body, packet + lmcp::HEADER_SIZE, sizeof(packet) - lmcp::HEADER_SIZE)) return 1;
        size = lmcp::HEADER_SIZE + lmcp::RREQ_BODY_SIZE;
    } else {
        const std::uint8_t key[16]{}, value[8]{};
        const std::uint8_t payload[] = {'h', 'e', 'l', 'l', 'o'};
        const lmcp::Data body{false, payload, sizeof(payload)};
        std::uint8_t encoded[1 + sizeof(payload)];
        if (!lmcp::writeData(body, encoded, sizeof(encoded)) ||
            !lmcp::encryptPacket(key, value, 0, encoded, sizeof(encoded), packet, sizeof(packet), size)) return 1;
    }
    print(packet, size);
    return 0;
}
