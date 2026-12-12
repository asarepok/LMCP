#include "internal/Messages.h"
#include "internal/Packet.h"
#include "internal/Security.h"

#include <cstdint>
#include <cstdio>
#include <cstring>

// Creates LMCP packet bytes for the radio and Wireshark tests.
int main(int argc, char** argv) {
    if (argc != 2 || (std::strcmp(argv[1], "rreq") != 0 && std::strcmp(argv[1], "data") != 0)) {
        std::fprintf(stderr, "Usage: lmcp_packet_fixture rreq|data\n");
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
        // Fixed keys are only for this test packet, never for a real session.
        const std::uint8_t key[16]{}, value[8]{};
        const std::uint8_t payload[] = {'h', 'e', 'l', 'l', 'o'};
        const lmcp::Data body{false, payload, sizeof(payload)};
        std::uint8_t encoded[1 + sizeof(payload)];
        if (!lmcp::writeData(body, encoded, sizeof(encoded)) ||
            !lmcp::encryptPacket(key, value, 0, encoded, sizeof(encoded), packet, sizeof(packet), size)) return 1;
    }
    for (std::size_t i = 0; i < size; ++i) std::printf("%02x", static_cast<unsigned>(packet[i]));
    std::putchar('\n');
    return 0;
}
