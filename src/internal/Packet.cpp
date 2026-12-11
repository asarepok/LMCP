#include "Packet.h"

namespace {

// LMCP sends the most significant byte of each 16-bit field first. See architecture.md §3.2.
void writeUint16(std::uint8_t* buffer, std::uint16_t value) {
    buffer[0] = static_cast<std::uint8_t>(value >> 8);
    buffer[1] = static_cast<std::uint8_t>(value);
}

std::uint16_t readUint16(const std::uint8_t* buffer) {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(buffer[0]) << 8) | buffer[1]);
}

} // namespace

namespace lmcp {

bool writeHeader(const PacketHeader& header, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || size < HEADER_SIZE) return false;

    buffer[0] = header.version;
    buffer[1] = header.messageType;
    writeUint16(buffer + 2, header.networkId);
    writeUint16(buffer + 4, header.sourceId);
    writeUint16(buffer + 6, header.destinationId);
    writeUint16(buffer + 8, header.nextHopId);
    writeUint16(buffer + 10, header.currentSenderId);
    buffer[12] = header.hopLimit;
    writeUint16(buffer + 13, header.packetId);
    return true;
}

bool readHeader(const std::uint8_t* buffer, std::size_t size, PacketHeader& header) {
    if (buffer == nullptr || size < HEADER_SIZE) return false;

    header.version = buffer[0];
    header.messageType = buffer[1];
    header.networkId = readUint16(buffer + 2);
    header.sourceId = readUint16(buffer + 4);
    header.destinationId = readUint16(buffer + 6);
    header.nextHopId = readUint16(buffer + 8);
    header.currentSenderId = readUint16(buffer + 10);
    header.hopLimit = buffer[12];
    header.packetId = readUint16(buffer + 13);
    return true;
}

} // namespace lmcp
