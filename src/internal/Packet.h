#pragma once

#include <cstddef>
#include <cstdint>

namespace lmcp {

constexpr std::size_t HEADER_SIZE = 15;

// Values in the LMCP common header. See architecture.md §3.1.
// The struct itself is never sent over the radio.
struct PacketHeader {
    std::uint8_t version;
    std::uint8_t messageType;
    std::uint16_t networkId;
    std::uint16_t sourceId;
    std::uint16_t destinationId;
    std::uint16_t nextHopId;
    std::uint16_t currentSenderId;
    std::uint8_t hopLimit;
    std::uint16_t packetId;
};

// Write the 15-byte header into buffer. Bytes after the header are left unchanged.
// Returns false without changing the buffer if it is null or too short.
bool writeHeader(const PacketHeader& header, std::uint8_t* buffer, std::size_t size);

// Read the first 15 bytes of a packet into header. Returns false without changing
// header if buffer is null or too short. This does not validate the field values.
bool readHeader(const std::uint8_t* buffer, std::size_t size, PacketHeader& header);

} // namespace lmcp
