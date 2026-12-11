#pragma once

#include <cstddef>
#include <cstdint>

namespace lmcp {

constexpr std::size_t HEADER_SIZE = 15;
constexpr std::size_t MAX_PACKET_SIZE = 255;
constexpr std::uint8_t PROTOCOL_VERSION = 0x01;

// Message type values are defined in architecture.md §5.
enum class MessageType : std::uint8_t {
    DATA = 0x01,
    DATAI = 0x02,
    AUTHA = 0x03,
    AUTHREP = 0x04,
    AUTHO = 0x05,
    RREQ = 0x06,
    RREP = 0x07,
    ACK = 0x09,
    HACK = 0x0a,
    MODI = 0x0b,
    SRC = 0x0c,
    PING = 0x0d,
    PONG = 0x0e
};

// The result can be used by the application to record why a packet was discarded.
enum class PacketFormatResult : std::uint8_t {
    Ok,
    IncompleteHeader,
    InvalidSize,
    UnsupportedVersion,
    WrongNetwork,
    UnknownMessageType,
    InvalidAddress
};

// Values in the LMCP common header. See architecture.md §3.1.
// The struct itself is never sent over the radio.
struct PacketHeader {
    std::uint8_t version = PROTOCOL_VERSION;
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
// header if buffer is null or too short. Use checkPacketFormat for format checks.
bool readHeader(const std::uint8_t* buffer, std::size_t size, PacketHeader& header);

// Check packet size, version, network, message type and required broadcast addressing
// as in architecture.md §3.4 and §5.
// On success, header receives the parsed header; otherwise it is unchanged.
// Security and duplicate checks are performed separately.
PacketFormatResult checkPacketFormat(const std::uint8_t* buffer, std::size_t size,
                                    std::uint16_t networkId, PacketHeader& header);

} // namespace lmcp
