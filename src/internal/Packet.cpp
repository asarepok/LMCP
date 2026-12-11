#include "Packet.h"
#include "ByteOrder.h"

namespace {

// Packet sizes and the SRC node-count position come from architecture.md §5.
bool hasValidSize(lmcp::MessageType type, const std::uint8_t* buffer, std::size_t size,
                  bool& knownType) {
    knownType = true;
    switch (type) {
        case lmcp::MessageType::DATA:
        case lmcp::MessageType::DATAI:
            return size >= 32;
        case lmcp::MessageType::AUTHA:   return size == 134;
        case lmcp::MessageType::AUTHREP: return size == 230;
        case lmcp::MessageType::AUTHO:   return size == 111;
        case lmcp::MessageType::RREQ:    return size == 22;
        case lmcp::MessageType::RREP:    return size == 20;
        case lmcp::MessageType::ACK:     return size == 33;
        case lmcp::MessageType::HACK:    return size == 19;
        case lmcp::MessageType::MODI:    return size == 118;
        case lmcp::MessageType::PING:    return size == 31;
        case lmcp::MessageType::PONG:    return size == 33;
        case lmcp::MessageType::SRC: {
            constexpr std::size_t nodeCountOffset = 15 + 4 + 103;
            constexpr std::size_t baseSize = 187;
            if (size < baseSize) return false;
            const std::uint8_t nodeCount = buffer[nodeCountOffset];
            return nodeCount >= 2 && size == baseSize + 2 * static_cast<std::size_t>(nodeCount);
        }
        default:
            // Unknown types are reported after the version and network checks.
            knownType = false;
            return true;
    }
}

} // namespace

namespace lmcp {

bool writeHeader(const PacketHeader& header, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || size < HEADER_SIZE) return false;

    buffer[0] = header.version;
    buffer[1] = header.messageType;
    detail::writeUint16(buffer + 2, header.networkId);
    detail::writeUint16(buffer + 4, header.sourceId);
    detail::writeUint16(buffer + 6, header.destinationId);
    detail::writeUint16(buffer + 8, header.nextHopId);
    detail::writeUint16(buffer + 10, header.currentSenderId);
    buffer[12] = header.hopLimit;
    detail::writeUint16(buffer + 13, header.packetId);
    return true;
}

bool readHeader(const std::uint8_t* buffer, std::size_t size, PacketHeader& header) {
    if (buffer == nullptr || size < HEADER_SIZE) return false;

    header.version = buffer[0];
    header.messageType = buffer[1];
    header.networkId = detail::readUint16(buffer + 2);
    header.sourceId = detail::readUint16(buffer + 4);
    header.destinationId = detail::readUint16(buffer + 6);
    header.nextHopId = detail::readUint16(buffer + 8);
    header.currentSenderId = detail::readUint16(buffer + 10);
    header.hopLimit = buffer[12];
    header.packetId = detail::readUint16(buffer + 13);
    return true;
}

PacketFormatResult checkPacketFormat(const std::uint8_t* buffer, std::size_t size,
                                    std::uint16_t networkId, PacketHeader& header) {
    PacketHeader parsed{};
    if (!readHeader(buffer, size, parsed)) return PacketFormatResult::IncompleteHeader;
    if (size > MAX_PACKET_SIZE) return PacketFormatResult::InvalidSize;

    const MessageType type = static_cast<MessageType>(parsed.messageType);
    bool knownType = false;
    if (!hasValidSize(type, buffer, size, knownType)) return PacketFormatResult::InvalidSize;
    if (parsed.version != PROTOCOL_VERSION) return PacketFormatResult::UnsupportedVersion;
    if (parsed.networkId != networkId) return PacketFormatResult::WrongNetwork;
    if (!knownType) return PacketFormatResult::UnknownMessageType;

    constexpr std::uint16_t broadcast = 0xffff;
    if ((type == MessageType::DATA || type == MessageType::DATAI) &&
        (parsed.destinationId == broadcast || parsed.nextHopId == broadcast)) {
        return PacketFormatResult::InvalidAddress;
    }
    if ((type == MessageType::RREQ || type == MessageType::SRC || type == MessageType::MODI) &&
        (parsed.destinationId != broadcast || parsed.nextHopId != broadcast)) {
        return PacketFormatResult::InvalidAddress;
    }

    header = parsed;
    return PacketFormatResult::Ok;
}

} // namespace lmcp
