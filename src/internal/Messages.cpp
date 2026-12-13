#include "Messages.h"
#include "ByteOrder.h"

#include <cstring>

namespace LMCP {

bool writeAuthA(const AuthA& message, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || size < AUTHA_BODY_SIZE) return false;
    writeIdentityRecord(message.identity, buffer, IDENTITY_RECORD_SIZE);
    std::memcpy(buffer + IDENTITY_RECORD_SIZE, message.challenge, CHALLENGE_SIZE);
    return true;
}

bool readAuthA(const std::uint8_t* buffer, std::size_t size, AuthA& message) {
    if (buffer == nullptr || size < AUTHA_BODY_SIZE) return false;
    readIdentityRecord(buffer, IDENTITY_RECORD_SIZE, message.identity);
    std::memcpy(message.challenge, buffer + IDENTITY_RECORD_SIZE, CHALLENGE_SIZE);
    return true;
}

bool writeAuthRep(const AuthRep& message, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || size < AUTHREP_BODY_SIZE) return false;
    writeIdentityRecord(message.identity, buffer, IDENTITY_RECORD_SIZE);
    std::memcpy(buffer + IDENTITY_RECORD_SIZE, message.challenge, CHALLENGE_SIZE);
    std::memcpy(buffer + AUTHA_BODY_SIZE, message.temporaryPublicKey, TEMPORARY_PUBLIC_KEY_SIZE);
    std::memcpy(buffer + AUTHA_BODY_SIZE + TEMPORARY_PUBLIC_KEY_SIZE, message.signature, AUTH_SIGNATURE_SIZE);
    return true;
}

bool readAuthRep(const std::uint8_t* buffer, std::size_t size, AuthRep& message) {
    if (buffer == nullptr || size < AUTHREP_BODY_SIZE) return false;
    readIdentityRecord(buffer, IDENTITY_RECORD_SIZE, message.identity);
    std::memcpy(message.challenge, buffer + IDENTITY_RECORD_SIZE, CHALLENGE_SIZE);
    std::memcpy(message.temporaryPublicKey, buffer + AUTHA_BODY_SIZE, TEMPORARY_PUBLIC_KEY_SIZE);
    std::memcpy(message.signature, buffer + AUTHA_BODY_SIZE + TEMPORARY_PUBLIC_KEY_SIZE, AUTH_SIGNATURE_SIZE);
    return true;
}

bool writeAuthO(const AuthO& message, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || size < AUTHO_BODY_SIZE) return false;
    std::memcpy(buffer, message.temporaryPublicKey, TEMPORARY_PUBLIC_KEY_SIZE);
    std::memcpy(buffer + TEMPORARY_PUBLIC_KEY_SIZE, message.signature, AUTH_SIGNATURE_SIZE);
    return true;
}

bool readAuthO(const std::uint8_t* buffer, std::size_t size, AuthO& message) {
    if (buffer == nullptr || size < AUTHO_BODY_SIZE) return false;
    std::memcpy(message.temporaryPublicKey, buffer, TEMPORARY_PUBLIC_KEY_SIZE);
    std::memcpy(message.signature, buffer + TEMPORARY_PUBLIC_KEY_SIZE, AUTH_SIGNATURE_SIZE);
    return true;
}

bool writeRreq(const Rreq& message, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || size < RREQ_BODY_SIZE) return false;
    detail::writeUint16(buffer, message.destinationId);
    detail::writeUint32(buffer + 2, message.requesterSequenceNumber);
    buffer[6] = message.hopCount;
    return true;
}

bool readRreq(const std::uint8_t* buffer, std::size_t size, Rreq& message) {
    if (buffer == nullptr || size < RREQ_BODY_SIZE) return false;
    message.destinationId = detail::readUint16(buffer);
    message.requesterSequenceNumber = detail::readUint32(buffer + 2);
    message.hopCount = buffer[6];
    return true;
}

bool writeRrep(const Rrep& message, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || size < RREP_BODY_SIZE) return false;
    detail::writeUint32(buffer, message.destinationSequenceNumber);
    buffer[4] = message.hopCount;
    return true;
}

bool readRrep(const std::uint8_t* buffer, std::size_t size, Rrep& message) {
    if (buffer == nullptr || size < RREP_BODY_SIZE) return false;
    message.destinationSequenceNumber = detail::readUint32(buffer);
    message.hopCount = buffer[4];
    return true;
}

bool writeAck(const Ack& message, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || size < ACK_BODY_SIZE) return false;
    detail::writeUint16(buffer, message.originalPacketId);
    return true;
}

bool readAck(const std::uint8_t* buffer, std::size_t size, Ack& message) {
    if (buffer == nullptr || size < ACK_BODY_SIZE) return false;
    message.originalPacketId = detail::readUint16(buffer);
    return true;
}

bool writeHack(const Hack& message, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || size < HACK_BODY_SIZE) return false;
    detail::writeUint16(buffer, message.originalSourceId);
    detail::writeUint16(buffer + 2, message.originalPacketId);
    return true;
}

bool readHack(const std::uint8_t* buffer, std::size_t size, Hack& message) {
    if (buffer == nullptr || size < HACK_BODY_SIZE) return false;
    message.originalSourceId = detail::readUint16(buffer);
    message.originalPacketId = detail::readUint16(buffer + 2);
    return true;
}

bool writeModi(const Modi& message, std::uint8_t* buffer, std::size_t size) {
    return writeIdentityRecord(message.identity, buffer, size);
}

bool readModi(const std::uint8_t* buffer, std::size_t size, Modi& message) {
    return readIdentityRecord(buffer, size, message.identity);
}

std::size_t srcBodySize(std::uint8_t nodeCount) {
    return nodeCount >= 2 && nodeCount <= MAX_STATIC_ROUTE_NODES
        ? SRC_FIXED_BODY_SIZE + 2 * static_cast<std::size_t>(nodeCount) : 0;
}

bool writeSrc(const Src& message, std::uint8_t* buffer, std::size_t size) {
    const std::size_t length = srcBodySize(message.nodeCount);
    if (buffer == nullptr || length == 0 || size < length) return false;
    detail::writeUint32(buffer, message.configurationCounter);
    if (!writeIdentityRecord(message.administrator, buffer + 4, IDENTITY_RECORD_SIZE)) return false;
    buffer[4 + IDENTITY_RECORD_SIZE] = message.nodeCount;
    for (std::size_t i = 0; i < message.nodeCount; ++i)
        detail::writeUint16(buffer + 4 + IDENTITY_RECORD_SIZE + 1 + 2 * i, message.nodeIds[i]);
    std::memcpy(buffer + length - SIGNATURE_SIZE, message.signature, SIGNATURE_SIZE);
    return true;
}

bool readSrc(const std::uint8_t* buffer, std::size_t size, Src& message) {
    if (buffer == nullptr || size < SRC_FIXED_BODY_SIZE + 4) return false;
    const std::uint8_t count = buffer[4 + IDENTITY_RECORD_SIZE];
    const std::size_t length = srcBodySize(count);
    if (length == 0 || size != length) return false;
    Src parsed{};
    parsed.configurationCounter = detail::readUint32(buffer);
    if (!readIdentityRecord(buffer + 4, IDENTITY_RECORD_SIZE, parsed.administrator)) return false;
    parsed.nodeCount = count;
    for (std::size_t i = 0; i < count; ++i)
        parsed.nodeIds[i] = detail::readUint16(buffer + 4 + IDENTITY_RECORD_SIZE + 1 + 2 * i);
    std::memcpy(parsed.signature, buffer + length - SIGNATURE_SIZE, SIGNATURE_SIZE);
    message = parsed;
    return true;
}

bool writePong(const Pong& message, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || size < PONG_BODY_SIZE) return false;
    detail::writeUint16(buffer, message.pingPacketId);
    return true;
}

bool readPong(const std::uint8_t* buffer, std::size_t size, Pong& message) {
    if (buffer == nullptr || size < PONG_BODY_SIZE) return false;
    message.pingPacketId = detail::readUint16(buffer);
    return true;
}

bool writeData(const Data& message, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || message.size > MAX_APPLICATION_DATA_SIZE ||
        size < message.size + 1 || (message.size != 0 && message.data == nullptr)) return false;
    if (message.size != 0) std::memmove(buffer + 1, message.data, message.size);
    buffer[0] = static_cast<std::uint8_t>((message.acknowledgementRequested ? 1 : 0) |
                                          (message.messaging ? 2 : 0));
    return true;
}

bool readData(const std::uint8_t* buffer, std::size_t size, Data& message) {
    if (buffer == nullptr || size == 0 || size > MAX_APPLICATION_DATA_SIZE + 1 ||
        (buffer[0] & 0xfc) != 0) return false;
    message.acknowledgementRequested = (buffer[0] & 1) != 0;
    message.messaging = (buffer[0] & 2) != 0;
    message.data = buffer + 1;
    message.size = size - 1;
    return true;
}

} // namespace LMCP
