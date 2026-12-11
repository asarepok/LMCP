#include "Security.h"
#include "ByteOrder.h"
#include "monocypher/monocypher-ed25519.h"

#include <cstring>

namespace lmcp {

bool writeIdentityRecord(const IdentityRecord& record, std::uint8_t* buffer, std::size_t size) {
    if (buffer == nullptr || size < IDENTITY_RECORD_SIZE) return false;

    detail::writeUint16(buffer, record.networkId);
    detail::writeUint16(buffer + 2, record.nodeId);
    buffer[4] = record.roles;
    detail::writeUint16(buffer + 5, record.recordVersion);
    std::memcpy(buffer + 7, record.publicSigningKey, SIGNING_PUBLIC_KEY_SIZE);
    std::memcpy(buffer + 7 + SIGNING_PUBLIC_KEY_SIZE, record.rootSignature, ROOT_SIGNATURE_SIZE);
    return true;
}

bool readIdentityRecord(const std::uint8_t* buffer, std::size_t size, IdentityRecord& record) {
    if (buffer == nullptr || size < IDENTITY_RECORD_SIZE) return false;

    record.networkId = detail::readUint16(buffer);
    record.nodeId = detail::readUint16(buffer + 2);
    record.roles = buffer[4];
    record.recordVersion = detail::readUint16(buffer + 5);
    std::memcpy(record.publicSigningKey, buffer + 7, SIGNING_PUBLIC_KEY_SIZE);
    std::memcpy(record.rootSignature, buffer + 7 + SIGNING_PUBLIC_KEY_SIZE, ROOT_SIGNATURE_SIZE);
    return true;
}

bool verifyIdentityRecord(const IdentityRecord& record, const std::uint8_t* rootPublicKey) {
    if (rootPublicKey == nullptr) return false;
    std::uint8_t bytes[IDENTITY_RECORD_SIZE];
    writeIdentityRecord(record, bytes, sizeof(bytes));
    return crypto_ed25519_check(record.rootSignature, rootPublicKey, bytes,
                                IDENTITY_RECORD_SIZE - ROOT_SIGNATURE_SIZE) == 0;
}

bool verifyPeerIdentity(const IdentityRecord& record, const std::uint8_t* rootPublicKey,
                        std::uint16_t networkId, std::uint16_t peerId) {
    return record.networkId == networkId && record.nodeId == peerId &&
           verifyIdentityRecord(record, rootPublicKey);
}

} // namespace lmcp
