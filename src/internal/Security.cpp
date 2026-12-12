#include "Security.h"
#include "ByteOrder.h"
#include "monocypher/monocypher-ed25519.h"
#include "monocypher/monocypher.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"

#include <cstring>

namespace lmcp {

RandomSource::RandomSource(RandomBytes randomBytes, void* context)
    : randomBytes_(randomBytes), context_(context) {}

bool RandomSource::fill(std::uint8_t* buffer, std::size_t size) const {
    if (size == 0) return true;
    if (buffer == nullptr) return false;
    if (randomBytes_ != nullptr && randomBytes_(context_, buffer, size)) return true;
    crypto_wipe(buffer, size);
    return false;
}

bool createChallenge(const RandomSource& source, std::uint8_t (&challenge)[AUTH_CHALLENGE_SIZE]) {
    return source.fill(challenge, sizeof(challenge));
}

TemporaryKeyPair::TemporaryKeyPair() : privateKey_{}, publicKey_{}, ready_(false) {}

TemporaryKeyPair::~TemporaryKeyPair() { clear(); }

void TemporaryKeyPair::clear() {
    crypto_wipe(privateKey_, sizeof(privateKey_));
    crypto_wipe(publicKey_, sizeof(publicKey_));
    ready_ = false;
}

bool TemporaryKeyPair::generate(const RandomSource& source) {
    clear();
    if (!source.fill(privateKey_, sizeof(privateKey_))) return false;
    crypto_x25519_public_key(publicKey_, privateKey_);
    ready_ = true;
    return true;
}

bool TemporaryKeyPair::isReady() const { return ready_; }

const std::uint8_t (&TemporaryKeyPair::publicKey() const)[X25519_KEY_SIZE] { return publicKey_; }

bool TemporaryKeyPair::sharedSecret(const std::uint8_t (&peerPublicKey)[X25519_KEY_SIZE],
                                    std::uint8_t (&secret)[X25519_KEY_SIZE]) const {
    if (!ready_) {
        crypto_wipe(secret, sizeof(secret));
        return false;
    }
    crypto_x25519(secret, privateKey_, peerPublicKey);
    const std::uint8_t zero[X25519_KEY_SIZE]{};
    if (crypto_verify32(secret, zero) == 0) {
        crypto_wipe(secret, sizeof(secret));
        return false;
    }
    return true;
}

SessionKeys::SessionKeys() : initiatorKey_{}, responderKey_{}, value_{}, ready_(false) {}

SessionKeys::~SessionKeys() { clear(); }

void SessionKeys::clear() {
    crypto_wipe(initiatorKey_, sizeof(initiatorKey_));
    crypto_wipe(responderKey_, sizeof(responderKey_));
    crypto_wipe(value_, sizeof(value_));
    ready_ = false;
}

bool SessionKeys::isReady() const { return ready_; }

const std::uint8_t (&SessionKeys::initiatorToResponderKey() const)[SESSION_KEY_SIZE] { return initiatorKey_; }
const std::uint8_t (&SessionKeys::responderToInitiatorKey() const)[SESSION_KEY_SIZE] { return responderKey_; }
const std::uint8_t (&SessionKeys::sessionValue() const)[SESSION_VALUE_SIZE] { return value_; }

bool SessionKeys::derive(const TemporaryKeyPair& ownKey, const std::uint8_t (&peerPublicKey)[X25519_KEY_SIZE],
                         const std::uint8_t (&initiatorChallenge)[AUTH_CHALLENGE_SIZE],
                         const std::uint8_t (&responderChallenge)[AUTH_CHALLENGE_SIZE],
                         std::uint16_t networkId, std::uint16_t initiatorId, std::uint16_t responderId) {
    clear();
    std::uint8_t shared[X25519_KEY_SIZE]{};
    if (!ownKey.sharedSecret(peerPublicKey, shared)) return false;

    // Both peers use the initiator's values first. See architecture.md §4.3.1.
    std::uint8_t salt[2 * AUTH_CHALLENGE_SIZE];
    std::memcpy(salt, initiatorChallenge, AUTH_CHALLENGE_SIZE);
    std::memcpy(salt + AUTH_CHALLENGE_SIZE, responderChallenge, AUTH_CHALLENGE_SIZE);
    std::uint8_t info[6];
    detail::writeUint16(info, networkId);
    detail::writeUint16(info + 2, initiatorId);
    detail::writeUint16(info + 4, responderId);
    std::uint8_t output[2 * SESSION_KEY_SIZE + SESSION_VALUE_SIZE]{};
    const mbedtls_md_info_t* sha256 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    const int result = sha256 == nullptr ? -1 : mbedtls_hkdf(
        sha256, salt, sizeof(salt), shared, sizeof(shared), info, sizeof(info), output, sizeof(output));
    crypto_wipe(shared, sizeof(shared));
    if (result == 0) {
        std::memcpy(initiatorKey_, output, SESSION_KEY_SIZE);
        std::memcpy(responderKey_, output + SESSION_KEY_SIZE, SESSION_KEY_SIZE);
        std::memcpy(value_, output + 2 * SESSION_KEY_SIZE, SESSION_VALUE_SIZE);
        ready_ = true;
    }
    crypto_wipe(output, sizeof(output));
    return ready_;
}

namespace {
// Both peers must sign the same bytes, regardless of the C++ structure layout. See §4.2.
bool authenticationBytes(const AuthenticationResponse& response, std::uint8_t* bytes) {
    if (response.messageType != MessageType::AUTHREP && response.messageType != MessageType::AUTHO) return false;
    bytes[0] = static_cast<std::uint8_t>(response.messageType);
    std::memcpy(bytes + 1, response.temporaryPublicKey, 32);
    std::memcpy(bytes + 33, response.initiatorChallenge, 16);
    std::memcpy(bytes + 49, response.responderChallenge, 16);
    detail::writeUint16(bytes + 65, response.networkId);
    detail::writeUint16(bytes + 67, response.initiatorId);
    detail::writeUint16(bytes + 69, response.responderId);
    detail::writeUint16(bytes + 71, response.senderRecordVersion);
    return true;
}
} // namespace

bool signAuthenticationResponse(const AuthenticationResponse& response,
                                const std::uint8_t (&privateKey)[SIGNING_PRIVATE_KEY_SIZE],
                                std::uint8_t (&signature)[SIGNATURE_SIZE]) {
    std::uint8_t bytes[AUTH_RESPONSE_SIGNED_SIZE];
    if (!authenticationBytes(response, bytes)) return false;
    crypto_ed25519_sign(signature, privateKey, bytes, sizeof(bytes));
    return true;
}

bool verifyAuthenticationResponse(const AuthenticationResponse& response,
                                  const std::uint8_t (&publicKey)[SIGNING_PUBLIC_KEY_SIZE],
                                  const std::uint8_t (&signature)[SIGNATURE_SIZE]) {
    std::uint8_t bytes[AUTH_RESPONSE_SIGNED_SIZE];
    if (!authenticationBytes(response, bytes)) return false;
    return crypto_ed25519_check(signature, publicKey, bytes, sizeof(bytes)) == 0;
}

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

IdentityStore::IdentityStore(KnownIdentity* entries, std::size_t capacity)
    : entries_(entries), capacity_(entries == nullptr ? 0 : capacity), count_(0) {}

const KnownIdentity* IdentityStore::find(std::uint16_t nodeId) const {
    for (std::size_t i = 0; i < count_; ++i) {
        if (entries_[i].nodeId == nodeId) return &entries_[i];
    }
    return nullptr;
}

IdentityResult IdentityStore::accept(const IdentityRecord& record, const std::uint8_t* rootPublicKey,
                                     std::uint16_t networkId, std::uint16_t peerId) {
    if (record.recordVersion == 0 || (record.roles & 0xf8) != 0 ||
        !verifyPeerIdentity(record, rootPublicKey, networkId, peerId)) {
        return IdentityResult::Invalid;
    }
    for (std::size_t i = 0; i < count_; ++i) {
        KnownIdentity& entry = entries_[i];
        if (entry.nodeId != record.nodeId) continue;
        if (record.recordVersion < entry.recordVersion) return IdentityResult::OlderVersion;
        if (record.recordVersion > entry.recordVersion) {
            entry.recordVersion = record.recordVersion;
            entry.roles = record.roles;
        }
        return IdentityResult::Accepted;
    }
    if (count_ == capacity_) return IdentityResult::Full;
    entries_[count_++] = {record.nodeId, record.recordVersion, record.roles};
    return IdentityResult::Accepted;
}

} // namespace lmcp
