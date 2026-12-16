#include "Security.h"
#include "ByteOrder.h"
#include "monocypher/monocypher-ed25519.h"
#include "monocypher/monocypher.h"
#include "Crypto.h"

#include <cstring>
#include <limits>

namespace LMCP {

SendCounter::SendCounter(std::uint32_t first) : next_(first), exhausted_(false) {}

void SendCounter::resetForNewSession() { next_ = 0; exhausted_ = false; }

bool SendCounter::take(std::uint32_t& counter) {
    if (exhausted_) return false;
    counter = next_;
    if (next_ == std::numeric_limits<std::uint32_t>::max()) exhausted_ = true;
    else ++next_;
    return true;
}

CounterWindow::CounterWindow(std::uint8_t* storage, std::size_t size)
    : storage_(size <= std::numeric_limits<std::uint32_t>::max() / 8 ? storage : nullptr),
      size_(storage_ == nullptr ? 0 : size), highest_(0), hasHighest_(false) {
    clear();
}

void CounterWindow::clear() {
    if (size_ != 0) std::memset(storage_, 0, size_);
    highest_ = 0;
    hasHighest_ = false;
}

bool CounterWindow::isAvailable() const { return size_ != 0; }

bool CounterWindow::moveTo(CounterWindow& destination) {
    if (&destination == this || !isAvailable() || destination.size_ != size_) return false;
    std::memcpy(destination.storage_, storage_, size_);
    destination.highest_ = highest_;
    destination.hasHighest_ = hasHighest_;
    clear();
    return true;
}

ReceivedCounter CounterWindow::recordAuthenticated(std::uint32_t counter) {
    if (!isAvailable()) return ReceivedCounter::Unavailable;
    const std::size_t bits = size_ * 8;
    if (!hasHighest_) {
        highest_ = counter;
        hasHighest_ = true;
        storage_[0] = 1;
        return ReceivedCounter::New;
    }
    if (counter > highest_) {
        const std::uint32_t shift = counter - highest_;
        if (shift >= bits) {
            std::memset(storage_, 0, size_);
        } else {
            // Move older accepted counters away from the newest position.
            for (std::size_t i = bits; i-- > 0;) {
                const bool set = i >= shift && (storage_[(i - shift) / 8] & (1u << ((i - shift) % 8))) != 0;
                const std::uint8_t mask = static_cast<std::uint8_t>(1u << (i % 8));
                if (set) storage_[i / 8] |= mask;
                else storage_[i / 8] &= static_cast<std::uint8_t>(~mask);
            }
        }
        highest_ = counter;
        storage_[0] |= 1;
        return ReceivedCounter::New;
    }
    const std::uint32_t distance = highest_ - counter;
    if (distance >= bits) return ReceivedCounter::TooOld;
    const std::uint8_t mask = static_cast<std::uint8_t>(1u << (distance % 8));
    std::uint8_t& byte = storage_[distance / 8];
    if ((byte & mask) != 0) return ReceivedCounter::Repeated;
    byte |= mask;
    return ReceivedCounter::New;
}

namespace {
// Relays may change bytes 8 through 12. See architecture.md §4.3.2.
void protectedHeader(const std::uint8_t* packet, std::uint8_t (&aad)[10]) {
    std::memcpy(aad, packet, 8);
    std::memcpy(aad + 8, packet + 13, 2);
}
} // namespace

bool encryptPacket(const std::uint8_t (&key)[SESSION_KEY_SIZE],
                   const std::uint8_t (&sessionValue)[SESSION_VALUE_SIZE], std::uint32_t counter,
                   const std::uint8_t* body, std::size_t bodySize,
                   std::uint8_t* packet, std::size_t capacity, std::size_t& packetSize) {
    if (packet == nullptr || bodySize > MAX_ENCRYPTED_BODY_SIZE ||
        capacity < HEADER_SIZE + bodySize + ENCRYPTION_COUNTER_SIZE + AUTHENTICATION_TAG_SIZE ||
        (bodySize != 0 && body == nullptr)) return false;
    std::uint8_t nonce[SESSION_VALUE_SIZE + ENCRYPTION_COUNTER_SIZE];
    std::memcpy(nonce, sessionValue, SESSION_VALUE_SIZE);
    detail::writeUint32(nonce + SESSION_VALUE_SIZE, counter);
    std::uint8_t aad[10];
    protectedHeader(packet, aad);
    std::uint8_t encrypted[MAX_ENCRYPTED_BODY_SIZE]{};
    std::uint8_t tag[AUTHENTICATION_TAG_SIZE]{};
    if (!crypto::ccmEncrypt(key, nonce, aad, sizeof(aad), body, bodySize, encrypted, tag)) {
        crypto_wipe(encrypted, sizeof(encrypted));
        return false;
    }
    if (bodySize != 0) std::memcpy(packet + HEADER_SIZE, encrypted, bodySize);
    detail::writeUint32(packet + HEADER_SIZE + bodySize, counter);
    std::memcpy(packet + HEADER_SIZE + bodySize + ENCRYPTION_COUNTER_SIZE, tag, sizeof(tag));
    packetSize = HEADER_SIZE + bodySize + ENCRYPTION_COUNTER_SIZE + AUTHENTICATION_TAG_SIZE;
    crypto_wipe(encrypted, sizeof(encrypted));
    return true;
}

namespace {
// The caller validates the packet length and clears the temporary plaintext.
bool decryptInto(const std::uint8_t (&key)[SESSION_KEY_SIZE],
                 const std::uint8_t (&sessionValue)[SESSION_VALUE_SIZE],
                 const std::uint8_t* packet, std::size_t length,
                 std::uint8_t (&plain)[MAX_ENCRYPTED_BODY_SIZE], std::uint32_t& counter) {
    const std::uint8_t* counterBytes = packet + HEADER_SIZE + length;
    std::uint8_t nonce[SESSION_VALUE_SIZE + ENCRYPTION_COUNTER_SIZE];
    std::memcpy(nonce, sessionValue, SESSION_VALUE_SIZE);
    std::memcpy(nonce + SESSION_VALUE_SIZE, counterBytes, ENCRYPTION_COUNTER_SIZE);
    std::uint8_t aad[10];
    protectedHeader(packet, aad);
    std::uint8_t tag[AUTHENTICATION_TAG_SIZE];
    std::memcpy(tag, counterBytes + ENCRYPTION_COUNTER_SIZE, sizeof(tag));
    if (!crypto::ccmDecrypt(key, nonce, aad, sizeof(aad), packet + HEADER_SIZE, length, tag, plain))
        return false;
    counter = detail::readUint32(counterBytes);
    return true;
}
} // namespace

bool decryptPacket(const std::uint8_t (&key)[SESSION_KEY_SIZE],
                   const std::uint8_t (&sessionValue)[SESSION_VALUE_SIZE],
                   const std::uint8_t* packet, std::size_t packetSize,
                   std::uint8_t* body, std::size_t capacity, std::size_t& bodySize,
                   std::uint32_t& counter) {
    constexpr std::size_t overhead = HEADER_SIZE + ENCRYPTION_COUNTER_SIZE + AUTHENTICATION_TAG_SIZE;
    if (packet == nullptr || packetSize < overhead || packetSize > MAX_PACKET_SIZE) return false;
    const std::size_t length = packetSize - overhead;
    if (capacity < length || (length != 0 && body == nullptr)) return false;
    std::uint8_t plain[MAX_ENCRYPTED_BODY_SIZE]{};
    std::uint32_t decodedCounter = 0;
    if (!decryptInto(key, sessionValue, packet, length, plain, decodedCounter)) {
        crypto_wipe(plain, sizeof(plain));
        return false;
    }
    if (length != 0) std::memmove(body, plain, length);
    bodySize = length;
    counter = decodedCounter;
    crypto_wipe(plain, sizeof(plain));
    return true;
}

ProtectedPacketResult decryptTrackedPacket(
    const std::uint8_t (&key)[SESSION_KEY_SIZE], const std::uint8_t (&sessionValue)[SESSION_VALUE_SIZE],
    CounterWindow& window, const std::uint8_t* packet, std::size_t packetSize,
    std::uint8_t* body, std::size_t capacity, std::size_t& bodySize, std::uint32_t& counter,
    PlaintextValidator validate) {
    if (!window.isAvailable()) return ProtectedPacketResult::Unavailable;
    constexpr std::size_t overhead = HEADER_SIZE + ENCRYPTION_COUNTER_SIZE + AUTHENTICATION_TAG_SIZE;
    if (packet == nullptr || packetSize < overhead || packetSize > MAX_PACKET_SIZE) return ProtectedPacketResult::Invalid;
    const std::size_t length = packetSize - overhead;
    if (capacity < length || (length != 0 && body == nullptr)) return ProtectedPacketResult::Invalid;
    std::uint8_t plain[MAX_ENCRYPTED_BODY_SIZE]{};
    std::size_t decodedSize = 0;
    std::uint32_t decodedCounter = 0;
    if (!decryptInto(key, sessionValue, packet, length, plain, decodedCounter)) {
        crypto_wipe(plain, sizeof(plain));
        return ProtectedPacketResult::Invalid;
    }
    decodedSize = length;
    if (validate != nullptr && !validate(plain, decodedSize)) {
        crypto_wipe(plain, sizeof(plain));
        return ProtectedPacketResult::Invalid;
    }
    const ReceivedCounter status = window.recordAuthenticated(decodedCounter);
    if (status == ReceivedCounter::TooOld || status == ReceivedCounter::Unavailable) {
        crypto_wipe(plain, sizeof(plain));
        return status == ReceivedCounter::TooOld ? ProtectedPacketResult::TooOld : ProtectedPacketResult::Unavailable;
    }
    if (decodedSize != 0) std::memmove(body, plain, decodedSize);
    bodySize = decodedSize;
    counter = decodedCounter;
    crypto_wipe(plain, sizeof(plain));
    return status == ReceivedCounter::Repeated ? ProtectedPacketResult::Repeated : ProtectedPacketResult::Accepted;
}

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

SessionKeys::SessionKeys() : initiatorKey_{}, responderKey_{}, value_{},
    networkId_(0), initiatorId_(0), responderId_(0), ready_(false) {}

SessionKeys::~SessionKeys() { clear(); }

void SessionKeys::clear() {
    crypto_wipe(initiatorKey_, sizeof(initiatorKey_));
    crypto_wipe(responderKey_, sizeof(responderKey_));
    crypto_wipe(value_, sizeof(value_));
    networkId_ = initiatorId_ = responderId_ = 0;
    ready_ = false;
}

bool SessionKeys::isReady() const { return ready_; }

const std::uint8_t (&SessionKeys::initiatorToResponderKey() const)[SESSION_KEY_SIZE] { return initiatorKey_; }
const std::uint8_t (&SessionKeys::responderToInitiatorKey() const)[SESSION_KEY_SIZE] { return responderKey_; }
const std::uint8_t (&SessionKeys::sessionValue() const)[SESSION_VALUE_SIZE] { return value_; }
std::uint16_t SessionKeys::networkId() const { return networkId_; }
std::uint16_t SessionKeys::initiatorId() const { return initiatorId_; }
std::uint16_t SessionKeys::responderId() const { return responderId_; }

bool SessionKeys::moveTo(SessionKeys& destination) {
    if (!ready_ || &destination == this) return false;
    destination.clear();
    std::memcpy(destination.initiatorKey_, initiatorKey_, sizeof(initiatorKey_));
    std::memcpy(destination.responderKey_, responderKey_, sizeof(responderKey_));
    std::memcpy(destination.value_, value_, sizeof(value_));
    destination.networkId_ = networkId_;
    destination.initiatorId_ = initiatorId_;
    destination.responderId_ = responderId_;
    destination.ready_ = true;
    clear();
    return true;
}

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
    const bool derived = crypto::hkdfSha256(salt, sizeof(salt), shared, sizeof(shared),
                                            info, sizeof(info), output, sizeof(output));
    crypto_wipe(shared, sizeof(shared));
    if (derived) {
        std::memcpy(initiatorKey_, output, SESSION_KEY_SIZE);
        std::memcpy(responderKey_, output + SESSION_KEY_SIZE, SESSION_KEY_SIZE);
        std::memcpy(value_, output + 2 * SESSION_KEY_SIZE, SESSION_VALUE_SIZE);
        networkId_ = networkId;
        initiatorId_ = initiatorId;
        responderId_ = responderId;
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

IdentityStore::IdentityStore(KnownIdentity* entries, std::size_t capacity, std::size_t restoredCount,
                             SaveKnownIdentity save, void* context)
    : entries_(entries), capacity_(entries == nullptr ? 0 : capacity),
      count_(restoredCount < capacity_ ? restoredCount : capacity_),
      save_(save), context_(context), saveFailed_(false) {}

void IdentityStore::store(const KnownIdentity& entry) {
    if (save_ != nullptr && !save_(context_, entry)) saveFailed_ = true;
}

bool IdentityStore::takeSaveFailure() {
    const bool failed = saveFailed_;
    saveFailed_ = false;
    return failed;
}

const KnownIdentity* IdentityStore::find(std::uint16_t nodeId) const {
    for (std::size_t i = 0; i < count_; ++i) {
        if (entries_[i].nodeId == nodeId) return &entries_[i];
    }
    return nullptr;
}

IdentityResult IdentityStore::accept(const IdentityRecord& record, const std::uint8_t* rootPublicKey,
                                     std::uint16_t networkId, std::uint16_t peerId) {
    if (record.recordVersion == 0 || (record.roles & ROLE_RESERVED_MASK) != 0 ||
        !verifyPeerIdentity(record, rootPublicKey, networkId, peerId)) {
        return IdentityResult::Invalid;
    }
    for (std::size_t i = 0; i < count_; ++i) {
        KnownIdentity& entry = entries_[i];
        if (entry.nodeId != record.nodeId) continue;
        if (record.recordVersion < entry.recordVersion ||
            (record.recordVersion == entry.recordVersion && record.roles != entry.roles))
            return IdentityResult::OlderVersion;
        if (record.recordVersion > entry.recordVersion) {
            entry.recordVersion = record.recordVersion;
            entry.roles = record.roles;
            store(entry);
        }
        return IdentityResult::Accepted;
    }
    if (count_ == capacity_) return IdentityResult::Full;
    entries_[count_] = {record.nodeId, record.recordVersion, record.roles};
    store(entries_[count_++]);
    return IdentityResult::Accepted;
}

Session::Session(std::uint8_t* receivedStorage, std::size_t receivedStorageSize,
                 std::uint8_t* previousStorage, std::size_t previousStorageSize)
    : received_(receivedStorage, receivedStorageSize), sendCounter_(), isInitiator_(false),
      authenticationFinish_{}, authenticationPeerId_(0), authenticationPacketId_(0),
      hasAuthenticationFinish_(false), expiryTime_(0), hasExpiry_(false),
      previous_(previousStorage, previousStorage == nullptr ? 0 : previousStorageSize),
      previousIsInitiator_(false), previousUntil_(0), previousUsable_(false) {}

void Session::clearPrevious() {
    previousKeys_.clear();
    previous_.clear();
    previousIsInitiator_ = false;
    previousUntil_ = 0;
    previousUsable_ = false;
}

bool Session::activate(SessionKeys& candidate, bool isInitiator) {
    if (!candidate.isReady() || !received_.isAvailable()) return false;
    // Reusing a session's keys would reuse its encryption counters.
    if (keys_.isReady() &&
        crypto_verify16(keys_.initiatorToResponderKey(), candidate.initiatorToResponderKey()) == 0 &&
        crypto_verify16(keys_.responderToInitiatorKey(), candidate.responderToInitiatorKey()) == 0 &&
        std::memcmp(keys_.sessionValue(), candidate.sessionValue(), SESSION_VALUE_SIZE) == 0) return false;
    // Keep at most one replaced session, and only its receive state. See §4.3.1.
    clearPrevious();
    if (keys_.isReady() && previous_.isAvailable()) {
        SessionKeys old;
        keys_.moveTo(old);
        if (!candidate.moveTo(keys_)) {
            old.moveTo(keys_);
            return false;
        }
        // Without its received-counter history the old session could accept a
        // repeated packet, so it is kept only if that history moves too.
        if (received_.moveTo(previous_)) {
            old.moveTo(previousKeys_);
            previousIsInitiator_ = isInitiator_;
        } else {
            old.clear();
        }
    } else if (!candidate.moveTo(keys_)) {
        return false;
    }
    received_.clear();
    sendCounter_.resetForNewSession();
    isInitiator_ = isInitiator;
    crypto_wipe(authenticationFinish_, sizeof(authenticationFinish_));
    authenticationPeerId_ = 0;
    authenticationPacketId_ = 0;
    hasAuthenticationFinish_ = false;
    hasExpiry_ = false;
    return true;
}

bool Session::activateAfterFirstSend(SessionKeys& candidate) {
    if (!activate(candidate, false)) return false;
    std::uint32_t usedCounter;
    return sendCounter_.take(usedCounter);
}

bool Session::activateAfterFirstReceive(SessionKeys& candidate, std::uint32_t counter) {
    if (!activate(candidate, true)) return false;
    return received_.recordAuthenticated(counter) == ReceivedCounter::New;
}

void Session::clear() {
    clearPrevious();
    keys_.clear();
    received_.clear();
    sendCounter_.resetForNewSession();
    isInitiator_ = false;
    crypto_wipe(authenticationFinish_, sizeof(authenticationFinish_));
    authenticationPeerId_ = 0;
    authenticationPacketId_ = 0;
    hasAuthenticationFinish_ = false;
    expiryTime_ = 0;
    hasExpiry_ = false;
}

bool Session::isActive() const { return keys_.isReady(); }

bool Session::matchesPeer(std::uint16_t networkId, std::uint16_t ownId,
                          std::uint16_t peerId) const {
    return isActive() && keys_.networkId() == networkId &&
        ((isInitiator_ && keys_.initiatorId() == ownId && keys_.responderId() == peerId) ||
         (!isInitiator_ && keys_.responderId() == ownId && keys_.initiatorId() == peerId));
}

bool Session::setExpiry(std::uint32_t expiryTime) {
    if (!isActive()) return false;
    expiryTime_ = expiryTime;
    hasExpiry_ = true;
    return true;
}

bool Session::expiryTime(std::uint32_t& time) const {
    if (!isActive() || !hasExpiry_) return false;
    time = expiryTime_;
    return true;
}

bool Session::isInitiator() const { return isInitiator_; }

bool Session::keepPreviousUntil(std::uint32_t untilTime) {
    if (!previousKeys_.isReady()) return false;
    previousUntil_ = untilTime;
    previousUsable_ = true;
    return true;
}

bool Session::hasPrevious() const { return previousKeys_.isReady(); }

bool Session::expireIfDue(std::uint32_t currentTime) {
    if (previousKeys_.isReady() &&
        (!previousUsable_ || static_cast<std::int32_t>(currentTime - previousUntil_) >= 0))
        clearPrevious();
    if (!isActive() || !hasExpiry_ || static_cast<std::int32_t>(currentTime - expiryTime_) < 0) return false;
    clear();
    return true;
}

bool Session::encrypt(const std::uint8_t* body, std::size_t bodySize,
                      std::uint8_t* packet, std::size_t capacity, std::size_t& packetSize) {
    if (!isActive()) return false;
    const auto& key = isInitiator_ ? keys_.initiatorToResponderKey() : keys_.responderToInitiatorKey();
    std::uint32_t counter;
    if (!sendCounter_.take(counter)) return false;
    return encryptPacket(key, keys_.sessionValue(), counter, body, bodySize, packet, capacity, packetSize);
}

ProtectedPacketResult Session::decrypt(const std::uint8_t* packet, std::size_t packetSize,
                                       std::uint8_t* body, std::size_t capacity,
                                       std::size_t& bodySize, std::uint32_t& counter,
                                       PlaintextValidator validate) {
    if (!isActive()) return ProtectedPacketResult::Unavailable;
    const auto& key = isInitiator_ ? keys_.responderToInitiatorKey() : keys_.initiatorToResponderKey();
    const ProtectedPacketResult result = decryptTrackedPacket(
        key, keys_.sessionValue(), received_, packet, packetSize, body, capacity, bodySize, counter, validate);
    if (result != ProtectedPacketResult::Invalid || !previousUsable_ || !previousKeys_.isReady())
        return result;
    // A packet sent before the replacement may still arrive. See §4.3.1.
    const auto& previousKey = previousIsInitiator_ ? previousKeys_.responderToInitiatorKey()
                                                   : previousKeys_.initiatorToResponderKey();
    const ProtectedPacketResult previous = decryptTrackedPacket(
        previousKey, previousKeys_.sessionValue(), previous_, packet, packetSize,
        body, capacity, bodySize, counter, validate);
    return previous == ProtectedPacketResult::Invalid ? result : previous;
}

bool Session::rememberAuthenticationFinish(std::uint16_t peerId, std::uint16_t packetId,
                                            const std::uint8_t* autho, std::size_t authoSize) {
    if (!isActive() || autho == nullptr || authoSize != sizeof(authenticationFinish_)) return false;
    std::memcpy(authenticationFinish_, autho, sizeof(authenticationFinish_));
    authenticationPeerId_ = peerId;
    authenticationPacketId_ = packetId;
    hasAuthenticationFinish_ = true;
    return true;
}

bool Session::matchesAuthenticationFinish(std::uint16_t peerId, std::uint16_t packetId,
                                           const std::uint8_t* autho, std::size_t authoSize) const {
    return isActive() && hasAuthenticationFinish_ && autho != nullptr &&
           authoSize == sizeof(authenticationFinish_) && authenticationPeerId_ == peerId &&
           authenticationPacketId_ == packetId &&
           std::memcmp(authenticationFinish_, autho, sizeof(authenticationFinish_)) == 0;
}

} // namespace LMCP
