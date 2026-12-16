#include "Authentication.h"
#include "monocypher/monocypher.h"

#include <cstring>

namespace LMCP {
namespace {

AuthenticationResponse signedFields(MessageType type, const std::uint8_t (&key)[X25519_KEY_SIZE],
                                    const std::uint8_t (&initiatorChallenge)[AUTH_CHALLENGE_SIZE],
                                    const std::uint8_t (&responderChallenge)[AUTH_CHALLENGE_SIZE],
                                    std::uint16_t networkId, std::uint16_t initiatorId,
                                    std::uint16_t responderId, std::uint16_t version) {
    AuthenticationResponse response{};
    response.messageType = type;
    std::memcpy(response.temporaryPublicKey, key, X25519_KEY_SIZE);
    std::memcpy(response.initiatorChallenge, initiatorChallenge, AUTH_CHALLENGE_SIZE);
    std::memcpy(response.responderChallenge, responderChallenge, AUTH_CHALLENGE_SIZE);
    response.networkId = networkId;
    response.initiatorId = initiatorId;
    response.responderId = responderId;
    response.senderRecordVersion = version;
    return response;
}

} // namespace

AuthenticationAttempt::AuthenticationAttempt(const IdentityRecord& identity,
    const std::uint8_t (&signingKey)[SIGNING_PRIVATE_KEY_SIZE],
    const std::uint8_t (&rootKey)[SIGNING_PUBLIC_KEY_SIZE], const RandomSource& random,
    IdentityStore& identities)
    : provisionedIdentity_(identity), identity_(identity), signingKey_(signingKey), rootKey_(rootKey), random_(random),
      identities_(identities), phase_(Phase::Idle), isInitiator_(false), peerId_(0), peerIdentity_{},
      initiatorChallenge_{}, responderChallenge_{}, pendingAutho_{}, hasPendingAutho_(false) {}

AuthenticationAttempt::~AuthenticationAttempt() { cancel(); }

void AuthenticationAttempt::clearAttempt() {
    temporary_.clear();
    candidate_.clear();
    pendingAutho_ = {};
    hasPendingAutho_ = false;
    crypto_wipe(initiatorChallenge_, sizeof(initiatorChallenge_));
    crypto_wipe(responderChallenge_, sizeof(responderChallenge_));
    peerIdentity_ = {};
    peerId_ = 0;
    isInitiator_ = false;
    phase_ = Phase::Idle;
}

void AuthenticationAttempt::cancel() {
    clearAttempt();
}

const SessionKeys& AuthenticationAttempt::candidateKeys() const { return candidate_; }
const IdentityRecord& AuthenticationAttempt::identityRecord() const { return provisionedIdentity_; }

bool AuthenticationAttempt::start(std::uint16_t peerId, AuthA& message) {
    if (phase_ != Phase::Idle || peerId == provisionedIdentity_.nodeId) return false;
    identity_ = provisionedIdentity_;
    if (!createChallenge(random_, initiatorChallenge_)) return false;
    peerId_ = peerId;
    isInitiator_ = true;
    AuthA result{};
    result.identity = identity_;
    std::memcpy(result.challenge, initiatorChallenge_, AUTH_CHALLENGE_SIZE);
    phase_ = Phase::WaitingReply;
    message = result;
    return true;
}

bool AuthenticationAttempt::respond(std::uint16_t peerId, const AuthA& request, AuthRep& reply) {
    if (peerId == provisionedIdentity_.nodeId) return false;
    bool verified = false;
    if (phase_ != Phase::Idle) {
        // During simultaneous starts, only the lower ID yields. See architecture.md §4.2.
        if (phase_ != Phase::WaitingReply || !isInitiator_ || peerId != peerId_ ||
            identity_.nodeId > peerId || identity_.nodeId != provisionedIdentity_.nodeId ||
            identity_.networkId != provisionedIdentity_.networkId) return false;
        if (identities_.accept(request.identity, rootKey_, identity_.networkId, peerId) != IdentityResult::Accepted) return false;
        verified = true;
        clearAttempt();
    }
    identity_ = provisionedIdentity_;
    if (!verified && identities_.accept(request.identity, rootKey_, identity_.networkId, peerId) != IdentityResult::Accepted) return false;
    if (!createChallenge(random_, responderChallenge_) || !temporary_.generate(random_)) {
        cancel();
        return false;
    }
    peerId_ = peerId;
    peerIdentity_ = request.identity;
    std::memcpy(initiatorChallenge_, request.challenge, AUTH_CHALLENGE_SIZE);
    AuthRep result{};
    result.identity = identity_;
    std::memcpy(result.challenge, responderChallenge_, AUTH_CHALLENGE_SIZE);
    std::memcpy(result.temporaryPublicKey, temporary_.publicKey(), X25519_KEY_SIZE);
    const auto fields = signedFields(MessageType::AUTHREP, result.temporaryPublicKey,
                                     initiatorChallenge_, responderChallenge_, identity_.networkId,
                                     peerId_, identity_.nodeId, identity_.recordVersion);
    if (!signAuthenticationResponse(fields, signingKey_, result.signature)) { cancel(); return false; }
    phase_ = Phase::WaitingFinish;
    reply = result;
    return true;
}

std::uint16_t AuthenticationAttempt::pendingPeer() const {
    return phase_ == Phase::Idle ? 0 : peerId_;
}

bool AuthenticationAttempt::respondingTo(std::uint16_t& peerId) const {
    if (phase_ != Phase::WaitingFinish || isInitiator_) return false;
    peerId = peerId_;
    return true;
}

bool AuthenticationAttempt::finish(std::uint16_t peerId, const AuthRep& reply, AuthO& message) {
    if (phase_ != Phase::WaitingReply || peerId != peerId_) return false;
    if (identities_.accept(reply.identity, rootKey_, identity_.networkId, peerId) != IdentityResult::Accepted) return false;
    const auto peerFields = signedFields(MessageType::AUTHREP, reply.temporaryPublicKey,
        initiatorChallenge_, reply.challenge, identity_.networkId, identity_.nodeId, peerId, reply.identity.recordVersion);
    if (!verifyAuthenticationResponse(peerFields, reply.identity.publicSigningKey, reply.signature)) return false;
    peerIdentity_ = reply.identity;
    if (!temporary_.generate(random_)) { cancel(); return false; }
    std::memcpy(responderChallenge_, reply.challenge, AUTH_CHALLENGE_SIZE);
    AuthO result{};
    std::memcpy(result.temporaryPublicKey, temporary_.publicKey(), X25519_KEY_SIZE);
    const auto fields = signedFields(MessageType::AUTHO, result.temporaryPublicKey,
        initiatorChallenge_, responderChallenge_, identity_.networkId, identity_.nodeId, peerId, identity_.recordVersion);
    if (!signAuthenticationResponse(fields, signingKey_, result.signature) ||
        !candidate_.derive(temporary_, reply.temporaryPublicKey, initiatorChallenge_, responderChallenge_,
                           identity_.networkId, identity_.nodeId, peerId)) { cancel(); return false; }
    temporary_.clear();
    phase_ = Phase::Candidate;
    message = result;
    pendingAutho_ = result;
    hasPendingAutho_ = true;
    return true;
}

bool AuthenticationAttempt::receiveFinish(std::uint16_t peerId, const AuthO& message) {
    if (phase_ != Phase::WaitingFinish || peerId != peerId_) return false;
    const KnownIdentity* known = identities_.find(peerId);
    if (known == nullptr || peerIdentity_.recordVersion < known->recordVersion) {
        cancel();
        return false;
    }
    const auto fields = signedFields(MessageType::AUTHO, message.temporaryPublicKey,
        initiatorChallenge_, responderChallenge_, identity_.networkId, peerId, identity_.nodeId,
        peerIdentity_.recordVersion);
    if (!verifyAuthenticationResponse(fields, peerIdentity_.publicSigningKey, message.signature)) return false;
    if (!candidate_.derive(temporary_, message.temporaryPublicKey, initiatorChallenge_, responderChallenge_,
                           identity_.networkId, peerId, identity_.nodeId)) { cancel(); return false; }
    temporary_.clear();
    phase_ = Phase::Candidate;
    pendingAutho_ = message;
    hasPendingAutho_ = true;
    return true;
}

bool AuthenticationAttempt::confirmResponder(Session& session, const PacketHeader& ackHeader,
                                               std::uint16_t authoPacketId, std::uint8_t* packet,
                                               std::size_t capacity, std::size_t& packetSize) {
    constexpr std::size_t ackSize = HEADER_SIZE + ACK_BODY_SIZE + ENCRYPTION_COUNTER_SIZE + AUTHENTICATION_TAG_SIZE;
    if (phase_ != Phase::Candidate || isInitiator_ || !candidate_.isReady() || packet == nullptr ||
        capacity < ackSize || ackHeader.version != PROTOCOL_VERSION ||
        ackHeader.messageType != static_cast<std::uint8_t>(MessageType::ACK) ||
        ackHeader.networkId != identity_.networkId || ackHeader.sourceId != identity_.nodeId ||
        ackHeader.destinationId != peerId_) return false;
    const KnownIdentity* known = identities_.find(peerId_);
    if (known == nullptr || peerIdentity_.recordVersion < known->recordVersion) { cancel(); return false; }
    std::uint8_t encoded[ackSize]{};
    std::uint8_t body[ACK_BODY_SIZE];
    const Ack ack{authoPacketId};
    std::size_t encodedSize = 0;
    if (!writeHeader(ackHeader, encoded, sizeof(encoded)) || !writeAck(ack, body, sizeof(body)) ||
        !encryptPacket(candidate_.responderToInitiatorKey(), candidate_.sessionValue(), 0,
                       body, sizeof(body), encoded, sizeof(encoded), encodedSize)) return false;
    if (!hasPendingAutho_ || !session.activateAfterFirstSend(candidate_)) return false;
    std::uint8_t authoBytes[AUTHO_RETRY_SIZE];
    std::memcpy(authoBytes, pendingAutho_.temporaryPublicKey, X25519_KEY_SIZE);
    std::memcpy(authoBytes + X25519_KEY_SIZE, pendingAutho_.signature, AUTH_SIGNATURE_SIZE);
    if (!session.rememberAuthenticationFinish(peerId_, authoPacketId, authoBytes, sizeof(authoBytes))) return false;
    std::memcpy(packet, encoded, encodedSize);
    packetSize = encodedSize;
    clearAttempt();
    return true;
}

bool AuthenticationAttempt::resendResponderConfirmation(Session& session, std::uint16_t peerId,
                                                         std::uint16_t authoPacketId, const AuthO& message,
                                                         const PacketHeader& ackHeader,
                                                         std::uint8_t* packet, std::size_t capacity,
                                                         std::size_t& packetSize) {
    constexpr std::size_t ackSize = HEADER_SIZE + ACK_BODY_SIZE + ENCRYPTION_COUNTER_SIZE + AUTHENTICATION_TAG_SIZE;
    if (packet == nullptr || capacity < ackSize ||
        ackHeader.version != PROTOCOL_VERSION ||
        ackHeader.messageType != static_cast<std::uint8_t>(MessageType::ACK) ||
        ackHeader.networkId != identity_.networkId || ackHeader.sourceId != identity_.nodeId ||
        ackHeader.destinationId != peerId) return false;
    std::uint8_t authoBytes[AUTHO_RETRY_SIZE];
    std::memcpy(authoBytes, message.temporaryPublicKey, X25519_KEY_SIZE);
    std::memcpy(authoBytes + X25519_KEY_SIZE, message.signature, AUTH_SIGNATURE_SIZE);
    if (!session.matchesAuthenticationFinish(peerId, authoPacketId, authoBytes, sizeof(authoBytes))) return false;
    std::uint8_t encoded[ackSize]{};
    std::uint8_t body[ACK_BODY_SIZE];
    const Ack ack{authoPacketId};
    std::size_t encodedSize = 0;
    if (!writeHeader(ackHeader, encoded, sizeof(encoded)) || !writeAck(ack, body, sizeof(body)) ||
        !session.encrypt(body, sizeof(body), encoded, sizeof(encoded), encodedSize)) return false;
    std::memcpy(packet, encoded, encodedSize);
    packetSize = encodedSize;
    return true;
}

bool AuthenticationAttempt::confirmInitiator(Session& session, std::uint16_t authoPacketId,
                                               const std::uint8_t* packet, std::size_t packetSize) {
    if (phase_ != Phase::Candidate || !isInitiator_ || !candidate_.isReady()) return false;
    const KnownIdentity* known = identities_.find(peerId_);
    if (known == nullptr || peerIdentity_.recordVersion < known->recordVersion) { cancel(); return false; }
    PacketHeader header{};
    if (checkPacketFormat(packet, packetSize, identity_.networkId, header) != PacketFormatResult::Ok ||
        header.messageType != static_cast<std::uint8_t>(MessageType::ACK) ||
        header.sourceId != peerId_ || header.destinationId != identity_.nodeId ||
        header.nextHopId != identity_.nodeId) return false;
    std::uint8_t body[ACK_BODY_SIZE]{};
    std::size_t bodySize = 0;
    std::uint32_t counter = 0;
    if (!decryptPacket(candidate_.responderToInitiatorKey(), candidate_.sessionValue(), packet, packetSize,
                       body, sizeof(body), bodySize, counter) || bodySize != ACK_BODY_SIZE) return false;
    Ack ack{};
    if (!readAck(body, bodySize, ack) || ack.originalPacketId != authoPacketId) return false;
    if (!session.activateAfterFirstReceive(candidate_, counter)) return false;
    cancel();
    return true;
}

bool AuthenticationAttempt::retryFinish(AuthO& message) const {
    if (phase_ != Phase::Candidate || !isInitiator_ || !hasPendingAutho_) return false;
    message = pendingAutho_;
    return true;
}

} // namespace LMCP
