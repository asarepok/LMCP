#include "Authentication.h"
#include "monocypher/monocypher.h"

#include <cstring>

namespace lmcp {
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
      identities_(identities), phase_(Phase::Idle), peerId_(0), peerIdentity_{},
      initiatorChallenge_{}, responderChallenge_{} {}

AuthenticationAttempt::~AuthenticationAttempt() { cancel(); }

void AuthenticationAttempt::cancel() {
    temporary_.clear();
    candidate_.clear();
    crypto_wipe(initiatorChallenge_, sizeof(initiatorChallenge_));
    crypto_wipe(responderChallenge_, sizeof(responderChallenge_));
    peerIdentity_ = {};
    peerId_ = 0;
    phase_ = Phase::Idle;
}

const SessionKeys& AuthenticationAttempt::candidateKeys() const { return candidate_; }

bool AuthenticationAttempt::takeCandidate(SessionKeys& destination) {
    if (phase_ != Phase::Candidate || !candidate_.isReady()) return false;
    const KnownIdentity* known = identities_.find(peerId_);
    if (known == nullptr || peerIdentity_.recordVersion < known->recordVersion) {
        cancel();
        return false;
    }
    if (!candidate_.moveTo(destination)) return false;
    cancel();
    return true;
}

bool AuthenticationAttempt::start(std::uint16_t peerId, AuthA& message) {
    if (phase_ != Phase::Idle || peerId == provisionedIdentity_.nodeId) return false;
    identity_ = provisionedIdentity_;
    if (!createChallenge(random_, initiatorChallenge_)) return false;
    peerId_ = peerId;
    AuthA result{};
    result.identity = identity_;
    std::memcpy(result.challenge, initiatorChallenge_, AUTH_CHALLENGE_SIZE);
    phase_ = Phase::WaitingReply;
    message = result;
    return true;
}

bool AuthenticationAttempt::respond(std::uint16_t peerId, const AuthA& request, AuthRep& reply) {
    if (phase_ != Phase::Idle || peerId == provisionedIdentity_.nodeId) return false;
    identity_ = provisionedIdentity_;
    if (identities_.accept(request.identity, rootKey_, identity_.networkId, peerId) != IdentityResult::Accepted) return false;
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
    return true;
}

} // namespace lmcp
