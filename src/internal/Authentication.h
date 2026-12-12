#pragma once

#include "Messages.h"

namespace lmcp {

// One peer authentication attempt. See architecture.md §4.2 and §4.3.1.
// The identity, signing key, root key, random source and identity store must outlive it.
class AuthenticationAttempt {
public:
    AuthenticationAttempt(const IdentityRecord& identity,
                          const std::uint8_t (&signingKey)[SIGNING_PRIVATE_KEY_SIZE],
                          const std::uint8_t (&rootKey)[SIGNING_PUBLIC_KEY_SIZE],
                          const RandomSource& random, IdentityStore& identities);
    ~AuthenticationAttempt();
    AuthenticationAttempt(const AuthenticationAttempt&) = delete;
    AuthenticationAttempt& operator=(const AuthenticationAttempt&) = delete;

    // Outputs are changed only on success. cancel() clears the attempt, not an active session.
    bool start(std::uint16_t peerId, AuthA& message);
    bool respond(std::uint16_t peerId, const AuthA& request, AuthRep& reply);
    bool finish(std::uint16_t peerId, const AuthRep& reply, AuthO& message);
    bool receiveFinish(std::uint16_t peerId, const AuthO& message);
    void cancel();

    // Candidate keys are not an active session. Confirmation is handled separately.
    const SessionKeys& candidateKeys() const;
    // Transfer once only after the caller has completed the required confirmation.
    bool takeCandidate(SessionKeys& destination);

private:
    enum class Phase : std::uint8_t { Idle, WaitingReply, WaitingFinish, Candidate };
    const IdentityRecord& provisionedIdentity_;
    IdentityRecord identity_;
    const std::uint8_t (&signingKey_)[SIGNING_PRIVATE_KEY_SIZE];
    const std::uint8_t (&rootKey_)[SIGNING_PUBLIC_KEY_SIZE];
    const RandomSource& random_;
    IdentityStore& identities_;
    Phase phase_;
    std::uint16_t peerId_;
    IdentityRecord peerIdentity_;
    std::uint8_t initiatorChallenge_[AUTH_CHALLENGE_SIZE];
    std::uint8_t responderChallenge_[AUTH_CHALLENGE_SIZE];
    TemporaryKeyPair temporary_;
    SessionKeys candidate_;
};

} // namespace lmcp
