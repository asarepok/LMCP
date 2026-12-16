#pragma once

#include "Messages.h"

namespace LMCP {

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
    // Build the protected ACK for the verified AUTHO, then activate the responder's session.
    // authoPacketId must be taken from the AUTHO passed to receiveFinish().
    bool confirmResponder(Session& session, const PacketHeader& ackHeader, std::uint16_t authoPacketId,
                          std::uint8_t* packet, std::size_t capacity, std::size_t& packetSize);
    // Build another protected ACK for the same AUTHO after the first ACK was lost.
    // The caller supplies a fresh ACK header and Packet ID.
    bool resendResponderConfirmation(Session& session, std::uint16_t peerId, std::uint16_t authoPacketId,
                                     const AuthO& message, const PacketHeader& ackHeader,
                                     std::uint8_t* packet, std::size_t capacity, std::size_t& packetSize);
    // Check the protected ACK for the sent AUTHO before activating the initiator's session.
    bool confirmInitiator(Session& session, std::uint16_t authoPacketId,
                          const std::uint8_t* packet, std::size_t packetSize);
    // Return the identical AUTHO for a retry after its confirmation ACK was lost.
    bool retryFinish(AuthO& message) const;
    // True while this node answered an AUTHA and waits for the AUTHO; peerId is the
    // node that started. The caller decides when to give up and calls cancel().
    bool respondingTo(std::uint16_t& peerId) const;
    // The peer of the attempt in progress, or 0 when there is none.
    std::uint16_t pendingPeer() const;
    // Stop a pending attempt after its caller-selected retry timeout.
    // The caller reports the failure to the application. An active session is unchanged.
    void cancel();

    // Node checks that this is the same object as its own identity record, so a
    // role update received by Node is also used by the next authentication.
    const IdentityRecord& identityRecord() const;

    // Candidate keys are not an active session. Confirmation is handled separately.
    const SessionKeys& candidateKeys() const;

private:
    enum class Phase : std::uint8_t { Idle, WaitingReply, WaitingFinish, Candidate };
    const IdentityRecord& provisionedIdentity_;
    IdentityRecord identity_;
    const std::uint8_t (&signingKey_)[SIGNING_PRIVATE_KEY_SIZE];
    const std::uint8_t (&rootKey_)[SIGNING_PUBLIC_KEY_SIZE];
    const RandomSource& random_;
    IdentityStore& identities_;
    Phase phase_;
    bool isInitiator_;
    std::uint16_t peerId_;
    IdentityRecord peerIdentity_;
    std::uint8_t initiatorChallenge_[AUTH_CHALLENGE_SIZE];
    std::uint8_t responderChallenge_[AUTH_CHALLENGE_SIZE];
    TemporaryKeyPair temporary_;
    SessionKeys candidate_;
    AuthO pendingAutho_;
    bool hasPendingAutho_;

    void clearAttempt();
};

} // namespace LMCP
