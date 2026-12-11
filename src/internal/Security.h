#pragma once

#include <cstddef>
#include <cstdint>
#include "Packet.h"

namespace lmcp {

constexpr std::size_t IDENTITY_RECORD_SIZE = 103;
constexpr std::size_t SIGNING_PUBLIC_KEY_SIZE = 32;
constexpr std::size_t ROOT_SIGNATURE_SIZE = 64;

// The fields of a node's identity record. See architecture.md §4.1.1.
struct IdentityRecord {
    std::uint16_t networkId;
    std::uint16_t nodeId;
    std::uint8_t roles;
    std::uint16_t recordVersion;
    std::uint8_t publicSigningKey[SIGNING_PUBLIC_KEY_SIZE];
    std::uint8_t rootSignature[ROOT_SIGNATURE_SIZE];
};

// Write the record in its specified byte order. A null or short buffer is left unchanged.
bool writeIdentityRecord(const IdentityRecord& record, std::uint8_t* buffer, std::size_t size);

// Read a record without checking the root's signature or the field values.
// A null or short buffer leaves record unchanged.
bool readIdentityRecord(const std::uint8_t* buffer, std::size_t size, IdentityRecord& record);

// Check the root's signature on the record's fields. See architecture.md §4.1.1.
// This does not check the network, node ID, roles, or record version.
bool verifyIdentityRecord(const IdentityRecord& record, const std::uint8_t* rootPublicKey);

// Check the signature and match the record to the network and peer. See architecture.md §4.2.
// Checking the newest known record version is handled separately.
bool verifyPeerIdentity(const IdentityRecord& record, const std::uint8_t* rootPublicKey,
                        std::uint16_t networkId, std::uint16_t peerId);

// Fields signed for AUTHREP and AUTHO, in the order specified by architecture.md §4.2.
struct AuthenticationResponse {
    MessageType messageType;
    std::uint8_t temporaryPublicKey[32];
    std::uint8_t initiatorChallenge[16];
    std::uint8_t responderChallenge[16];
    std::uint16_t networkId;
    std::uint16_t initiatorId;
    std::uint16_t responderId;
    std::uint16_t senderRecordVersion;
};

constexpr std::size_t AUTH_RESPONSE_SIGNED_SIZE = 73;
constexpr std::size_t SIGNING_PRIVATE_KEY_SIZE = 64;
constexpr std::size_t SIGNATURE_SIZE = 64;

// The private key is Monocypher's 64-byte Ed25519 key. On failure signature is unchanged.
bool signAuthenticationResponse(const AuthenticationResponse& response,
                                const std::uint8_t (&privateKey)[SIGNING_PRIVATE_KEY_SIZE],
                                std::uint8_t (&signature)[SIGNATURE_SIZE]);
// Use the public key from the sender's verified identity record.
bool verifyAuthenticationResponse(const AuthenticationResponse& response,
                                  const std::uint8_t (&publicKey)[SIGNING_PUBLIC_KEY_SIZE],
                                  const std::uint8_t (&signature)[SIGNATURE_SIZE]);

// The newest verified version and roles known for a node. See architecture.md §4.1.2.
struct KnownIdentity {
    std::uint16_t nodeId;
    std::uint16_t recordVersion;
    std::uint8_t roles;
};

enum class IdentityResult : std::uint8_t {
    Accepted,
    Invalid,
    OlderVersion,
    Full
};

class IdentityStore {
public:
    IdentityStore(KnownIdentity* entries, std::size_t capacity);
    IdentityStore(const IdentityStore&) = delete;
    IdentityStore& operator=(const IdentityStore&) = delete;

    // Verify the identity before adding it or updating its version and roles.
    IdentityResult accept(const IdentityRecord& record, const std::uint8_t* rootPublicKey,
                          std::uint16_t networkId, std::uint16_t peerId);
    const KnownIdentity* find(std::uint16_t nodeId) const;

private:
    KnownIdentity* entries_;
    std::size_t capacity_;
    std::size_t count_;
};

} // namespace lmcp
