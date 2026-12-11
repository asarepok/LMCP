#pragma once

#include "Security.h"

namespace lmcp {

constexpr std::size_t CHALLENGE_SIZE = 16;
constexpr std::size_t TEMPORARY_PUBLIC_KEY_SIZE = 32;
constexpr std::size_t AUTH_SIGNATURE_SIZE = 64;
constexpr std::size_t AUTHA_BODY_SIZE = IDENTITY_RECORD_SIZE + CHALLENGE_SIZE;
constexpr std::size_t AUTHREP_BODY_SIZE = AUTHA_BODY_SIZE + TEMPORARY_PUBLIC_KEY_SIZE + AUTH_SIGNATURE_SIZE;
constexpr std::size_t AUTHO_BODY_SIZE = TEMPORARY_PUBLIC_KEY_SIZE + AUTH_SIGNATURE_SIZE;
constexpr std::size_t RREQ_BODY_SIZE = 7;
constexpr std::size_t RREP_BODY_SIZE = 5;

// Message bodies follow architecture.md §5.1.1, §5.1.2, and §5.1.3.
struct AuthA {
    IdentityRecord identity;
    std::uint8_t challenge[CHALLENGE_SIZE];
};

struct AuthRep {
    IdentityRecord identity;
    std::uint8_t challenge[CHALLENGE_SIZE];
    std::uint8_t temporaryPublicKey[TEMPORARY_PUBLIC_KEY_SIZE];
    std::uint8_t signature[AUTH_SIGNATURE_SIZE];
};

struct AuthO {
    std::uint8_t temporaryPublicKey[TEMPORARY_PUBLIC_KEY_SIZE];
    std::uint8_t signature[AUTH_SIGNATURE_SIZE];
};

// Routing message bodies are defined in architecture.md §5.2.1 and §5.2.2.
struct Rreq {
    std::uint16_t destinationId;
    std::uint32_t requesterSequenceNumber;
    std::uint8_t hopCount;
};

struct Rrep {
    std::uint32_t destinationSequenceNumber;
    std::uint8_t hopCount;
};

// These functions handle bodies only. They do not check the header or signatures.
// Null or short buffers return false without changing the output.
bool writeAuthA(const AuthA& message, std::uint8_t* buffer, std::size_t size);
bool readAuthA(const std::uint8_t* buffer, std::size_t size, AuthA& message);
bool writeAuthRep(const AuthRep& message, std::uint8_t* buffer, std::size_t size);
bool readAuthRep(const std::uint8_t* buffer, std::size_t size, AuthRep& message);
bool writeAuthO(const AuthO& message, std::uint8_t* buffer, std::size_t size);
bool readAuthO(const std::uint8_t* buffer, std::size_t size, AuthO& message);
bool writeRreq(const Rreq& message, std::uint8_t* buffer, std::size_t size);
bool readRreq(const std::uint8_t* buffer, std::size_t size, Rreq& message);
bool writeRrep(const Rrep& message, std::uint8_t* buffer, std::size_t size);
bool readRrep(const std::uint8_t* buffer, std::size_t size, Rrep& message);

} // namespace lmcp
