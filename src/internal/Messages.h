#pragma once

#include "Security.h"

namespace LMCP {

constexpr std::size_t CHALLENGE_SIZE = AUTH_CHALLENGE_SIZE;
constexpr std::size_t TEMPORARY_PUBLIC_KEY_SIZE = 32;
constexpr std::size_t AUTH_SIGNATURE_SIZE = 64;
constexpr std::size_t AUTHA_BODY_SIZE = IDENTITY_RECORD_SIZE + CHALLENGE_SIZE;
constexpr std::size_t AUTHREP_BODY_SIZE = AUTHA_BODY_SIZE + TEMPORARY_PUBLIC_KEY_SIZE + AUTH_SIGNATURE_SIZE;
constexpr std::size_t AUTHO_BODY_SIZE = TEMPORARY_PUBLIC_KEY_SIZE + AUTH_SIGNATURE_SIZE;
constexpr std::size_t RREQ_BODY_SIZE = 7;
constexpr std::size_t RREP_BODY_SIZE = 5;
constexpr std::size_t ACK_BODY_SIZE = 2;
constexpr std::size_t HACK_BODY_SIZE = 4;
constexpr std::size_t MODI_BODY_SIZE = IDENTITY_RECORD_SIZE;
constexpr std::size_t MAX_STATIC_ROUTE_NODES = 34;
constexpr std::size_t SRC_FIXED_BODY_SIZE = 4 + IDENTITY_RECORD_SIZE + 1 + SIGNATURE_SIZE;
constexpr std::size_t PING_BODY_SIZE = 0;
constexpr std::size_t PONG_BODY_SIZE = 2;
constexpr std::size_t MAX_APPLICATION_DATA_SIZE = 223;

// Authentication message bodies follow architecture.md §5.1.1, §5.1.2, and §5.1.3.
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

// Acknowledgement message bodies are defined in architecture.md §5.3.1 and §5.3.2.
struct Ack {
    std::uint16_t originalPacketId;
};

struct Hack {
    std::uint16_t originalSourceId;
    std::uint16_t originalPacketId;
};

// MODI carries an updated identity record. See architecture.md §5.4.2.
struct Modi {
    IdentityRecord identity;
};

// SRC carries one complete static path. See architecture.md §5.4.1.
struct Src {
    std::uint32_t configurationCounter;
    IdentityRecord administrator;
    std::uint8_t nodeCount;
    std::uint16_t nodeIds[MAX_STATIC_ROUTE_NODES];
    std::uint8_t signature[SIGNATURE_SIZE];
};

std::size_t srcBodySize(std::uint8_t nodeCount);
bool writeSrc(const Src& message, std::uint8_t* buffer, std::size_t size);
bool readSrc(const std::uint8_t* buffer, std::size_t size, Src& message);

// PING has no body; PONG identifies its PING. See architecture.md §5.5.
struct Pong {
    std::uint16_t pingPacketId;
};

// DATA and DATAI share this body. See architecture.md §5.6.1.
// After reading, data points into the input buffer and remains valid only while it does.
struct Data {
    bool acknowledgementRequested;
    const std::uint8_t* data;
    std::size_t size;
    // Flags bit 1: the data starts with an application messaging header. See §8.1.
    bool messaging;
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
bool writeAck(const Ack& message, std::uint8_t* buffer, std::size_t size);
bool readAck(const std::uint8_t* buffer, std::size_t size, Ack& message);
bool writeHack(const Hack& message, std::uint8_t* buffer, std::size_t size);
bool readHack(const std::uint8_t* buffer, std::size_t size, Hack& message);
bool writeModi(const Modi& message, std::uint8_t* buffer, std::size_t size);
bool readModi(const std::uint8_t* buffer, std::size_t size, Modi& message);
bool writePong(const Pong& message, std::uint8_t* buffer, std::size_t size);
bool readPong(const std::uint8_t* buffer, std::size_t size, Pong& message);

// DATA bodies include one flags byte. A null data pointer is allowed for an empty payload.
// readData requires the exact body size and rejects reserved flag bits 2-7.
bool writeData(const Data& message, std::uint8_t* buffer, std::size_t size);
bool readData(const std::uint8_t* buffer, std::size_t size, Data& message);

} // namespace LMCP
