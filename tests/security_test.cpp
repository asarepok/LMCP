#include "internal/Security.h"
#include "internal/Messages.h"
#include "internal/Authentication.h"
#include "internal/monocypher/monocypher-ed25519.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/ccm.h"
#include "unity.h"

#include <array>
#include <cstdint>
#include <cstring>

namespace {
void test_authentication_response_signatures() {
    // Fixed test key and signature generated independently for the §4.2 field order.
    std::uint8_t seed[32];
    for (std::size_t i = 0; i < sizeof(seed); ++i) seed[i] = static_cast<std::uint8_t>(i);
    std::uint8_t privateKey[64], publicKey[32], signature[64];
    crypto_ed25519_key_pair(privateKey, publicKey, seed);
    LMCP::AuthenticationResponse response{};
    response.messageType = LMCP::MessageType::AUTHREP;
    for (std::size_t i = 0; i < 32; ++i) response.temporaryPublicKey[i] = static_cast<std::uint8_t>(i);
    for (std::size_t i = 0; i < 16; ++i) {
        response.initiatorChallenge[i] = static_cast<std::uint8_t>(0x20 + i);
        response.responderChallenge[i] = static_cast<std::uint8_t>(0x30 + i);
    }
    response.networkId = 0x1234;
    response.initiatorId = 0x5678;
    response.responderId = 0x9abc;
    response.senderRecordVersion = 0xdef0;
    const std::uint8_t expected[] = {
        0x1b,0x6f,0xab,0x89,0x5b,0xe0,0xfa,0x62,0xeb,0x27,0xf0,0xf2,0xf2,0x5f,0x0c,0x05,
        0xcd,0x8e,0xbb,0xe4,0x8c,0x76,0xf4,0xec,0xfe,0xb9,0x99,0xa8,0xc6,0x4d,0x94,0xe7,
        0xa9,0xa3,0xc0,0x91,0x56,0xa0,0x9f,0xb3,0x48,0x66,0xc5,0x54,0xee,0xbb,0x8e,0x27,
        0x01,0x87,0x6b,0x42,0x33,0xf1,0x75,0x39,0x0d,0x53,0xd1,0x83,0xf2,0x00,0x01,0x00
    };
    TEST_ASSERT_TRUE(LMCP::signAuthenticationResponse(response, privateKey, signature));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, signature, sizeof(expected));
    TEST_ASSERT_TRUE(LMCP::verifyAuthenticationResponse(response, publicKey, expected));
    auto changed = response;
    changed.messageType = LMCP::MessageType::AUTHO;
    TEST_ASSERT_FALSE(LMCP::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.temporaryPublicKey[0] ^= 1;
    TEST_ASSERT_FALSE(LMCP::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.initiatorChallenge[0] ^= 1;
    TEST_ASSERT_FALSE(LMCP::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.responderChallenge[0] ^= 1;
    TEST_ASSERT_FALSE(LMCP::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.networkId ^= 1;
    TEST_ASSERT_FALSE(LMCP::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.initiatorId ^= 1;
    TEST_ASSERT_FALSE(LMCP::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.responderId ^= 1;
    TEST_ASSERT_FALSE(LMCP::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.senderRecordVersion ^= 1;
    TEST_ASSERT_FALSE(LMCP::verifyAuthenticationResponse(changed, publicKey, signature));
    std::uint8_t wrongKey[32]{};
    TEST_ASSERT_FALSE(LMCP::verifyAuthenticationResponse(response, wrongKey, signature));
    signature[0] ^= 1;
    TEST_ASSERT_FALSE(LMCP::verifyAuthenticationResponse(response, publicKey, signature));
    changed = response; changed.messageType = LMCP::MessageType::AUTHO;
    TEST_ASSERT_TRUE(LMCP::signAuthenticationResponse(changed, privateKey, signature));
    TEST_ASSERT_TRUE(LMCP::verifyAuthenticationResponse(changed, publicKey, signature));
    std::uint8_t unchanged[64];
    for (auto& byte : unchanged) byte = 0x7e;
    changed.messageType = LMCP::MessageType::AUTHA;
    TEST_ASSERT_FALSE(LMCP::signAuthenticationResponse(changed, privateKey, unchanged));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, unchanged, sizeof(unchanged));
    TEST_ASSERT_FALSE(LMCP::verifyAuthenticationResponse(changed, publicKey, signature));
}

struct TestRandom {
    std::uint8_t next;
    std::size_t calls;
    bool fail;
};

bool fillTestRandom(void* context, std::uint8_t* buffer, std::size_t size) {
    auto& source = *static_cast<TestRandom*>(context);
    ++source.calls;
    for (std::size_t i = 0; i < size; ++i) {
        buffer[i] = source.next++;
        if (source.fail) return false;
    }
    return true;
}

void test_secure_random_interface() {
    TestRandom state{1, 0, false};
    const LMCP::RandomSource source(fillTestRandom, &state);
    std::uint8_t challenge[LMCP::AUTH_CHALLENGE_SIZE]{};
    TEST_ASSERT_TRUE(LMCP::createChallenge(source, challenge));
    TEST_ASSERT_EQUAL_UINT(1, state.calls);
    for (std::size_t i = 0; i < sizeof(challenge); ++i) {
        TEST_ASSERT_EQUAL_HEX8(i + 1, challenge[i]);
    }
    TEST_ASSERT_TRUE(LMCP::createChallenge(source, challenge));
    TEST_ASSERT_EQUAL_UINT(2, state.calls);
    TEST_ASSERT_EQUAL_HEX8(17, challenge[0]);
    TEST_ASSERT_TRUE(source.fill(nullptr, 0));
    TEST_ASSERT_FALSE(source.fill(nullptr, 1));
    TEST_ASSERT_EQUAL_UINT(2, state.calls);

    state.fail = true;
    TEST_ASSERT_FALSE(LMCP::createChallenge(source, challenge));
    TEST_ASSERT_EQUAL_UINT(3, state.calls);
    TEST_ASSERT_EACH_EQUAL_HEX8(0, challenge, sizeof(challenge));
    const LMCP::RandomSource missing(nullptr, nullptr);
    challenge[0] = 0x7e;
    TEST_ASSERT_FALSE(LMCP::createChallenge(missing, challenge));
    TEST_ASSERT_EACH_EQUAL_HEX8(0, challenge, sizeof(challenge));
}

// RFC 7748 §6.1 keys are public test values, not keys for a real network.
bool fixedKeyBytes(void* context, std::uint8_t* output, std::size_t size) {
    if (size != LMCP::X25519_KEY_SIZE) return false;
    const auto* input = static_cast<const std::uint8_t*>(context);
    for (std::size_t i = 0; i < size; ++i) output[i] = input[i];
    return true;
}

void test_temporary_key_exchange() {
    std::uint8_t alicePrivate[] = {
        0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,
        0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a
    };
    std::uint8_t bobPrivate[] = {
        0x5d,0xab,0x08,0x7e,0x62,0x4a,0x8a,0x4b,0x79,0xe1,0x7f,0x8b,0x83,0x80,0x0e,0xe6,
        0x6f,0x3b,0xb1,0x29,0x26,0x18,0xb6,0xfd,0x1c,0x2f,0x8b,0x27,0xff,0x88,0xe0,0xeb
    };
    const std::uint8_t alicePublic[] = {
        0x85,0x20,0xf0,0x09,0x89,0x30,0xa7,0x54,0x74,0x8b,0x7d,0xdc,0xb4,0x3e,0xf7,0x5a,
        0x0d,0xbf,0x3a,0x0d,0x26,0x38,0x1a,0xf4,0xeb,0xa4,0xa9,0x8e,0xaa,0x9b,0x4e,0x6a
    };
    const std::uint8_t bobPublic[] = {
        0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,0xd3,0x5b,0x61,0xc2,0xec,0xe4,0x35,0x37,
        0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f
    };
    const std::uint8_t expected[] = {
        0x4a,0x5d,0x9d,0x5b,0xa4,0xce,0x2d,0xe1,0x72,0x8e,0x3b,0xf4,0x80,0x35,0x0f,0x25,
        0xe0,0x7e,0x21,0xc9,0x47,0xd1,0x9e,0x33,0x76,0xf0,0x9b,0x3c,0x1e,0x16,0x17,0x42
    };
    LMCP::RandomSource aliceSource(fixedKeyBytes, alicePrivate);
    LMCP::RandomSource bobSource(fixedKeyBytes, bobPrivate);
    LMCP::TemporaryKeyPair alice, bob;
    std::uint8_t aliceSecret[32], bobSecret[32];
    TEST_ASSERT_TRUE(alice.generate(aliceSource));
    TEST_ASSERT_TRUE(bob.generate(bobSource));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(alicePublic, alice.publicKey(), 32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(bobPublic, bob.publicKey(), 32);
    TEST_ASSERT_TRUE(alice.sharedSecret(bob.publicKey(), aliceSecret));
    TEST_ASSERT_TRUE(bob.sharedSecret(alice.publicKey(), bobSecret));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, aliceSecret, 32);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, bobSecret, 32);
    // Expected result calculated independently using HKDF-SHA256.
    const std::uint8_t expectedSession[40] = {
        0x0f,0x57,0x53,0x5c,0x76,0xe2,0x47,0xd2,0xe2,0xf8,0xbe,0xf3,0xab,0xdf,0xd6,0xb0,
        0x19,0xef,0xf8,0x31,0x80,0xbb,0xee,0x76,0x1e,0xe0,0xf4,0x03,0xa2,0x53,0x63,0xa9,
        0xa8,0x9b,0x1b,0xef,0x0f,0xd7,0x9c,0x23
    };
    std::uint8_t initiatorChallenge[16], responderChallenge[16];
    for (std::size_t i = 0; i < 16; ++i) {
        initiatorChallenge[i] = static_cast<std::uint8_t>(i);
        responderChallenge[i] = static_cast<std::uint8_t>(i + 16);
    }
    LMCP::SessionKeys aliceSession, bobSession;
    TEST_ASSERT_TRUE(aliceSession.derive(alice, bob.publicKey(), initiatorChallenge,
                                        responderChallenge, 0x1234, 0x5678, 0x9abc));
    TEST_ASSERT_TRUE(bobSession.derive(bob, alice.publicKey(), initiatorChallenge,
                                      responderChallenge, 0x1234, 0x5678, 0x9abc));
    TEST_ASSERT_TRUE(aliceSession.isReady());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expectedSession, aliceSession.initiatorToResponderKey(), 16);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expectedSession + 16, aliceSession.responderToInitiatorKey(), 16);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expectedSession + 32, aliceSession.sessionValue(), 8);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(aliceSession.initiatorToResponderKey(), bobSession.initiatorToResponderKey(), 16);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(aliceSession.responderToInitiatorKey(), bobSession.responderToInitiatorKey(), 16);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(aliceSession.sessionValue(), bobSession.sessionValue(), 8);
    LMCP::SessionKeys aliceCandidate, bobCandidate;
    TEST_ASSERT_TRUE(aliceCandidate.derive(alice, bob.publicKey(), initiatorChallenge,
                                          responderChallenge, 0x1234, 0x5678, 0x9abc));
    TEST_ASSERT_TRUE(bobCandidate.derive(bob, alice.publicKey(), initiatorChallenge,
                                        responderChallenge, 0x1234, 0x5678, 0x9abc));
    std::uint8_t aliceWindow[LMCP::DEFAULT_COUNTER_WINDOW_BYTES]{}, bobWindow[LMCP::DEFAULT_COUNTER_WINDOW_BYTES]{};
    LMCP::Session aliceActive(aliceWindow, sizeof(aliceWindow)), bobActive(bobWindow, sizeof(bobWindow));
    TEST_ASSERT_TRUE(aliceActive.activate(aliceCandidate, true));
    TEST_ASSERT_TRUE(bobActive.activate(bobCandidate, false));
    TEST_ASSERT_FALSE(aliceCandidate.isReady());
    TEST_ASSERT_FALSE(bobCandidate.isReady());
    const std::uint8_t payload[] = {0x12, 0x34};
    std::uint8_t packet[64]{}, decoded[8]{};
    std::size_t packetSize = 0, decodedSize = 0;
    std::uint32_t counter = 99;
    TEST_ASSERT_TRUE(aliceActive.encrypt(payload, sizeof(payload), packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(bobActive.decrypt(packet, packetSize, decoded, sizeof(decoded), decodedSize, counter)
                     == LMCP::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_UINT32(0, counter);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, decoded, sizeof(payload));
    TEST_ASSERT_TRUE(bobActive.decrypt(packet, packetSize, decoded, sizeof(decoded), decodedSize, counter)
                     == LMCP::ProtectedPacketResult::Repeated);
    TEST_ASSERT_TRUE(bobActive.encrypt(payload, sizeof(payload), packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(aliceActive.decrypt(packet, packetSize, decoded, sizeof(decoded), decodedSize, counter)
                     == LMCP::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_UINT32(0, counter);
    LMCP::SessionKeys sameCandidate;
    TEST_ASSERT_TRUE(sameCandidate.derive(alice, bob.publicKey(), initiatorChallenge,
                                         responderChallenge, 0x1234, 0x5678, 0x9abc));
    TEST_ASSERT_FALSE(aliceActive.activate(sameCandidate, true));
    TEST_ASSERT_TRUE(aliceActive.isActive());
    TEST_ASSERT_TRUE(aliceActive.encrypt(payload, sizeof(payload), packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(bobActive.decrypt(packet, packetSize, decoded, sizeof(decoded), decodedSize, counter)
                     == LMCP::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_UINT32(1, counter);
    aliceActive.clear();
    TEST_ASSERT_FALSE(aliceActive.isActive());
    TEST_ASSERT_FALSE(aliceActive.encrypt(payload, sizeof(payload), packet, sizeof(packet), packetSize));
    responderChallenge[0] ^= 1;
    TEST_ASSERT_TRUE(bobSession.derive(bob, alice.publicKey(), initiatorChallenge,
                                      responderChallenge, 0x1234, 0x5678, 0x9abc));
    TEST_ASSERT_NOT_EQUAL(0, std::memcmp(expectedSession, bobSession.initiatorToResponderKey(), 16));
    responderChallenge[0] ^= 1;
    TEST_ASSERT_TRUE(bobSession.derive(bob, alice.publicKey(), responderChallenge,
                                      initiatorChallenge, 0x1234, 0x5678, 0x9abc));
    TEST_ASSERT_NOT_EQUAL(0, std::memcmp(expectedSession, bobSession.initiatorToResponderKey(), 16));
    TEST_ASSERT_TRUE(bobSession.derive(bob, alice.publicKey(), initiatorChallenge,
                                      responderChallenge, 0x1234, 0x9abc, 0x5678));
    TEST_ASSERT_NOT_EQUAL(0, std::memcmp(expectedSession, bobSession.initiatorToResponderKey(), 16));
    bobSession.clear();
    TEST_ASSERT_FALSE(bobSession.isReady());
    TEST_ASSERT_EACH_EQUAL_HEX8(0, bobSession.initiatorToResponderKey(), 16);
    TEST_ASSERT_EACH_EQUAL_HEX8(0, bobSession.responderToInitiatorKey(), 16);
    TEST_ASSERT_EACH_EQUAL_HEX8(0, bobSession.sessionValue(), 8);
    bobPrivate[1] ^= 1;
    LMCP::TemporaryKeyPair other;
    TEST_ASSERT_TRUE(other.generate(bobSource));
    TEST_ASSERT_TRUE(alice.sharedSecret(other.publicKey(), aliceSecret));
    TEST_ASSERT_NOT_EQUAL(0, std::memcmp(expected, aliceSecret, sizeof(expected)));
    std::uint8_t invalid[32]{};
    TEST_ASSERT_FALSE(aliceSession.derive(alice, invalid, initiatorChallenge,
                                          responderChallenge, 0x1234, 0x5678, 0x9abc));
    TEST_ASSERT_FALSE(aliceSession.isReady());
    TEST_ASSERT_EACH_EQUAL_HEX8(0, aliceSession.initiatorToResponderKey(), 16);
    TEST_ASSERT_EACH_EQUAL_HEX8(0, aliceSession.responderToInitiatorKey(), 16);
    TEST_ASSERT_EACH_EQUAL_HEX8(0, aliceSession.sessionValue(), 8);
    TEST_ASSERT_FALSE(alice.sharedSecret(invalid, aliceSecret));
    TEST_ASSERT_EACH_EQUAL_HEX8(0, aliceSecret, sizeof(aliceSecret));
    invalid[0] = 1;
    TEST_ASSERT_FALSE(alice.sharedSecret(invalid, aliceSecret));
    TEST_ASSERT_EACH_EQUAL_HEX8(0, aliceSecret, sizeof(aliceSecret));
    alice.clear();
    TEST_ASSERT_FALSE(alice.isReady());
    TEST_ASSERT_EACH_EQUAL_HEX8(0, alice.publicKey(), 32);
    TEST_ASSERT_FALSE(alice.sharedSecret(bob.publicKey(), aliceSecret));
    TEST_ASSERT_EACH_EQUAL_HEX8(0, aliceSecret, sizeof(aliceSecret));
    TestRandom failed{1, 0, true};
    LMCP::RandomSource failedSource(fillTestRandom, &failed);
    TEST_ASSERT_FALSE(bob.generate(failedSource));
    TEST_ASSERT_FALSE(bob.isReady());
    TEST_ASSERT_EACH_EQUAL_HEX8(0, bob.publicKey(), 32);
    TEST_ASSERT_FALSE(bob.sharedSecret(alicePublic, bobSecret));
    TEST_ASSERT_EACH_EQUAL_HEX8(0, bobSecret, sizeof(bobSecret));
}

// Derive matching keys for both sides; each seed gives a different session.
static void deriveSessionPair(std::uint8_t seed, LMCP::SessionKeys& initiator, LMCP::SessionKeys& responder) {
    std::uint8_t aliceBytes[32], bobBytes[32], initiatorChallenge[16], responderChallenge[16];
    for (std::size_t i = 0; i < 32; ++i) {
        aliceBytes[i] = static_cast<std::uint8_t>(seed + i);
        bobBytes[i] = static_cast<std::uint8_t>(seed * 3 + i);
    }
    for (std::size_t i = 0; i < 16; ++i) {
        initiatorChallenge[i] = static_cast<std::uint8_t>(seed ^ i);
        responderChallenge[i] = static_cast<std::uint8_t>(seed + 2 * i);
    }
    LMCP::RandomSource aliceSource(fixedKeyBytes, aliceBytes), bobSource(fixedKeyBytes, bobBytes);
    LMCP::TemporaryKeyPair alice, bob;
    TEST_ASSERT_TRUE(alice.generate(aliceSource));
    TEST_ASSERT_TRUE(bob.generate(bobSource));
    TEST_ASSERT_TRUE(initiator.derive(alice, bob.publicKey(), initiatorChallenge,
                                      responderChallenge, 0x1234, 0x5678, 0x9abc));
    TEST_ASSERT_TRUE(responder.derive(bob, alice.publicKey(), initiatorChallenge,
                                      responderChallenge, 0x1234, 0x5678, 0x9abc));
}

static LMCP::ProtectedPacketResult openWith(LMCP::Session& session, const std::uint8_t* packet,
                                            std::size_t size, std::uint32_t& counter) {
    std::uint8_t body[8];
    std::size_t bodySize = 0;
    return session.decrypt(packet, size, body, sizeof(body), bodySize, counter);
}

void test_replaced_session_receives_only_during_grace() {
    std::uint8_t aliceWindow[4]{}, alicePrevious[4]{}, bobWindow[4]{}, bobPrevious[4]{};
    LMCP::Session alice(aliceWindow, sizeof(aliceWindow), alicePrevious, sizeof(alicePrevious));
    LMCP::Session bob(bobWindow, sizeof(bobWindow), bobPrevious, sizeof(bobPrevious));
    LMCP::SessionKeys aliceKeys, bobKeys;
    deriveSessionPair(1, aliceKeys, bobKeys);
    TEST_ASSERT_TRUE(alice.activate(aliceKeys, true));
    TEST_ASSERT_TRUE(bob.activate(bobKeys, false));
    TEST_ASSERT_FALSE(bob.keepPreviousUntil(1000));  // nothing was replaced

    // Two packets under the first session; one arrives before the renewal.
    const std::uint8_t payload[] = {0x42};
    std::uint8_t first[64], second[64], third[64], packet[64];
    std::size_t firstSize, secondSize, thirdSize, packetSize;
    std::uint32_t counter = 0;
    std::memset(first, 0, sizeof(first));
    std::memset(second, 0, sizeof(second));
    std::memset(third, 0, sizeof(third));
    TEST_ASSERT_TRUE(alice.encrypt(payload, sizeof(payload), first, sizeof(first), firstSize));
    TEST_ASSERT_TRUE(alice.encrypt(payload, sizeof(payload), second, sizeof(second), secondSize));
    TEST_ASSERT_TRUE(alice.encrypt(payload, sizeof(payload), third, sizeof(third), thirdSize));
    TEST_ASSERT_TRUE(openWith(bob, first, firstSize, counter) == LMCP::ProtectedPacketResult::Accepted);

    deriveSessionPair(2, aliceKeys, bobKeys);
    TEST_ASSERT_TRUE(alice.activate(aliceKeys, true));
    TEST_ASSERT_TRUE(bob.activate(bobKeys, false));
    TEST_ASSERT_TRUE(bob.hasPrevious());
    // Without a grace deadline the old keys are not used.
    TEST_ASSERT_TRUE(openWith(bob, second, secondSize, counter) == LMCP::ProtectedPacketResult::Invalid);
    TEST_ASSERT_TRUE(bob.keepPreviousUntil(1000));

    // The late packet is accepted once, with the old session's replay window.
    TEST_ASSERT_TRUE(openWith(bob, second, secondSize, counter) == LMCP::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_UINT32(1, counter);
    TEST_ASSERT_TRUE(openWith(bob, second, secondSize, counter) == LMCP::ProtectedPacketResult::Repeated);
    TEST_ASSERT_TRUE(openWith(bob, first, firstSize, counter) == LMCP::ProtectedPacketResult::Repeated);

    // New packets use only the new keys: alice's new packet opens with bob's new keys.
    TEST_ASSERT_TRUE(bob.encrypt(payload, sizeof(payload), packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(openWith(alice, packet, packetSize, counter) == LMCP::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_UINT32(0, counter);

    // After the grace period the old keys are deleted.
    TEST_ASSERT_FALSE(bob.expireIfDue(999));
    TEST_ASSERT_TRUE(bob.hasPrevious());
    TEST_ASSERT_FALSE(bob.expireIfDue(1000));
    TEST_ASSERT_FALSE(bob.hasPrevious());
    TEST_ASSERT_TRUE(bob.isActive());
    TEST_ASSERT_TRUE(openWith(bob, third, thirdSize, counter) == LMCP::ProtectedPacketResult::Invalid);
}

// Old keys without their received-counter history would accept a packet
// again, so a session whose history cannot move keeps no old keys.
void test_replaced_session_is_not_kept_without_its_history() {
    std::uint8_t aliceWindow[4]{}, bobWindow[4]{}, bobPrevious[2]{};
    LMCP::Session alice(aliceWindow, sizeof(aliceWindow));
    LMCP::Session bob(bobWindow, sizeof(bobWindow), bobPrevious, sizeof(bobPrevious));
    LMCP::SessionKeys aliceKeys, bobKeys;
    deriveSessionPair(1, aliceKeys, bobKeys);
    TEST_ASSERT_TRUE(alice.activate(aliceKeys, true));
    TEST_ASSERT_TRUE(bob.activate(bobKeys, false));
    const std::uint8_t payload[] = {0x42};
    std::uint8_t first[64]{};
    std::size_t firstSize = 0;
    std::uint32_t counter = 0;
    TEST_ASSERT_TRUE(alice.encrypt(payload, sizeof(payload), first, sizeof(first), firstSize));
    TEST_ASSERT_TRUE(openWith(bob, first, firstSize, counter) == LMCP::ProtectedPacketResult::Accepted);

    deriveSessionPair(2, aliceKeys, bobKeys);
    TEST_ASSERT_TRUE(bob.activate(bobKeys, false));
    TEST_ASSERT_TRUE(bob.isActive());
    TEST_ASSERT_FALSE(bob.hasPrevious());
    TEST_ASSERT_FALSE(bob.keepPreviousUntil(1000));
    TEST_ASSERT_TRUE(openWith(bob, first, firstSize, counter) != LMCP::ProtectedPacketResult::Accepted);
}

void test_replaced_session_is_deleted_with_the_session() {
    std::uint8_t window[4]{}, previous[4]{}, peerWindow[4]{};
    LMCP::Session bob(window, sizeof(window), previous, sizeof(previous));
    LMCP::Session alice(peerWindow, sizeof(peerWindow));
    LMCP::SessionKeys aliceKeys, bobKeys;
    deriveSessionPair(1, aliceKeys, bobKeys);
    TEST_ASSERT_TRUE(alice.activate(aliceKeys, true));
    TEST_ASSERT_TRUE(bob.activate(bobKeys, false));
    const std::uint8_t payload[] = {0x42};
    std::uint8_t late[64]{};
    std::size_t lateSize;
    std::uint32_t counter = 0;
    TEST_ASSERT_TRUE(alice.encrypt(payload, sizeof(payload), late, sizeof(late), lateSize));

    // A further replacement deletes the first session's keys at once.
    deriveSessionPair(2, aliceKeys, bobKeys);
    TEST_ASSERT_TRUE(bob.activate(bobKeys, false));
    TEST_ASSERT_TRUE(bob.keepPreviousUntil(1000));
    deriveSessionPair(3, aliceKeys, bobKeys);
    TEST_ASSERT_TRUE(bob.activate(bobKeys, false));
    TEST_ASSERT_TRUE(bob.keepPreviousUntil(1000));
    TEST_ASSERT_TRUE(openWith(bob, late, lateSize, counter) == LMCP::ProtectedPacketResult::Invalid);

    // Ending the session for another reason deletes the replaced keys too.
    TEST_ASSERT_TRUE(bob.hasPrevious());
    TEST_ASSERT_TRUE(bob.setExpiry(500));
    TEST_ASSERT_TRUE(bob.expireIfDue(500));
    TEST_ASSERT_FALSE(bob.hasPrevious());
    deriveSessionPair(4, aliceKeys, bobKeys);
    TEST_ASSERT_TRUE(bob.activate(bobKeys, false));
    TEST_ASSERT_FALSE(bob.hasPrevious());
    deriveSessionPair(5, aliceKeys, bobKeys);
    TEST_ASSERT_TRUE(bob.activate(bobKeys, false));
    TEST_ASSERT_TRUE(bob.hasPrevious());
    bob.clear();
    TEST_ASSERT_FALSE(bob.hasPrevious());

    // Without storage for a previous window, a replaced session is not kept.
    LMCP::Session plain(peerWindow, sizeof(peerWindow));
    deriveSessionPair(6, aliceKeys, bobKeys);
    TEST_ASSERT_TRUE(plain.activate(bobKeys, false));
    deriveSessionPair(7, aliceKeys, bobKeys);
    TEST_ASSERT_TRUE(plain.activate(bobKeys, false));
    TEST_ASSERT_FALSE(plain.hasPrevious());
}

void test_mbedtls_hkdf_available() {
    // RFC 5869 test case 1 checks the linked library with known SHA-256 inputs.
    const std::uint8_t key[22] = {
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,
        0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b,0x0b
    };
    const std::uint8_t salt[] = {0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x0c};
    const std::uint8_t info[] = {0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9};
    const std::uint8_t expected[] = {
        0x3c,0xb2,0x5f,0x25,0xfa,0xac,0xd5,0x7a,0x90,0x43,0x4f,0x64,0xd0,0x36,0x2f,0x2a,
        0x2d,0x2d,0x0a,0x90,0xcf,0x1a,0x5a,0x4c,0x5d,0xb0,0x2d,0x56,0xec,0xc4,0xc5,0xbf,
        0x34,0x00,0x72,0x08,0xd5,0xb8,0x87,0x18,0x58,0x65
    };
    std::uint8_t output[sizeof(expected)]{};
    const auto* sha256 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    TEST_ASSERT_NOT_NULL(sha256);
    TEST_ASSERT_EQUAL_INT(0, mbedtls_hkdf(sha256, salt, sizeof(salt), key, sizeof(key),
                                          info, sizeof(info), output, sizeof(output)));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, output, sizeof(expected));
}

void test_mbedtls_ccm_available() {
    const std::uint8_t key[16]{};
    const std::uint8_t nonce[12]{};
    const std::uint8_t plain[] = {0x12, 0x34, 0x56};
    std::uint8_t encrypted[sizeof(plain)]{}, decrypted[sizeof(plain)]{}, tag[12]{};
    mbedtls_ccm_context context;
    mbedtls_ccm_init(&context);
    const int keyResult = mbedtls_ccm_setkey(&context, MBEDTLS_CIPHER_ID_AES, key, 128);
    const int encryptResult = keyResult == 0 ? mbedtls_ccm_encrypt_and_tag(
        &context, sizeof(plain), nonce, sizeof(nonce), nullptr, 0, plain, encrypted, tag, sizeof(tag)) : -1;
    const int decryptResult = encryptResult == 0 ? mbedtls_ccm_auth_decrypt(
        &context, sizeof(plain), nonce, sizeof(nonce), nullptr, 0, encrypted, decrypted, tag, sizeof(tag)) : -1;
    mbedtls_ccm_free(&context);
    TEST_ASSERT_EQUAL_INT(0, keyResult);
    TEST_ASSERT_EQUAL_INT(0, encryptResult);
    TEST_ASSERT_EQUAL_INT(0, decryptResult);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(plain, decrypted, sizeof(plain));
}


} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_authentication_response_signatures);
    RUN_TEST(test_secure_random_interface);
    RUN_TEST(test_temporary_key_exchange);
    RUN_TEST(test_replaced_session_receives_only_during_grace);
    RUN_TEST(test_replaced_session_is_not_kept_without_its_history);
    RUN_TEST(test_replaced_session_is_deleted_with_the_session);
    RUN_TEST(test_mbedtls_hkdf_available);
    RUN_TEST(test_mbedtls_ccm_available);
    return UNITY_END();
}

