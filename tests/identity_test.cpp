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

// A byte-order example, not a real public key or root signature.
const std::array<std::uint8_t, 103> encoded = {{
    0x12, 0x34, 0x56, 0x78, 0x05, 0x9a, 0xbc,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
    0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
    0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf
}};

lmcp::IdentityRecord makeRecord() {
    lmcp::IdentityRecord record{};
    record.networkId = 0x1234;
    record.nodeId = 0x5678;
    record.roles = 0x05;
    record.recordVersion = 0x9abc;
    for (std::size_t i = 0; i < lmcp::SIGNING_PUBLIC_KEY_SIZE; ++i) {
        record.publicSigningKey[i] = static_cast<std::uint8_t>(i);
    }
    for (std::size_t i = 0; i < lmcp::ROOT_SIGNATURE_SIZE; ++i) {
        record.rootSignature[i] = static_cast<std::uint8_t>(0x80 + i);
    }
    return record;
}

void assertRecordsEqual(const lmcp::IdentityRecord& expected, const lmcp::IdentityRecord& actual) {
    TEST_ASSERT_EQUAL_HEX16(expected.networkId, actual.networkId);
    TEST_ASSERT_EQUAL_HEX16(expected.nodeId, actual.nodeId);
    TEST_ASSERT_EQUAL_HEX8(expected.roles, actual.roles);
    TEST_ASSERT_EQUAL_HEX16(expected.recordVersion, actual.recordVersion);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.publicSigningKey, actual.publicSigningKey,
                                 lmcp::SIGNING_PUBLIC_KEY_SIZE);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.rootSignature, actual.rootSignature,
                                 lmcp::ROOT_SIGNATURE_SIZE);
}

void test_writes_identity_record_in_wire_order() {
    const auto record = makeRecord();
    std::array<std::uint8_t, lmcp::IDENTITY_RECORD_SIZE + 1> bytes{};
    bytes.back() = 0x7e;
    TEST_ASSERT_TRUE(lmcp::writeIdentityRecord(record, bytes.data(), bytes.size()));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(encoded.data(), bytes.data(), encoded.size());
    TEST_ASSERT_EQUAL_HEX8(0x7e, bytes.back());
}

void test_reads_identity_record_fields() {
    const auto expected = makeRecord();
    lmcp::IdentityRecord actual{};
    TEST_ASSERT_TRUE(lmcp::readIdentityRecord(encoded.data(), encoded.size(), actual));
    assertRecordsEqual(expected, actual);
}

void test_short_or_missing_write_does_not_change_buffer() {
    const auto record = makeRecord();
    std::array<std::uint8_t, lmcp::IDENTITY_RECORD_SIZE> bytes;
    bytes.fill(0x7e);
    TEST_ASSERT_FALSE(lmcp::writeIdentityRecord(record, bytes.data(), bytes.size() - 1));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, bytes.data(), bytes.size());
    TEST_ASSERT_FALSE(lmcp::writeIdentityRecord(record, nullptr, lmcp::IDENTITY_RECORD_SIZE));
}

void test_short_or_missing_read_does_not_change_record() {
    const auto expected = makeRecord();
    auto actual = expected;
    TEST_ASSERT_FALSE(lmcp::readIdentityRecord(encoded.data(), encoded.size() - 1, actual));
    assertRecordsEqual(expected, actual);
    TEST_ASSERT_FALSE(lmcp::readIdentityRecord(nullptr, lmcp::IDENTITY_RECORD_SIZE, actual));
    assertRecordsEqual(expected, actual);
}

void test_modi_body() {
    const lmcp::Modi message{makeRecord()};
    std::array<std::uint8_t, lmcp::MODI_BODY_SIZE + 1> bytes{};
    bytes.back() = 0x7e;
    TEST_ASSERT_TRUE(lmcp::writeModi(message, bytes.data(), lmcp::MODI_BODY_SIZE));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(encoded.data(), bytes.data(), encoded.size());
    TEST_ASSERT_EQUAL_HEX8(0x7e, bytes.back());
    lmcp::Modi decoded{};
    TEST_ASSERT_TRUE(lmcp::readModi(encoded.data(), encoded.size(), decoded));
    assertRecordsEqual(message.identity, decoded.identity);

    bytes.fill(0x7e);
    TEST_ASSERT_FALSE(lmcp::writeModi(message, nullptr, lmcp::MODI_BODY_SIZE));
    TEST_ASSERT_FALSE(lmcp::writeModi(message, bytes.data(), lmcp::MODI_BODY_SIZE - 1));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, bytes.data(), bytes.size());
    TEST_ASSERT_FALSE(lmcp::readModi(nullptr, lmcp::MODI_BODY_SIZE, decoded));
    TEST_ASSERT_FALSE(lmcp::readModi(bytes.data(), lmcp::MODI_BODY_SIZE - 1, decoded));
    assertRecordsEqual(message.identity, decoded.identity);
}

// Signed independently using an Ed25519 test key. This key must never be used on a network.
void test_checks_root_signature_and_rejects_changes() {
    const std::uint8_t rootKey[32] = {
        0x03,0xa1,0x07,0xbf,0xf3,0xce,0x10,0xbe,0x1d,0x70,0xdd,0x18,0xe7,0x4b,0xc0,0x99,
        0x67,0xe4,0xd6,0x30,0x9b,0xa5,0x0d,0x5f,0x1d,0xdc,0x86,0x64,0x12,0x55,0x31,0xb8
    };
    const std::uint8_t signature[64] = {
        0x3a,0xbd,0x06,0x25,0x01,0xc0,0x75,0x1e,0x63,0x59,0x69,0x04,0x04,0xdf,0x59,0xd0,
        0x52,0x22,0xa2,0x53,0xa5,0x50,0x73,0x09,0x88,0x1e,0x6b,0xc0,0x06,0x04,0x23,0xfd,
        0xf7,0x44,0x3d,0xd0,0x14,0xe7,0x49,0xf0,0x2f,0x92,0x81,0xda,0xe6,0xd1,0xf5,0xb5,
        0x0f,0xe4,0x81,0x35,0xaf,0x84,0x2e,0x9b,0xda,0xea,0xc3,0x02,0xfc,0x5b,0xc5,0x05
    };
    auto record = makeRecord();
    for (std::size_t i = 0; i < sizeof(signature); ++i) record.rootSignature[i] = signature[i];
    TEST_ASSERT_TRUE(lmcp::verifyIdentityRecord(record, rootKey));
    TEST_ASSERT_TRUE(lmcp::verifyPeerIdentity(record, rootKey, 0x1234, 0x5678));
    TEST_ASSERT_FALSE(lmcp::verifyPeerIdentity(record, rootKey, 0x1235, 0x5678));
    TEST_ASSERT_FALSE(lmcp::verifyPeerIdentity(record, rootKey, 0x1234, 0x5679));
    TEST_ASSERT_FALSE(lmcp::verifyPeerIdentity(record, nullptr, 0x1234, 0x5678));
    TEST_ASSERT_FALSE(lmcp::verifyIdentityRecord(record, nullptr));
    auto changed = record; changed.networkId ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyIdentityRecord(changed, rootKey));
    changed = record; changed.nodeId ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyIdentityRecord(changed, rootKey));
    changed = record; changed.roles ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyIdentityRecord(changed, rootKey));
    changed = record; changed.recordVersion ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyIdentityRecord(changed, rootKey));
    changed = record; changed.publicSigningKey[0] ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyIdentityRecord(changed, rootKey));
    changed = record; changed.rootSignature[0] ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyIdentityRecord(changed, rootKey));
    TEST_ASSERT_FALSE(lmcp::verifyPeerIdentity(changed, rootKey, 0x1234, 0x5678));
    std::uint8_t otherKey[32]{};
    TEST_ASSERT_FALSE(lmcp::verifyIdentityRecord(record, otherKey));
}

// Fixed test keys make the signed records repeatable. Never use these keys on a network.
void test_identity_store_accepts_only_valid_current_records() {
    std::uint8_t seed[32]{};
    std::uint8_t privateKey[64];
    std::uint8_t rootKey[32];
    crypto_ed25519_key_pair(privateKey, rootKey, seed);
    auto sign = [&](lmcp::IdentityRecord& record) {
        std::uint8_t bytes[lmcp::IDENTITY_RECORD_SIZE];
        lmcp::writeIdentityRecord(record, bytes, sizeof(bytes));
        crypto_ed25519_sign(record.rootSignature, privateKey, bytes,
                            lmcp::IDENTITY_RECORD_SIZE - lmcp::ROOT_SIGNATURE_SIZE);
    };

    lmcp::KnownIdentity entries[2]{};
    lmcp::IdentityStore store(entries, 2);
    auto first = makeRecord();
    first.recordVersion = 1;
    sign(first);
    TEST_ASSERT_NULL(store.find(first.nodeId));
    TEST_ASSERT_TRUE(store.accept(first, rootKey, 0x1234, 0x5678) == lmcp::IdentityResult::Accepted);
    TEST_ASSERT_EQUAL_UINT16(1, store.find(first.nodeId)->recordVersion);
    TEST_ASSERT_EQUAL_HEX8(0x05, store.find(first.nodeId)->roles);
    TEST_ASSERT_TRUE(store.accept(first, rootKey, 0x1234, 0x5678) == lmcp::IdentityResult::Accepted);

    auto newer = first;
    newer.recordVersion = 2;
    newer.roles = 0x01;
    TEST_ASSERT_TRUE(store.accept(newer, rootKey, 0x1234, 0x5678) == lmcp::IdentityResult::Invalid);
    TEST_ASSERT_EQUAL_UINT16(1, store.find(first.nodeId)->recordVersion);
    TEST_ASSERT_EQUAL_HEX8(0x05, store.find(first.nodeId)->roles);
    auto reserved = newer;
    reserved.roles = 0x80;
    sign(reserved);
    TEST_ASSERT_TRUE(store.accept(reserved, rootKey, 0x1234, 0x5678) == lmcp::IdentityResult::Invalid);
    TEST_ASSERT_EQUAL_UINT16(1, store.find(first.nodeId)->recordVersion);
    TEST_ASSERT_EQUAL_HEX8(0x05, store.find(first.nodeId)->roles);
    sign(newer);
    TEST_ASSERT_TRUE(store.accept(newer, rootKey, 0x1235, 0x5678) == lmcp::IdentityResult::Invalid);
    TEST_ASSERT_TRUE(store.accept(newer, rootKey, 0x1234, 0x5679) == lmcp::IdentityResult::Invalid);
    TEST_ASSERT_TRUE(store.accept(newer, rootKey, 0x1234, 0x5678) == lmcp::IdentityResult::Accepted);
    TEST_ASSERT_EQUAL_UINT16(2, store.find(first.nodeId)->recordVersion);
    TEST_ASSERT_EQUAL_HEX8(0x01, store.find(first.nodeId)->roles);
    TEST_ASSERT_TRUE(store.accept(first, rootKey, 0x1234, 0x5678) == lmcp::IdentityResult::OlderVersion);
    TEST_ASSERT_EQUAL_HEX8(0x01, store.find(first.nodeId)->roles);

    auto second = first;
    second.nodeId = 0x7777;
    sign(second);
    TEST_ASSERT_TRUE(store.accept(second, rootKey, 0x1234, 0x7777) == lmcp::IdentityResult::Accepted);
    auto third = second;
    third.nodeId = 0x8888;
    sign(third);
    TEST_ASSERT_TRUE(store.accept(third, rootKey, 0x1234, 0x8888) == lmcp::IdentityResult::Full);
    TEST_ASSERT_NULL(store.find(third.nodeId));
    newer.recordVersion = 3;
    sign(newer);
    TEST_ASSERT_TRUE(store.accept(newer, rootKey, 0x1234, 0x5678) == lmcp::IdentityResult::Accepted);
    auto zero = first;
    zero.recordVersion = 0;
    sign(zero);
    TEST_ASSERT_TRUE(store.accept(zero, rootKey, 0x1234, 0x5678) == lmcp::IdentityResult::Invalid);
    lmcp::IdentityStore empty(nullptr, 2);
    TEST_ASSERT_TRUE(empty.accept(first, rootKey, 0x1234, 0x5678) == lmcp::IdentityResult::Full);
}

void test_authentication_response_signatures() {
    // Fixed test key and signature generated independently for the §4.2 field order.
    std::uint8_t seed[32];
    for (std::size_t i = 0; i < sizeof(seed); ++i) seed[i] = static_cast<std::uint8_t>(i);
    std::uint8_t privateKey[64], publicKey[32], signature[64];
    crypto_ed25519_key_pair(privateKey, publicKey, seed);
    lmcp::AuthenticationResponse response{};
    response.messageType = lmcp::MessageType::AUTHREP;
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
    TEST_ASSERT_TRUE(lmcp::signAuthenticationResponse(response, privateKey, signature));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, signature, sizeof(expected));
    TEST_ASSERT_TRUE(lmcp::verifyAuthenticationResponse(response, publicKey, expected));
    auto changed = response;
    changed.messageType = lmcp::MessageType::AUTHO;
    TEST_ASSERT_FALSE(lmcp::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.temporaryPublicKey[0] ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.initiatorChallenge[0] ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.responderChallenge[0] ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.networkId ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.initiatorId ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.responderId ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyAuthenticationResponse(changed, publicKey, signature));
    changed = response; changed.senderRecordVersion ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyAuthenticationResponse(changed, publicKey, signature));
    std::uint8_t wrongKey[32]{};
    TEST_ASSERT_FALSE(lmcp::verifyAuthenticationResponse(response, wrongKey, signature));
    signature[0] ^= 1;
    TEST_ASSERT_FALSE(lmcp::verifyAuthenticationResponse(response, publicKey, signature));
    changed = response; changed.messageType = lmcp::MessageType::AUTHO;
    TEST_ASSERT_TRUE(lmcp::signAuthenticationResponse(changed, privateKey, signature));
    TEST_ASSERT_TRUE(lmcp::verifyAuthenticationResponse(changed, publicKey, signature));
    std::uint8_t unchanged[64];
    for (auto& byte : unchanged) byte = 0x7e;
    changed.messageType = lmcp::MessageType::AUTHA;
    TEST_ASSERT_FALSE(lmcp::signAuthenticationResponse(changed, privateKey, unchanged));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, unchanged, sizeof(unchanged));
    TEST_ASSERT_FALSE(lmcp::verifyAuthenticationResponse(changed, publicKey, signature));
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
    const lmcp::RandomSource source(fillTestRandom, &state);
    std::uint8_t challenge[lmcp::AUTH_CHALLENGE_SIZE]{};
    TEST_ASSERT_TRUE(lmcp::createChallenge(source, challenge));
    TEST_ASSERT_EQUAL_UINT(1, state.calls);
    for (std::size_t i = 0; i < sizeof(challenge); ++i) {
        TEST_ASSERT_EQUAL_HEX8(i + 1, challenge[i]);
    }
    TEST_ASSERT_TRUE(lmcp::createChallenge(source, challenge));
    TEST_ASSERT_EQUAL_UINT(2, state.calls);
    TEST_ASSERT_EQUAL_HEX8(17, challenge[0]);
    TEST_ASSERT_TRUE(source.fill(nullptr, 0));
    TEST_ASSERT_FALSE(source.fill(nullptr, 1));
    TEST_ASSERT_EQUAL_UINT(2, state.calls);

    state.fail = true;
    TEST_ASSERT_FALSE(lmcp::createChallenge(source, challenge));
    TEST_ASSERT_EQUAL_UINT(3, state.calls);
    TEST_ASSERT_EACH_EQUAL_HEX8(0, challenge, sizeof(challenge));
    const lmcp::RandomSource missing(nullptr, nullptr);
    challenge[0] = 0x7e;
    TEST_ASSERT_FALSE(lmcp::createChallenge(missing, challenge));
    TEST_ASSERT_EACH_EQUAL_HEX8(0, challenge, sizeof(challenge));
}

// RFC 7748 §6.1 keys are public test values, not keys for a real network.
bool fixedKeyBytes(void* context, std::uint8_t* output, std::size_t size) {
    if (size != lmcp::X25519_KEY_SIZE) return false;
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
    lmcp::RandomSource aliceSource(fixedKeyBytes, alicePrivate);
    lmcp::RandomSource bobSource(fixedKeyBytes, bobPrivate);
    lmcp::TemporaryKeyPair alice, bob;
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
    lmcp::SessionKeys aliceSession, bobSession;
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
    lmcp::SessionKeys aliceCandidate, bobCandidate;
    TEST_ASSERT_TRUE(aliceCandidate.derive(alice, bob.publicKey(), initiatorChallenge,
                                          responderChallenge, 0x1234, 0x5678, 0x9abc));
    TEST_ASSERT_TRUE(bobCandidate.derive(bob, alice.publicKey(), initiatorChallenge,
                                        responderChallenge, 0x1234, 0x5678, 0x9abc));
    std::uint8_t aliceWindow[lmcp::DEFAULT_COUNTER_WINDOW_BYTES]{}, bobWindow[lmcp::DEFAULT_COUNTER_WINDOW_BYTES]{};
    lmcp::Session aliceActive(aliceWindow, sizeof(aliceWindow)), bobActive(bobWindow, sizeof(bobWindow));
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
                     == lmcp::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_UINT32(0, counter);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, decoded, sizeof(payload));
    TEST_ASSERT_TRUE(bobActive.decrypt(packet, packetSize, decoded, sizeof(decoded), decodedSize, counter)
                     == lmcp::ProtectedPacketResult::Repeated);
    TEST_ASSERT_TRUE(bobActive.encrypt(payload, sizeof(payload), packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(aliceActive.decrypt(packet, packetSize, decoded, sizeof(decoded), decodedSize, counter)
                     == lmcp::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_UINT32(0, counter);
    lmcp::SessionKeys sameCandidate;
    TEST_ASSERT_TRUE(sameCandidate.derive(alice, bob.publicKey(), initiatorChallenge,
                                         responderChallenge, 0x1234, 0x5678, 0x9abc));
    TEST_ASSERT_FALSE(aliceActive.activate(sameCandidate, true));
    TEST_ASSERT_TRUE(aliceActive.isActive());
    TEST_ASSERT_TRUE(aliceActive.encrypt(payload, sizeof(payload), packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(bobActive.decrypt(packet, packetSize, decoded, sizeof(decoded), decodedSize, counter)
                     == lmcp::ProtectedPacketResult::Accepted);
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
    lmcp::TemporaryKeyPair other;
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
    lmcp::RandomSource failedSource(fillTestRandom, &failed);
    TEST_ASSERT_FALSE(bob.generate(failedSource));
    TEST_ASSERT_FALSE(bob.isReady());
    TEST_ASSERT_EACH_EQUAL_HEX8(0, bob.publicKey(), 32);
    TEST_ASSERT_FALSE(bob.sharedSecret(alicePublic, bobSecret));
    TEST_ASSERT_EACH_EQUAL_HEX8(0, bobSecret, sizeof(bobSecret));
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

void test_authentication_exchange_prepares_matching_keys() {
    std::uint8_t rootSeed[32]{}, aliceSeed[32]{}, bobSeed[32]{};
    rootSeed[0] = 1; aliceSeed[0] = 2; bobSeed[0] = 3;
    std::uint8_t rootPrivate[64], rootPublic[32], alicePrivate[64], alicePublic[32], bobPrivate[64], bobPublic[32];
    crypto_ed25519_key_pair(rootPrivate, rootPublic, rootSeed);
    crypto_ed25519_key_pair(alicePrivate, alicePublic, aliceSeed);
    crypto_ed25519_key_pair(bobPrivate, bobPublic, bobSeed);
    auto aliceRecord = makeRecord();
    auto bobRecord = makeRecord();
    aliceRecord.networkId = bobRecord.networkId = 0x1234;
    aliceRecord.nodeId = 1; bobRecord.nodeId = 2;
    aliceRecord.recordVersion = 1; bobRecord.recordVersion = 2;
    for (std::size_t i = 0; i < 32; ++i) {
        aliceRecord.publicSigningKey[i] = alicePublic[i];
        bobRecord.publicSigningKey[i] = bobPublic[i];
    }
    auto signRecord = [&](lmcp::IdentityRecord& record) {
        std::uint8_t bytes[lmcp::IDENTITY_RECORD_SIZE];
        lmcp::writeIdentityRecord(record, bytes, sizeof(bytes));
        crypto_ed25519_sign(record.rootSignature, rootPrivate, bytes,
                            lmcp::IDENTITY_RECORD_SIZE - lmcp::ROOT_SIGNATURE_SIZE);
    };
    signRecord(aliceRecord); signRecord(bobRecord);
    TestRandom aliceRandom{1, 0, false}, bobRandom{90, 0, false};
    lmcp::RandomSource aliceSource(fillTestRandom, &aliceRandom), bobSource(fillTestRandom, &bobRandom);
    lmcp::KnownIdentity aliceEntries[2]{}, bobEntries[2]{};
    lmcp::IdentityStore aliceStore(aliceEntries, 2), bobStore(bobEntries, 2);
    lmcp::AuthenticationAttempt alice(aliceRecord, alicePrivate, rootPublic, aliceSource, aliceStore);
    lmcp::AuthenticationAttempt bob(bobRecord, bobPrivate, rootPublic, bobSource, bobStore);
    lmcp::AuthA start{};
    lmcp::AuthRep reply{};
    lmcp::AuthO finish{};
    TEST_ASSERT_FALSE(alice.start(1, start));
    TEST_ASSERT_TRUE(alice.start(2, start));
    auto badStart = start;
    badStart.identity.rootSignature[0] ^= 1;
    TEST_ASSERT_FALSE(bob.respond(1, badStart, reply));
    TEST_ASSERT_TRUE(bob.respond(1, start, reply));
    auto badReply = reply;
    badReply.signature[0] ^= 1;
    TEST_ASSERT_FALSE(alice.finish(2, badReply, finish));
    TEST_ASSERT_FALSE(alice.finish(3, reply, finish));
    TEST_ASSERT_FALSE(alice.candidateKeys().isReady());
    TEST_ASSERT_TRUE(alice.finish(2, reply, finish));
    TEST_ASSERT_TRUE(alice.candidateKeys().isReady());
    auto badFinish = finish;
    badFinish.signature[0] ^= 1;
    TEST_ASSERT_FALSE(bob.receiveFinish(1, badFinish));
    TEST_ASSERT_FALSE(bob.candidateKeys().isReady());
    TEST_ASSERT_TRUE(bob.receiveFinish(1, finish));
    TEST_ASSERT_TRUE(bob.candidateKeys().isReady());
    TEST_ASSERT_EQUAL_HEX8_ARRAY(alice.candidateKeys().initiatorToResponderKey(),
                                bob.candidateKeys().initiatorToResponderKey(), 16);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(alice.candidateKeys().responderToInitiatorKey(),
                                bob.candidateKeys().responderToInitiatorKey(), 16);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(alice.candidateKeys().sessionValue(), bob.candidateKeys().sessionValue(), 8);
    std::uint8_t aliceWindow[lmcp::DEFAULT_COUNTER_WINDOW_BYTES]{}, bobWindow[lmcp::DEFAULT_COUNTER_WINDOW_BYTES]{};
    lmcp::Session aliceSession(aliceWindow, sizeof(aliceWindow)), bobSession(bobWindow, sizeof(bobWindow));
    const std::uint8_t payload[] = {0x42, 0x13};
    std::uint8_t packet[64]{}, result[4]{};
    std::size_t packetSize = 0, resultSize = 0;
    std::uint32_t counter = 99;
    lmcp::PacketHeader ackHeader{};
    ackHeader.messageType = static_cast<std::uint8_t>(lmcp::MessageType::ACK);
    ackHeader.networkId = 0x1234;
    ackHeader.sourceId = 2; ackHeader.destinationId = 1;
    ackHeader.nextHopId = 1; ackHeader.currentSenderId = 2;
    ackHeader.hopLimit = 1; ackHeader.packetId = 9;
    TEST_ASSERT_FALSE(bob.confirmResponder(bobSession, ackHeader, 0x1234, packet, 32, packetSize));
    TEST_ASSERT_FALSE(bobSession.isActive());
    TEST_ASSERT_TRUE(bob.confirmResponder(bobSession, ackHeader, 0x1234, packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(bobSession.isActive());
    TEST_ASSERT_FALSE(aliceSession.isActive());
    TEST_ASSERT_EQUAL_UINT(33, packetSize);
    TEST_ASSERT_FALSE(alice.confirmInitiator(aliceSession, 0x1235, packet, packetSize));
    TEST_ASSERT_FALSE(aliceSession.isActive());
    packet[9] = 3;
    TEST_ASSERT_FALSE(alice.confirmInitiator(aliceSession, 0x1234, packet, packetSize));
    TEST_ASSERT_FALSE(aliceSession.isActive());
    packet[9] = 1;
    packet[packetSize - 1] ^= 1;
    TEST_ASSERT_FALSE(alice.confirmInitiator(aliceSession, 0x1234, packet, packetSize));
    TEST_ASSERT_FALSE(aliceSession.isActive());
    packet[packetSize - 1] ^= 1;
    TEST_ASSERT_TRUE(alice.confirmInitiator(aliceSession, 0x1234, packet, packetSize));
    TEST_ASSERT_TRUE(aliceSession.isActive());
    TEST_ASSERT_TRUE(aliceSession.decrypt(packet, packetSize, result, sizeof(result), resultSize, counter)
                     == lmcp::ProtectedPacketResult::Repeated);
    TEST_ASSERT_EQUAL_UINT32(0, counter);
    TEST_ASSERT_TRUE(bobSession.encrypt(payload, sizeof(payload), packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(aliceSession.decrypt(packet, packetSize, result, sizeof(result), resultSize, counter)
                     == lmcp::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_UINT32(1, counter);
    TEST_ASSERT_TRUE(aliceSession.encrypt(payload, sizeof(payload), packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(bobSession.decrypt(packet, packetSize, result, sizeof(result), resultSize, counter)
                     == lmcp::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, result, sizeof(payload));
    TEST_ASSERT_EQUAL_UINT32(0, counter);
    // A failed confirmation must not replace the old keys or reset their receive window.
    std::array<std::uint8_t, 64> oldPacket{};
    std::size_t oldPacketSize = 0;
    TEST_ASSERT_TRUE(bobSession.encrypt(payload, sizeof(payload), oldPacket.data(), oldPacket.size(), oldPacketSize));
    TEST_ASSERT_TRUE(aliceSession.decrypt(oldPacket.data(), oldPacketSize, result, sizeof(result), resultSize, counter)
                     == lmcp::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_UINT32(2, counter);
    TEST_ASSERT_TRUE(alice.start(2, start));
    TEST_ASSERT_TRUE(bob.respond(1, start, reply));
    TEST_ASSERT_TRUE(alice.finish(2, reply, finish));
    TEST_ASSERT_TRUE(bob.receiveFinish(1, finish));
    TEST_ASSERT_TRUE(bob.confirmResponder(bobSession, ackHeader, 0x2345, packet, sizeof(packet), packetSize));
    packet[packetSize - 1] ^= 1;
    TEST_ASSERT_FALSE(alice.confirmInitiator(aliceSession, 0x2345, packet, packetSize));
    TEST_ASSERT_TRUE(aliceSession.decrypt(oldPacket.data(), oldPacketSize, result, sizeof(result), resultSize, counter)
                     == lmcp::ProtectedPacketResult::Repeated);
    packet[packetSize - 1] ^= 1;
    TEST_ASSERT_TRUE(alice.confirmInitiator(aliceSession, 0x2345, packet, packetSize));
    TEST_ASSERT_TRUE(aliceSession.decrypt(oldPacket.data(), oldPacketSize, result, sizeof(result), resultSize, counter)
                     == lmcp::ProtectedPacketResult::Invalid);
    TEST_ASSERT_TRUE(aliceSession.encrypt(payload, sizeof(payload), packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(bobSession.decrypt(packet, packetSize, result, sizeof(result), resultSize, counter)
                     == lmcp::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_UINT32(0, counter);
    TEST_ASSERT_FALSE(alice.candidateKeys().isReady());
    TEST_ASSERT_FALSE(bob.candidateKeys().isReady());
    TEST_ASSERT_TRUE(alice.start(2, start));
    TEST_ASSERT_TRUE(bob.respond(1, start, reply));
    TEST_ASSERT_TRUE(alice.finish(2, reply, finish));
    aliceRecord.recordVersion = 2;
    aliceRecord.roles = 1;
    signRecord(aliceRecord);
    TEST_ASSERT_TRUE(bobStore.accept(aliceRecord, rootPublic, 0x1234, 1) == lmcp::IdentityResult::Accepted);
    TEST_ASSERT_FALSE(bob.receiveFinish(1, finish));
    TEST_ASSERT_FALSE(bob.candidateKeys().isReady());
    alice.cancel();
    TEST_ASSERT_TRUE(alice.start(2, start));
    TEST_ASSERT_EQUAL_UINT16(2, start.identity.recordVersion);
    TEST_ASSERT_EQUAL_HEX8(1, start.identity.roles);
    TEST_ASSERT_TRUE(bob.respond(1, start, reply));
    TEST_ASSERT_TRUE(alice.finish(2, reply, finish));
    TEST_ASSERT_TRUE(bob.receiveFinish(1, finish));
    alice.cancel(); bob.cancel();
    TEST_ASSERT_TRUE(alice.start(2, start));
    TEST_ASSERT_TRUE(bob.respond(1, start, reply));
    TEST_ASSERT_TRUE(alice.finish(2, reply, finish));
    bobRecord.recordVersion = 3;
    signRecord(bobRecord);
    TEST_ASSERT_TRUE(aliceStore.accept(bobRecord, rootPublic, 0x1234, 2) == lmcp::IdentityResult::Accepted);
    TEST_ASSERT_FALSE(alice.confirmInitiator(aliceSession, 0x1234, packet, packetSize));
    TEST_ASSERT_TRUE(aliceSession.isActive());
    TEST_ASSERT_TRUE(alice.start(2, start));
    alice.cancel(); bob.cancel();
    aliceRandom.fail = true;
    TEST_ASSERT_FALSE(alice.start(2, start));
    TEST_ASSERT_FALSE(alice.candidateKeys().isReady());
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_writes_identity_record_in_wire_order);
    RUN_TEST(test_reads_identity_record_fields);
    RUN_TEST(test_short_or_missing_write_does_not_change_buffer);
    RUN_TEST(test_short_or_missing_read_does_not_change_record);
    RUN_TEST(test_modi_body);
    RUN_TEST(test_checks_root_signature_and_rejects_changes);
    RUN_TEST(test_identity_store_accepts_only_valid_current_records);
    RUN_TEST(test_authentication_response_signatures);
    RUN_TEST(test_secure_random_interface);
    RUN_TEST(test_temporary_key_exchange);
    RUN_TEST(test_mbedtls_hkdf_available);
    RUN_TEST(test_mbedtls_ccm_available);
    RUN_TEST(test_authentication_exchange_prepares_matching_keys);
    return UNITY_END();
}
