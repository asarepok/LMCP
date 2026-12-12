#include "internal/Security.h"
#include "internal/Messages.h"
#include "internal/Authentication.h"
#include "internal/PacketProcessor.h"
#include "internal/monocypher/monocypher-ed25519.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/ccm.h"
#include "unity.h"

#include <array>
#include <cstdint>
#include <cstring>

namespace {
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
    // Both nodes start at once. Node 1 yields; node 2 continues its attempt.
    lmcp::AuthA aliceStart{}, bobStart{};
    TEST_ASSERT_TRUE(alice.start(2, aliceStart));
    TEST_ASSERT_TRUE(bob.start(1, bobStart));
    auto forgedStart = bobStart;
    forgedStart.identity.rootSignature[0] ^= 1;
    TEST_ASSERT_FALSE(alice.respond(2, forgedStart, reply));
    lmcp::AuthA stillWaiting{};
    TEST_ASSERT_FALSE(alice.start(2, stillWaiting));
    aliceRecord.networkId ^= 1;
    TEST_ASSERT_FALSE(alice.respond(2, bobStart, reply));
    aliceRecord.networkId ^= 1;
    TEST_ASSERT_FALSE(bob.respond(1, aliceStart, reply));
    TEST_ASSERT_TRUE(alice.respond(2, bobStart, reply));
    TEST_ASSERT_TRUE(bob.finish(1, reply, finish));
    TEST_ASSERT_TRUE(alice.receiveFinish(2, finish));
    lmcp::PacketHeader collisionAck{};
    collisionAck.messageType = static_cast<std::uint8_t>(lmcp::MessageType::ACK);
    collisionAck.networkId = 0x1234;
    collisionAck.sourceId = 1; collisionAck.destinationId = 2;
    collisionAck.nextHopId = 2; collisionAck.currentSenderId = 1;
    collisionAck.hopLimit = 1; collisionAck.packetId = 10;
    TEST_ASSERT_TRUE(alice.confirmResponder(aliceSession, collisionAck, 0x3456, packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(bob.confirmInitiator(bobSession, 0x3456, packet, packetSize));
    lmcp::PacketHeader dataHeader{};
    dataHeader.messageType = static_cast<std::uint8_t>(lmcp::MessageType::DATA);
    dataHeader.networkId = 0x1234;
    dataHeader.sourceId = 2; dataHeader.destinationId = 1;
    dataHeader.nextHopId = 1; dataHeader.currentSenderId = 2;
    dataHeader.hopLimit = 1; dataHeader.packetId = 11;
    TEST_ASSERT_TRUE(lmcp::writeHeader(dataHeader, packet, sizeof(packet)));
    TEST_ASSERT_TRUE(bobSession.encrypt(payload, sizeof(payload), packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(aliceSession.decrypt(packet, packetSize, result, sizeof(result), resultSize, counter)
                     == lmcp::ProtectedPacketResult::Accepted);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(payload, result, sizeof(payload));

    // A lost authentication ACK causes the initiator to resend the same AUTHO.
    alice.cancel();
    bob.cancel();
    TEST_ASSERT_TRUE(alice.start(2, start));
    TEST_ASSERT_TRUE(bob.respond(1, start, reply));
    TEST_ASSERT_TRUE(alice.finish(2, reply, finish));
    TEST_ASSERT_TRUE(bob.receiveFinish(1, finish));
    TEST_ASSERT_TRUE(bob.confirmResponder(bobSession, ackHeader, 0x4567, packet, sizeof(packet), packetSize));
    std::array<std::uint8_t, 128> firstAuthAck{};
    std::memcpy(firstAuthAck.data(), packet, packetSize);
    const std::size_t firstAuthAckSize = packetSize;
    lmcp::AuthO retry{};
    TEST_ASSERT_TRUE(alice.retryFinish(retry));
    TEST_ASSERT_EQUAL_MEMORY(&finish, &retry, sizeof(finish));
    auto invalidStart = start;
    invalidStart.identity.rootSignature[0] ^= 1;
    TEST_ASSERT_FALSE(bob.respond(1, invalidStart, reply));
    ackHeader.packetId = 12;
    TEST_ASSERT_FALSE(bob.resendResponderConfirmation(bobSession, 1, 0x4568, retry, ackHeader,
                                                      packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(bob.resendResponderConfirmation(bobSession, 1, 0x4567, retry, ackHeader,
                                                     packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(alice.confirmInitiator(aliceSession, 0x4567, packet, packetSize));
    TEST_ASSERT_FALSE(alice.confirmInitiator(aliceSession, 0x4567, firstAuthAck.data(), firstAuthAckSize));

    lmcp::PacketIdAllocator ackIds;
    TEST_ASSERT_TRUE(ackIds.start(0, 0));
    lmcp::PacketHeader delivered{};
    delivered.messageType = static_cast<std::uint8_t>(lmcp::MessageType::DATA);
    delivered.networkId = 0x1234;
    delivered.sourceId = 1;
    delivered.destinationId = 2;
    delivered.packetId = 0x3456;
    TEST_ASSERT_TRUE(lmcp::makeDeliveryAck(delivered, 2, 1, 3, ackIds, 0,
        bobSession, packet, sizeof(packet), packetSize));
    lmcp::PacketHeader deliveryAck{};
    TEST_ASSERT_TRUE(lmcp::readHeader(packet, packetSize, deliveryAck));
    TEST_ASSERT_TRUE(aliceSession.decrypt(packet, packetSize, result, sizeof(result), resultSize, counter)
                     == lmcp::ProtectedPacketResult::Accepted);
    TEST_ASSERT_TRUE(lmcp::matchesDeliveryAck(delivered, deliveryAck, result, resultSize));

    // A session tag cannot authorize a packet that names a different source node.
    lmcp::DuplicateRecord receivedRecords[2]{};
    lmcp::DuplicateCache receivedCache(receivedRecords, 2, 100);
    lmcp::PacketHeader dataPacket{};
    dataPacket.messageType = static_cast<std::uint8_t>(lmcp::MessageType::DATA);
    dataPacket.networkId = 0x1234;
    dataPacket.sourceId = 3;
    dataPacket.destinationId = 1;
    dataPacket.nextHopId = 1;
    dataPacket.currentSenderId = 2;
    dataPacket.hopLimit = 2;
    dataPacket.packetId = 0x3457;
    const std::uint8_t dataBody[] = {1, 0x42};
    TEST_ASSERT_TRUE(lmcp::writeHeader(dataPacket, packet, sizeof(packet)));
    TEST_ASSERT_TRUE(bobSession.encrypt(dataBody, sizeof(dataBody), packet, sizeof(packet), packetSize));
    lmcp::PacketHeader checked{};
    TEST_ASSERT_TRUE(lmcp::processReceivedPacket(packet, packetSize, 0x1234, 1, 1,
        receivedCache, &aliceSession, nullptr, nullptr, checked, result, sizeof(result), resultSize)
        == lmcp::ProcessResult::SecurityFailed);
    TEST_ASSERT_FALSE(receivedCache.contains(dataPacket, 1));
    dataPacket.sourceId = 2;
    TEST_ASSERT_TRUE(lmcp::writeHeader(dataPacket, packet, sizeof(packet)));
    TEST_ASSERT_TRUE(bobSession.encrypt(dataBody, sizeof(dataBody), packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(lmcp::processReceivedPacket(packet, packetSize, 0x1234, 1, 2,
        receivedCache, &aliceSession, nullptr, nullptr, checked, result, sizeof(result), resultSize)
        == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_TRUE(lmcp::processReceivedPacket(packet, packetSize, 0x1234, 1, 3,
        receivedCache, &aliceSession, nullptr, nullptr, checked, result, sizeof(result), resultSize)
        == lmcp::ProcessResult::Repeated);

    TEST_ASSERT_TRUE(aliceSession.setExpiry(100));
    TEST_ASSERT_FALSE(aliceSession.expireIfDue(99));
    TEST_ASSERT_TRUE(aliceSession.isActive());
    TEST_ASSERT_TRUE(aliceSession.expireIfDue(100));
    TEST_ASSERT_FALSE(aliceSession.isActive());

    aliceRandom.fail = true;
    TEST_ASSERT_FALSE(alice.start(2, start));
    TEST_ASSERT_FALSE(alice.candidateKeys().isReady());
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_authentication_exchange_prepares_matching_keys);
    return UNITY_END();
}


