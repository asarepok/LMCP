#include "LMCP.h"
#include "internal/monocypher/monocypher-ed25519.h"
#include "unity.h"

#include <cstring>

namespace {

bool randomBytes(void* context, std::uint8_t* output, std::size_t size) {
    auto& next = *static_cast<std::uint8_t*>(context);
    for (std::size_t i = 0; i < size; ++i) output[i] = next++;
    return true;
}

bool saveSequence(void*, std::uint32_t) { return true; }

struct Fixture {
    std::uint8_t rootPrivate[64]{}, rootPublic[32]{};
    std::uint8_t aPrivate[64]{}, bPrivate[64]{};
    lmcp::IdentityRecord aRecord{}, bRecord{};
    std::uint8_t aRandomByte = 1, bRandomByte = 91;
    lmcp::RandomSource aRandom{randomBytes, &aRandomByte}, bRandom{randomBytes, &bRandomByte};
    lmcp::KnownIdentity aKnown[2]{}, bKnown[2]{};
    lmcp::IdentityStore aStore{aKnown, 2}, bStore{bKnown, 2};
    lmcp::AuthenticationAttempt aAuth{aRecord, aPrivate, rootPublic, aRandom, aStore};
    lmcp::AuthenticationAttempt bAuth{bRecord, bPrivate, rootPublic, bRandom, bStore};
    std::uint8_t aWindow[4]{}, bWindow[4]{};
    lmcp::Session aSession{aWindow, 4}, bSession{bWindow, 4};
    lmcp::RouteEntry aRoutes[2]{}, bRoutes[2]{};
    lmcp::DuplicateRecord aSeen[16]{}, bSeen[16]{};
    lmcp::Node a{1, 0x1234, false, 2, aRoutes, 2, aSeen, 16, 1000, 0,
                 saveSequence, nullptr, &aSession, nullptr, nullptr, &aAuth,
                 &aStore, rootPublic, &aRecord};
    lmcp::Node b{2, 0x1234, false, 2, bRoutes, 2, bSeen, 16, 1000, 0,
                 saveSequence, nullptr, &bSession, nullptr, nullptr, &bAuth,
                 &bStore, rootPublic, &bRecord};

    Fixture() {
        std::uint8_t rootSeed[32]{}, aSeed[32]{}, bSeed[32]{};
        rootSeed[0] = 1; aSeed[0] = 2; bSeed[0] = 3;
        std::uint8_t aPublic[32]{}, bPublic[32]{};
        crypto_ed25519_key_pair(rootPrivate, rootPublic, rootSeed);
        crypto_ed25519_key_pair(aPrivate, aPublic, aSeed);
        crypto_ed25519_key_pair(bPrivate, bPublic, bSeed);
        aRecord.networkId = bRecord.networkId = 0x1234;
        aRecord.nodeId = 1; bRecord.nodeId = 2;
        aRecord.roles = bRecord.roles = 4;
        aRecord.recordVersion = bRecord.recordVersion = 1;
        std::memcpy(aRecord.publicSigningKey, aPublic, 32);
        std::memcpy(bRecord.publicSigningKey, bPublic, 32);
        sign(aRecord); sign(bRecord);
        a.routes().acceptDynamic(2, 2, 1, 1);
        b.routes().acceptDynamic(1, 1, 1, 1);
        a.start(0, 0); b.start(0, 0);
    }

    void sign(lmcp::IdentityRecord& record) {
        std::uint8_t bytes[lmcp::IDENTITY_RECORD_SIZE]{};
        lmcp::writeIdentityRecord(record, bytes, sizeof(bytes));
        crypto_ed25519_sign(record.rootSignature, rootPrivate, bytes,
                            lmcp::IDENTITY_RECORD_SIZE - lmcp::ROOT_SIGNATURE_SIZE);
    }
};

void test_node_authentication_data_and_health() {
    Fixture f;
    lmcp::OutgoingPacket start{}, reply[2]{}, finish[2]{}, ack[2]{}, spare[2]{}, data{};
    std::uint8_t aBody[256]{}, bBody[256]{};
    TEST_ASSERT_TRUE(f.a.beginAuthentication(2, 0, start));
    auto atB = f.b.receive(start.bytes, start.size, 1, false, reply, bBody, sizeof(bBody));
    TEST_ASSERT_EQUAL_UINT8(1, atB.outgoingCount);
    TEST_ASSERT_EQUAL_UINT(230, reply[0].size);
    auto atA = f.a.receive(reply[0].bytes, reply[0].size, 2, false, finish, aBody, sizeof(aBody));
    TEST_ASSERT_EQUAL_UINT8(1, atA.outgoingCount);
    TEST_ASSERT_EQUAL_UINT(111, finish[0].size);
    TEST_ASSERT_FALSE(f.aSession.isActive());
    auto finished = f.b.receive(finish[0].bytes, finish[0].size, 3, false, ack, bBody, sizeof(bBody));
    TEST_ASSERT_TRUE(finished.sessionEstablished);
    TEST_ASSERT_TRUE(f.bSession.isActive());
    TEST_ASSERT_EQUAL_UINT8(1, finished.outgoingCount);
    lmcp::OutgoingPacket retry{};
    TEST_ASSERT_TRUE(f.a.retryAuthenticationFinish(retry));
    TEST_ASSERT_EQUAL_MEMORY(finish[0].bytes, retry.bytes, retry.size);
    finished = f.b.receive(retry.bytes, retry.size, 4, false, ack, bBody, sizeof(bBody));
    TEST_ASSERT_TRUE(finished.check == lmcp::ProcessResult::Repeated);
    TEST_ASSERT_EQUAL_UINT8(1, finished.outgoingCount);
    auto confirmed = f.a.receive(ack[0].bytes, ack[0].size, 4, false, spare, aBody, sizeof(aBody));
    TEST_ASSERT_TRUE(confirmed.sessionEstablished);
    TEST_ASSERT_TRUE(f.aSession.isActive());

    const std::uint8_t payload[] = {5, 6, 7};
    TEST_ASSERT_TRUE(f.a.sendData(2, payload, sizeof(payload), true, true, 5, data));
    auto received = f.b.receive(data.bytes, data.size, 6, false, reply, bBody, sizeof(bBody));
    TEST_ASSERT_TRUE(received.deliverData);
    TEST_ASSERT_EQUAL_UINT(3, received.dataSize);
    TEST_ASSERT_EQUAL_MEMORY(payload, bBody + 1, sizeof(payload));
    TEST_ASSERT_EQUAL_UINT8(2, received.outgoingCount);
    auto delivered = f.a.receive(reply[1].bytes, reply[1].size, 7, false, spare, aBody, sizeof(aBody));
    TEST_ASSERT_TRUE(delivered.deliveryAcknowledged);
    auto repeated = f.b.receive(data.bytes, data.size, 8, false, reply, bBody, sizeof(bBody));
    TEST_ASSERT_FALSE(repeated.deliverData);
    TEST_ASSERT_EQUAL_UINT8(2, repeated.outgoingCount);

    lmcp::OutgoingPacket ping{};
    TEST_ASSERT_TRUE(f.a.sendPing(2, 9, ping));
    auto pingAtB = f.b.receive(ping.bytes, ping.size, 10, false, reply, bBody, sizeof(bBody));
    TEST_ASSERT_EQUAL_UINT8(2, pingAtB.outgoingCount);
    auto pongAtA = f.a.receive(reply[1].bytes, reply[1].size, 11, false, spare, aBody, sizeof(aBody));
    TEST_ASSERT_TRUE(pongAtA.pongReceived);

    TEST_ASSERT_TRUE(f.a.sendData(2, payload, sizeof(payload), false, false, 12, data));
    received = f.b.receive(data.bytes, data.size, 13, false, reply, bBody, sizeof(bBody));
    TEST_ASSERT_TRUE(received.deliverData);
    TEST_ASSERT_EQUAL_UINT8(0, received.outgoingCount);
    std::uint8_t maximum[223]{};
    TEST_ASSERT_TRUE(f.a.sendData(2, maximum, sizeof(maximum), false, false, 14, data));
    TEST_ASSERT_EQUAL_UINT(255, data.size);
    received = f.b.receive(data.bytes, data.size, 14, false, reply, bBody, sizeof(bBody));
    TEST_ASSERT_TRUE(received.deliverData);
    TEST_ASSERT_EQUAL_UINT(223, received.dataSize);
    TEST_ASSERT_FALSE(f.a.sendData(0xffff, payload, sizeof(payload), false, false, 14, data));
    TEST_ASSERT_TRUE(f.a.lastSendError() == lmcp::SendError::NoRoute);
    std::uint8_t oversized[224]{};
    TEST_ASSERT_FALSE(f.a.sendData(2, oversized, sizeof(oversized), false, false, 14, data));
    TEST_ASSERT_TRUE(f.a.lastSendError() == lmcp::SendError::TooLarge);
    TEST_ASSERT_TRUE(f.a.abandonDeliveryWait() == false);
    TEST_ASSERT_TRUE(f.aSession.setExpiry(15));
    TEST_ASSERT_FALSE(f.a.sendData(2, payload, sizeof(payload), false, false, 15, data));
    TEST_ASSERT_TRUE(f.a.lastSendError() == lmcp::SendError::NoSession);
    TEST_ASSERT_FALSE(f.aSession.isActive());
}

void test_identity_update_changes_roles_and_rejects_older_record() {
    Fixture f;
    auto newer = f.aRecord;
    newer.recordVersion = 2;
    newer.roles = 5;
    f.sign(newer);
    lmcp::OutgoingPacket update{}, forwarded[2]{};
    std::uint8_t body[4]{};
    TEST_ASSERT_TRUE(f.a.broadcastIdentityUpdate(newer, 1, update));
    auto received = f.b.receive(update.bytes, update.size, 2, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(received.check == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_EQUAL_UINT8(1, received.outgoingCount);
    TEST_ASSERT_EQUAL_UINT16(2, f.bStore.find(1)->recordVersion);
    TEST_ASSERT_EQUAL_UINT8(5, f.bStore.find(1)->roles);
    received = f.b.receive(update.bytes, update.size, 3, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(received.check == lmcp::ProcessResult::Repeated);
    TEST_ASSERT_EQUAL_UINT8(0, received.outgoingCount);

    auto ownUpdate = f.bRecord;
    ownUpdate.recordVersion = 2;
    ownUpdate.roles = 5;
    f.sign(ownUpdate);
    TEST_ASSERT_TRUE(lmcp::writeModi({ownUpdate}, update.bytes + lmcp::HEADER_SIZE,
                                      lmcp::MODI_BODY_SIZE));
    received = f.b.receive(update.bytes, update.size, 4, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(received.check == lmcp::ProcessResult::Repeated);
    TEST_ASSERT_EQUAL_UINT16(2, f.bRecord.recordVersion);
    TEST_ASSERT_EQUAL_UINT8(5, f.bRecord.roles);

    TEST_ASSERT_EQUAL_UINT16(2, f.aRecord.recordVersion);
    auto old = f.aRecord;
    old.recordVersion = 1;
    f.sign(old);
    TEST_ASSERT_FALSE(f.a.broadcastIdentityUpdate(old, 4, update));
    auto forged = f.aRecord;
    forged.rootSignature[0] ^= 1;
    TEST_ASSERT_FALSE(f.a.broadcastIdentityUpdate(forged, 4, update));
}

void test_autho_retry_survives_duplicate_cache_expiry_and_eviction() {
    Fixture f;
    lmcp::OutgoingPacket start{}, reply[2]{}, finish[2]{}, ack[2]{}, spare[2]{};
    std::uint8_t body[256]{};
    TEST_ASSERT_TRUE(f.a.beginAuthentication(2, 0, start));
    TEST_ASSERT_EQUAL_UINT8(1, f.b.receive(start.bytes, start.size, 1, false,
                                            reply, body, sizeof(body)).outgoingCount);
    TEST_ASSERT_EQUAL_UINT8(1, f.a.receive(reply[0].bytes, reply[0].size, 2, false,
                                            finish, body, sizeof(body)).outgoingCount);
    TEST_ASSERT_EQUAL_UINT8(1, f.b.receive(finish[0].bytes, finish[0].size, 3, false,
                                            ack, body, sizeof(body)).outgoingCount);
    // The protected ACK is lost. The ordinary duplicate record expires first.
    auto retried = f.b.receive(finish[0].bytes, finish[0].size, 1004, false,
                               ack, body, sizeof(body));
    TEST_ASSERT_TRUE(retried.check == lmcp::ProcessResult::Repeated);
    TEST_ASSERT_EQUAL_UINT8(1, retried.outgoingCount);
    // Evict every ordinary duplicate record; the session still knows this AUTHO.
    for (auto& record : f.bSeen) record.valid = false;
    retried = f.b.receive(finish[0].bytes, finish[0].size, 1005, false,
                          ack, body, sizeof(body));
    TEST_ASSERT_TRUE(retried.check == lmcp::ProcessResult::Repeated);
    TEST_ASSERT_EQUAL_UINT8(1, retried.outgoingCount);
    TEST_ASSERT_TRUE(f.a.receive(ack[0].bytes, ack[0].size, 1006, false,
                                 spare, body, sizeof(body)).sessionEstablished);
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_node_authentication_data_and_health);
    RUN_TEST(test_identity_update_changes_roles_and_rejects_older_record);
    RUN_TEST(test_autho_retry_survives_duplicate_cache_expiry_and_eviction);
    return UNITY_END();
}
