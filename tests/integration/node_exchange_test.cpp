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
bool saveStatic(void*, std::uint16_t, std::uint16_t, std::uint16_t, std::uint32_t) { return true; }

struct Fixture {
    std::uint8_t rootPrivate[64]{}, rootPublic[32]{};
    std::uint8_t aPrivate[64]{}, bPrivate[64]{};
    LMCP::IdentityRecord aRecord{}, bRecord{};
    std::uint8_t aRandomByte = 1, bRandomByte = 91;
    LMCP::RandomSource aRandom{randomBytes, &aRandomByte}, bRandom{randomBytes, &bRandomByte};
    LMCP::KnownIdentity aKnown[2]{}, bKnown[2]{};
    LMCP::IdentityStore aStore{aKnown, 2}, bStore{bKnown, 2};
    LMCP::AuthenticationAttempt aAuth{aRecord, aPrivate, rootPublic, aRandom, aStore};
    LMCP::AuthenticationAttempt bAuth{bRecord, bPrivate, rootPublic, bRandom, bStore};
    std::uint8_t aWindow[4]{}, bWindow[4]{};
    LMCP::Session aSession{aWindow, 4}, bSession{bWindow, 4};
    LMCP::RouteEntry aRoutes[2]{}, bRoutes[2]{};
    LMCP::DuplicateRecord aSeen[16]{}, bSeen[16]{};
    LMCP::StaticCounterRecord aCounters[2]{};
    LMCP::StaticRouteState aStatic{aCounters, 2, 0, saveStatic, nullptr};
    LMCP::Node a{1, 0x1234, 2, aRoutes, 2, aSeen, 16, 1000, 0,
                 saveSequence, nullptr, &aSession, 1, nullptr, nullptr, &aAuth,
                 &aStore, rootPublic, &aRecord, &aStatic};
    LMCP::Node b{2, 0x1234, 2, bRoutes, 2, bSeen, 16, 1000, 0,
                 saveSequence, nullptr, &bSession, 1, nullptr, nullptr, &bAuth,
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

    void sign(LMCP::IdentityRecord& record) {
        std::uint8_t bytes[LMCP::IDENTITY_RECORD_SIZE]{};
        LMCP::writeIdentityRecord(record, bytes, sizeof(bytes));
        crypto_ed25519_sign(record.rootSignature, rootPrivate, bytes,
                            LMCP::IDENTITY_RECORD_SIZE - LMCP::ROOT_SIGNATURE_SIZE);
    }
};

void test_node_authentication_data_and_health() {
    Fixture f;
    LMCP::OutgoingPacket start{}, reply[2]{}, finish[2]{}, ack[2]{}, spare[2]{}, data{};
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
    LMCP::OutgoingPacket retry{};
    TEST_ASSERT_TRUE(f.a.retryAuthenticationFinish(retry));
    TEST_ASSERT_EQUAL_MEMORY(finish[0].bytes, retry.bytes, retry.size);
    finished = f.b.receive(retry.bytes, retry.size, 4, false, ack, bBody, sizeof(bBody));
    TEST_ASSERT_TRUE(finished.check == LMCP::ProcessResult::Repeated);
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

    LMCP::OutgoingPacket ping{};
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
    TEST_ASSERT_TRUE(f.a.lastSendError() == LMCP::SendError::NoRoute);
    std::uint8_t oversized[224]{};
    TEST_ASSERT_FALSE(f.a.sendData(2, oversized, sizeof(oversized), false, false, 14, data));
    TEST_ASSERT_TRUE(f.a.lastSendError() == LMCP::SendError::TooLarge);
    TEST_ASSERT_TRUE(f.a.abandonDeliveryWait() == false);
    TEST_ASSERT_TRUE(f.aSession.setExpiry(15));
    TEST_ASSERT_FALSE(f.a.sendData(2, payload, sizeof(payload), false, false, 15, data));
    TEST_ASSERT_TRUE(f.a.lastSendError() == LMCP::SendError::NoSession);
    TEST_ASSERT_FALSE(f.aSession.isActive());
}

// A session between a and b, a having started it. Packets are timed from now.
void authenticate(Fixture& f, std::uint32_t now) {
    LMCP::OutgoingPacket start{}, reply[2]{}, finish[2]{}, ack[2]{}, spare[2]{};
    std::uint8_t body[256]{};
    TEST_ASSERT_TRUE(f.a.beginAuthentication(2, now, start));
    f.b.receive(start.bytes, start.size, now + 1, false, reply, body, sizeof(body));
    f.a.receive(reply[0].bytes, reply[0].size, now + 2, false, finish, body, sizeof(body));
    f.b.receive(finish[0].bytes, finish[0].size, now + 3, false, ack, body, sizeof(body));
    TEST_ASSERT_TRUE(f.a.receive(ack[0].bytes, ack[0].size, now + 4, false, spare, body,
                                 sizeof(body)).sessionEstablished);
    TEST_ASSERT_TRUE(f.bSession.isActive());
}

// The confirmation of a handshake made with the old record must not start a
// session after the node's own record was replaced.
void test_own_identity_update_ends_the_handshake_in_progress() {
    Fixture f;
    LMCP::OutgoingPacket start{}, reply[2]{}, finish[2]{}, ack[2]{}, spare[2]{}, update{};
    std::uint8_t body[256]{};
    TEST_ASSERT_TRUE(f.a.beginAuthentication(2, 0, start));
    f.b.receive(start.bytes, start.size, 1, false, reply, body, sizeof(body));
    f.a.receive(reply[0].bytes, reply[0].size, 2, false, finish, body, sizeof(body));
    f.b.receive(finish[0].bytes, finish[0].size, 3, false, ack, body, sizeof(body));
    auto newer = f.aRecord;
    newer.recordVersion = 2;
    newer.roles = 0;
    f.sign(newer);
    TEST_ASSERT_TRUE(f.a.broadcastIdentityUpdate(newer, 4, update));
    auto confirmed = f.a.receive(ack[0].bytes, ack[0].size, 5, false, spare, body, sizeof(body));
    TEST_ASSERT_FALSE(confirmed.sessionEstablished);
    TEST_ASSERT_FALSE(f.aSession.isActive());
}

// A static route can carry its administrator's newer record. Accepting it
// ends the session made with the old one, as a MODI would. See §4.1.2.
void test_newer_record_in_a_static_route_ends_the_session() {
    Fixture f;
    authenticate(f, 0);
    auto newer = f.aRecord;
    newer.recordVersion = 2;
    newer.roles = 4 | LMCP::ROLE_ADMINISTRATOR;
    f.sign(newer);
    LMCP::OutgoingPacket update{}, route{}, forwarded[2]{};
    std::uint8_t body[256]{};
    TEST_ASSERT_TRUE(f.a.broadcastIdentityUpdate(newer, 10, update));  // b does not hear it
    const std::uint16_t path[] = {1, 2};
    TEST_ASSERT_TRUE(f.a.broadcastStaticRoute(path, 2, f.aPrivate, 11, route));
    auto received = f.b.receive(route.bytes, route.size, 12, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(received.check == LMCP::ProcessResult::Accepted);
    TEST_ASSERT_EQUAL_UINT16(2, f.bStore.find(1)->recordVersion);
    TEST_ASSERT_FALSE(f.bSession.isActive());
}

void test_identity_update_changes_roles_and_rejects_older_record() {
    Fixture f;
    auto newer = f.aRecord;
    newer.recordVersion = 2;
    newer.roles = 5;
    f.sign(newer);
    LMCP::OutgoingPacket update{}, forwarded[2]{};
    std::uint8_t body[4]{};
    TEST_ASSERT_TRUE(f.a.broadcastIdentityUpdate(newer, 1, update));
    auto received = f.b.receive(update.bytes, update.size, 2, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(received.check == LMCP::ProcessResult::Accepted);
    TEST_ASSERT_EQUAL_UINT8(1, received.outgoingCount);
    TEST_ASSERT_EQUAL_UINT16(2, f.bStore.find(1)->recordVersion);
    TEST_ASSERT_EQUAL_UINT8(5, f.bStore.find(1)->roles);
    received = f.b.receive(update.bytes, update.size, 3, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(received.check == LMCP::ProcessResult::Repeated);
    TEST_ASSERT_EQUAL_UINT8(0, received.outgoingCount);

    auto ownUpdate = f.bRecord;
    ownUpdate.recordVersion = 2;
    ownUpdate.roles = 5;
    f.sign(ownUpdate);
    TEST_ASSERT_TRUE(LMCP::writeModi({ownUpdate}, update.bytes + LMCP::HEADER_SIZE,
                                      LMCP::MODI_BODY_SIZE));
    received = f.b.receive(update.bytes, update.size, 4, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(received.check == LMCP::ProcessResult::Repeated);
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
    LMCP::OutgoingPacket start{}, reply[2]{}, finish[2]{}, ack[2]{}, spare[2]{};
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
    TEST_ASSERT_TRUE(retried.check == LMCP::ProcessResult::Repeated);
    TEST_ASSERT_EQUAL_UINT8(1, retried.outgoingCount);
    // Evict every ordinary duplicate record; the session still knows this AUTHO.
    for (auto& record : f.bSeen) record.valid = false;
    retried = f.b.receive(finish[0].bytes, finish[0].size, 1005, false,
                          ack, body, sizeof(body));
    TEST_ASSERT_TRUE(retried.check == LMCP::ProcessResult::Repeated);
    TEST_ASSERT_EQUAL_UINT8(1, retried.outgoingCount);
    TEST_ASSERT_TRUE(f.a.receive(ack[0].bytes, ack[0].size, 1006, false,
                                 spare, body, sizeof(body)).sessionEstablished);
}

struct Saved {
    LMCP::IdentityRecord own{};
    LMCP::KnownIdentity known[4]{};
    std::size_t knownSaves = 0;
    bool ownSaved = false;
    bool fail = false;
};

bool saveOwn(void* context, const LMCP::IdentityRecord& record) {
    auto& saved = *static_cast<Saved*>(context);
    if (saved.fail) return false;
    saved.own = record;
    saved.ownSaved = true;
    return true;
}

bool saveKnown(void* context, const LMCP::KnownIdentity& identity) {
    auto& saved = *static_cast<Saved*>(context);
    if (saved.fail) return false;
    for (auto& entry : saved.known) {
        if (entry.nodeId == identity.nodeId || entry.recordVersion == 0) {
            entry = identity;
            ++saved.knownSaves;
            return true;
        }
    }
    return false;
}

bool alwaysSaveSequence(void*, std::uint32_t) { return true; }

// A and B both hold sessions with hub H at the same time, as the drone and the
// relays do with the command node. All three are in direct range.
struct Hub {
    std::uint8_t rootPrivate[64]{}, rootPublic[32]{};
    std::uint8_t aPrivate[64]{}, bPrivate[64]{}, hPrivate[64]{};
    LMCP::IdentityRecord aRecord{}, bRecord{}, hRecord{};
    std::uint8_t aByte = 1, bByte = 61, hByte = 121;
    LMCP::RandomSource aRandom{randomBytes, &aByte}, bRandom{randomBytes, &bByte},
                       hRandom{randomBytes, &hByte};
    Saved hSaved;
    LMCP::KnownIdentity aKnown[3]{}, bKnown[3]{}, hKnown[3]{};
    LMCP::IdentityStore aStore{aKnown, 3}, bStore{bKnown, 3},
                        hStore{hKnown, 3, 0, saveKnown, &hSaved};
    LMCP::AuthenticationAttempt aAuth{aRecord, aPrivate, rootPublic, aRandom, aStore};
    LMCP::AuthenticationAttempt bAuth{bRecord, bPrivate, rootPublic, bRandom, bStore};
    LMCP::AuthenticationAttempt hAuth{hRecord, hPrivate, rootPublic, hRandom, hStore};
    std::uint8_t aWindow[4]{}, bWindow[4]{}, hWindow1[4]{}, hWindow2[4]{};
    LMCP::Session aSession{aWindow, 4}, bSession{bWindow, 4};
    LMCP::Session hSessions[2]{{hWindow1, 4}, {hWindow2, 4}};
    LMCP::RouteEntry aRoutes[3]{}, bRoutes[3]{}, hRoutes[3]{};
    LMCP::DuplicateRecord aSeen[16]{}, bSeen[16]{}, hSeen[16]{};
    LMCP::Node a{1, 0x1234, 2, aRoutes, 3, aSeen, 16, 1000, 0, alwaysSaveSequence, nullptr,
                 &aSession, 1, nullptr, nullptr, &aAuth, &aStore, rootPublic, &aRecord};
    LMCP::Node b{2, 0x1234, 2, bRoutes, 3, bSeen, 16, 1000, 0, alwaysSaveSequence, nullptr,
                 &bSession, 1, nullptr, nullptr, &bAuth, &bStore, rootPublic, &bRecord};
    LMCP::Node h{9, 0x1234, 2, hRoutes, 3, hSeen, 16, 1000, 0, alwaysSaveSequence, &hSaved,
                 hSessions, 2, nullptr, nullptr, &hAuth, &hStore, rootPublic, &hRecord,
                 nullptr, saveOwn};

    Hub() {
        std::uint8_t seed[32]{};
        std::uint8_t aPublic[32]{}, bPublic[32]{}, hPublic[32]{};
        seed[0] = 1; crypto_ed25519_key_pair(rootPrivate, rootPublic, seed);
        seed[0] = 2; crypto_ed25519_key_pair(aPrivate, aPublic, seed);
        seed[0] = 3; crypto_ed25519_key_pair(bPrivate, bPublic, seed);
        seed[0] = 4; crypto_ed25519_key_pair(hPrivate, hPublic, seed);
        make(aRecord, 1, aPublic);
        make(bRecord, 2, bPublic);
        make(hRecord, 9, hPublic);
        a.routes().acceptDynamic(9, 9, 1, 1);
        b.routes().acceptDynamic(9, 9, 1, 1);
        h.routes().acceptDynamic(1, 1, 1, 1);
        h.routes().acceptDynamic(2, 2, 1, 1);
        a.start(0, 0); b.start(0, 0); h.start(0, 0);
    }

    void make(LMCP::IdentityRecord& record, std::uint16_t id, const std::uint8_t* key) {
        record.networkId = 0x1234;
        record.nodeId = id;
        record.roles = LMCP::ROLE_ENDPOINT;
        record.recordVersion = 1;
        std::memcpy(record.publicSigningKey, key, 32);
        sign(record);
    }

    void sign(LMCP::IdentityRecord& record) {
        std::uint8_t bytes[LMCP::IDENTITY_RECORD_SIZE]{};
        LMCP::writeIdentityRecord(record, bytes, sizeof(bytes));
        crypto_ed25519_sign(record.rootSignature, rootPrivate, bytes,
                            LMCP::IDENTITY_RECORD_SIZE - LMCP::ROOT_SIGNATURE_SIZE);
    }
};

bool authenticate(LMCP::Node& initiator, LMCP::Node& responder, std::uint16_t responderId,
                  std::uint32_t now) {
    LMCP::OutgoingPacket start{}, reply[2]{}, finish[2]{}, ack[2]{}, spare[2]{};
    std::uint8_t body[256]{};
    if (!initiator.beginAuthentication(responderId, now, start)) return false;
    if (responder.receive(start.bytes, start.size, now, false, reply, body, sizeof(body)).outgoingCount != 1)
        return false;
    if (initiator.receive(reply[0].bytes, reply[0].size, now, false, finish, body, sizeof(body)).outgoingCount != 1)
        return false;
    if (!responder.receive(finish[0].bytes, finish[0].size, now, false, ack, body, sizeof(body)).sessionEstablished)
        return false;
    return initiator.receive(ack[0].bytes, ack[0].size, now, false, spare, body, sizeof(body)).sessionEstablished;
}

void test_hub_keeps_one_session_per_peer() {
    Hub f;
    TEST_ASSERT_TRUE(authenticate(f.a, f.h, 9, 1));
    TEST_ASSERT_TRUE(authenticate(f.b, f.h, 9, 2));
    TEST_ASSERT_NOT_NULL(f.h.sessionWith(1));
    TEST_ASSERT_NOT_NULL(f.h.sessionWith(2));
    TEST_ASSERT_TRUE(f.h.sessionWith(1) != f.h.sessionWith(2));

    LMCP::OutgoingPacket data{}, out[2]{};
    std::uint8_t body[256]{};
    const std::uint8_t fromA[] = {0xa1}, fromB[] = {0xb2};
    TEST_ASSERT_TRUE(f.a.sendData(9, fromA, 1, false, false, 3, data));
    auto received = f.h.receive(data.bytes, data.size, 3, false, out, body, sizeof(body));
    TEST_ASSERT_TRUE(received.deliverData);
    TEST_ASSERT_EQUAL_HEX8(0xa1, body[1]);
    TEST_ASSERT_TRUE(f.b.sendData(9, fromB, 1, false, false, 4, data));
    received = f.h.receive(data.bytes, data.size, 4, false, out, body, sizeof(body));
    TEST_ASSERT_TRUE(received.deliverData);
    TEST_ASSERT_EQUAL_HEX8(0xb2, body[1]);

    // Re-authenticating with A replaces only A's session.
    LMCP::Session* bSlot = f.h.sessionWith(2);
    TEST_ASSERT_TRUE(authenticate(f.a, f.h, 9, 5));
    TEST_ASSERT_TRUE(f.h.sessionWith(2) == bSlot);
    TEST_ASSERT_TRUE(f.h.sendData(2, fromA, 1, false, false, 6, data));
    TEST_ASSERT_TRUE(f.b.receive(data.bytes, data.size, 6, false, out, body, sizeof(body)).deliverData);
    TEST_ASSERT_TRUE(f.h.sendData(1, fromB, 1, false, false, 7, data));
    TEST_ASSERT_TRUE(f.a.receive(data.bytes, data.size, 7, false, out, body, sizeof(body)).deliverData);
}

void test_full_session_slots_refuse_a_new_peer() {
    Hub f;
    // B's only slot holds its session with H.
    TEST_ASSERT_TRUE(authenticate(f.h, f.b, 2, 1));
    f.b.routes().acceptDynamic(1, 1, 1, 1);
    f.a.routes().acceptDynamic(2, 2, 1, 1);
    LMCP::OutgoingPacket start{}, reply[2]{};
    std::uint8_t body[256]{};
    TEST_ASSERT_FALSE(f.b.beginAuthentication(1, 2, start));
    TEST_ASSERT_TRUE(f.b.lastSendError() == LMCP::SendError::Busy);
    // A has a free slot, but B cannot store a session with a new peer.
    TEST_ASSERT_TRUE(f.a.beginAuthentication(2, 2, start));
    auto refused = f.b.receive(start.bytes, start.size, 2, false, reply, body, sizeof(body));
    TEST_ASSERT_EQUAL_UINT8(0, refused.outgoingCount);
    TEST_ASSERT_NOT_NULL(f.b.sessionWith(9));
}

void test_identity_updates_are_saved_for_restart() {
    Hub f;
    auto ownUpdate = f.hRecord;
    ownUpdate.recordVersion = 2;
    ownUpdate.roles = LMCP::ROLE_RELAY | LMCP::ROLE_ENDPOINT;
    f.sign(ownUpdate);
    LMCP::OutgoingPacket update{}, forwarded[2]{};
    std::uint8_t body[4]{};
    TEST_ASSERT_TRUE(f.a.broadcastIdentityUpdate(ownUpdate, 1, update));
    f.h.receive(update.bytes, update.size, 1, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(f.hSaved.ownSaved);
    TEST_ASSERT_EQUAL_UINT16(2, f.hSaved.own.recordVersion);
    TEST_ASSERT_EQUAL_UINT16(2, f.hRecord.recordVersion);
    TEST_ASSERT_FALSE(f.h.takeStorageFailure());

    // A peer's newer version is saved, and a restored store rejects the old record.
    auto peerUpdate = f.aRecord;
    peerUpdate.recordVersion = 3;
    f.sign(peerUpdate);
    TEST_ASSERT_TRUE(f.b.broadcastIdentityUpdate(peerUpdate, 2, update));
    f.h.receive(update.bytes, update.size, 2, false, forwarded, body, sizeof(body));
    std::size_t restored = 0;
    LMCP::KnownIdentity reloaded[3]{};
    for (const auto& entry : f.hSaved.known)
        if (entry.recordVersion != 0) reloaded[restored++] = entry;
    LMCP::IdentityStore afterRestart(reloaded, 3, restored);
    TEST_ASSERT_EQUAL_UINT16(3, afterRestart.find(1)->recordVersion);
    TEST_ASSERT_TRUE(afterRestart.accept(f.aRecord, f.rootPublic, 0x1234, 1) ==
                     LMCP::IdentityResult::OlderVersion);

    // A failed save keeps the newer roles in memory and is reported once.
    f.hSaved.fail = true;
    auto latest = f.hRecord;
    latest.recordVersion = 4;
    latest.roles = LMCP::ROLE_ENDPOINT;
    f.sign(latest);
    TEST_ASSERT_TRUE(f.a.broadcastIdentityUpdate(latest, 3, update));
    f.h.receive(update.bytes, update.size, 3, false, forwarded, body, sizeof(body));
    TEST_ASSERT_EQUAL_UINT16(4, f.hRecord.recordVersion);
    TEST_ASSERT_TRUE(f.h.takeStorageFailure());
    TEST_ASSERT_FALSE(f.h.takeStorageFailure());
}

void test_start_requires_authentication_to_share_the_identity_record() {
    Hub f;
    LMCP::IdentityRecord copy = f.aRecord;
    LMCP::RouteEntry routes[1]{};
    LMCP::DuplicateRecord seen[2]{};
    LMCP::Node separate(1, 0x1234, 2, routes, 1, seen, 2, 1000, 0, alwaysSaveSequence, nullptr,
                        &f.aSession, 1, nullptr, nullptr, &f.aAuth, &f.aStore, f.rootPublic, &copy);
    TEST_ASSERT_FALSE(separate.start(0, 0));
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_node_authentication_data_and_health);
    RUN_TEST(test_identity_update_changes_roles_and_rejects_older_record);
    RUN_TEST(test_own_identity_update_ends_the_handshake_in_progress);
    RUN_TEST(test_newer_record_in_a_static_route_ends_the_session);
    RUN_TEST(test_autho_retry_survives_duplicate_cache_expiry_and_eviction);
    RUN_TEST(test_hub_keeps_one_session_per_peer);
    RUN_TEST(test_full_session_slots_refuse_a_new_peer);
    RUN_TEST(test_identity_updates_are_saved_for_restart);
    RUN_TEST(test_start_requires_authentication_to_share_the_identity_record);
    return UNITY_END();
}
