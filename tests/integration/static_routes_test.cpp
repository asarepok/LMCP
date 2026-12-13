#include "LMCP.h"
#include "internal/monocypher/monocypher-ed25519.h"
#include "unity.h"

#include <cstring>

namespace {

bool saveSequence(void*, std::uint32_t) { return true; }

struct PersistentCounters {
    lmcp::StaticCounterRecord entries[4]{};
    std::uint32_t own = 0;
    bool fail = false;
};

bool saveStatic(void* context, std::uint16_t admin, std::uint16_t source,
                std::uint16_t destination, std::uint32_t counter) {
    auto& stored = *static_cast<PersistentCounters*>(context);
    if (stored.fail) return false;
    if (source == 0 && destination == 0) {
        stored.own = counter;
        return true;
    }
    for (auto& entry : stored.entries) {
        if (entry.valid && entry.administratorId == admin && entry.sourceId == source &&
            entry.destinationId == destination) {
            entry.counter = counter;
            return true;
        }
    }
    for (auto& entry : stored.entries) {
        if (!entry.valid) {
            entry = {admin, source, destination, counter, true};
            return true;
        }
    }
    return false;
}

struct Fixture {
    std::uint8_t rootPrivate[64]{}, rootPublic[32]{};
    std::uint8_t adminPrivate[64]{}, adminPublic[32]{};
    lmcp::IdentityRecord adminRecord{}, aRecord{}, bRecord{}, cRecord{};
    lmcp::KnownIdentity adminKnown[4]{}, aKnown[4]{}, bKnown[4]{}, cKnown[4]{};
    lmcp::IdentityStore adminStore{adminKnown, 4}, aStore{aKnown, 4},
                        bStore{bKnown, 4}, cStore{cKnown, 4};
    PersistentCounters adminSaved{}, aSaved{}, bSaved{}, cSaved{};
    lmcp::StaticCounterRecord adminCounters[4]{}, aCounters[4]{}, bCounters[4]{}, cCounters[4]{};
    lmcp::StaticRouteState adminState{adminCounters, 4, 0, saveStatic, &adminSaved};
    lmcp::StaticRouteState aState{aCounters, 4, 0, saveStatic, &aSaved};
    lmcp::StaticRouteState bState{bCounters, 4, 0, saveStatic, &bSaved};
    lmcp::StaticRouteState cState{cCounters, 4, 0, saveStatic, &cSaved};
    lmcp::RouteEntry adminRoutes[3]{}, aRoutes[3]{}, bRoutes[3]{}, cRoutes[3]{};
    lmcp::DuplicateRecord adminSeen[8]{}, aSeen[8]{}, bSeen[8]{}, cSeen[8]{};
    lmcp::Node admin{9, 0x1234, false, 3, adminRoutes, 3, adminSeen, 8, 1000, 0,
                     saveSequence, nullptr, nullptr, nullptr, nullptr, nullptr,
                     &adminStore, rootPublic, &adminRecord, &adminState};
    lmcp::Node a{1, 0x1234, false, 3, aRoutes, 3, aSeen, 8, 1000, 0,
                 saveSequence, nullptr, nullptr, nullptr, nullptr, nullptr,
                 &aStore, rootPublic, &aRecord, &aState};
    lmcp::Node b{2, 0x1234, true, 3, bRoutes, 3, bSeen, 8, 1000, 0,
                 saveSequence, nullptr, nullptr, nullptr, nullptr, nullptr,
                 &bStore, rootPublic, &bRecord, &bState};
    lmcp::Node c{3, 0x1234, false, 3, cRoutes, 3, cSeen, 8, 1000, 0,
                 saveSequence, nullptr, nullptr, nullptr, nullptr, nullptr,
                 &cStore, rootPublic, &cRecord, &cState};

    Fixture() {
        std::uint8_t rootSeed[32]{}, adminSeed[32]{};
        rootSeed[0] = 1; adminSeed[0] = 2;
        crypto_ed25519_key_pair(rootPrivate, rootPublic, rootSeed);
        crypto_ed25519_key_pair(adminPrivate, adminPublic, adminSeed);
        makeRecord(adminRecord, 9, 2);
        std::memcpy(adminRecord.publicSigningKey, adminPublic, 32);
        sign(adminRecord);
        makeRecord(aRecord, 1, 4);
        makeRecord(bRecord, 2, 1);
        makeRecord(cRecord, 3, 4);
        admin.start(0, 0); a.start(0, 0); b.start(0, 0); c.start(0, 0);
    }

    void sign(lmcp::IdentityRecord& record) {
        std::uint8_t bytes[lmcp::IDENTITY_RECORD_SIZE]{};
        lmcp::writeIdentityRecord(record, bytes, sizeof(bytes));
        crypto_ed25519_sign(record.rootSignature, rootPrivate, bytes,
                            lmcp::IDENTITY_RECORD_SIZE - lmcp::ROOT_SIGNATURE_SIZE);
    }
    void makeRecord(lmcp::IdentityRecord& record, std::uint16_t id, std::uint8_t roles) {
        record.networkId = 0x1234;
        record.nodeId = id;
        record.roles = roles;
        record.recordVersion = 1;
        sign(record);
    }
};

void test_static_route_install_retry_failure_and_fallback() {
    Fixture f;
    const std::uint16_t path[] = {1, 2, 3};
    lmcp::OutgoingPacket configured{}, forwarded[2]{}, retry{}, next{};
    std::uint8_t body[4]{};
    TEST_ASSERT_TRUE(f.admin.broadcastStaticRoute(path, 3, f.adminPrivate, 1, configured));
    TEST_ASSERT_EQUAL_UINT(193, configured.size);
    TEST_ASSERT_EQUAL_UINT32(1, f.adminSaved.own);
    auto atA = f.a.receive(configured.bytes, configured.size, 2, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(atA.staticRouteInstalled);
    TEST_ASSERT_EQUAL_UINT16(2, f.a.routes().select(3)->nextHopId);
    TEST_ASSERT_EQUAL_UINT8(2, f.a.routes().select(3)->hopCount);
    auto atB = f.b.receive(forwarded[0].bytes, forwarded[0].size, 3, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(atB.staticRouteInstalled);
    TEST_ASSERT_EQUAL_UINT16(3, f.b.routes().select(3)->nextHopId);
    TEST_ASSERT_EQUAL_UINT8(1, f.b.routes().select(3)->hopCount);
    TEST_ASSERT_EQUAL_UINT16(1, f.b.routes().select(1)->nextHopId);
    TEST_ASSERT_EQUAL_UINT8(1, f.b.routes().select(1)->hopCount);
    TEST_ASSERT_EQUAL_UINT8(1, atB.outgoingCount);
    auto atC = f.c.receive(forwarded[0].bytes, forwarded[0].size, 4, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(atC.staticRouteInstalled);
    TEST_ASSERT_EQUAL_UINT16(2, f.c.routes().select(1)->nextHopId);
    TEST_ASSERT_EQUAL_UINT8(2, f.c.routes().select(1)->hopCount);
    TEST_ASSERT_NULL(f.c.routes().select(3));

    TEST_ASSERT_TRUE(f.a.routes().acceptDynamic(3, 7, 3, 2));
    TEST_ASSERT_EQUAL_UINT16(2, f.a.routes().select(3)->nextHopId);
    TEST_ASSERT_TRUE(f.a.routes().failSelected(3, 2) == lmcp::RouteFailure::Static);
    TEST_ASSERT_EQUAL_UINT16(7, f.a.routes().select(3)->nextHopId);
    TEST_ASSERT_TRUE(f.admin.retryStaticRoute(configured, f.adminPrivate, 5, retry));
    TEST_ASSERT_EQUAL_UINT32(1, f.adminSaved.own);
    atA = f.a.receive(retry.bytes, retry.size, 6, false, forwarded, body, sizeof(body));
    TEST_ASSERT_FALSE(atA.staticRouteInstalled);
    TEST_ASSERT_EQUAL_UINT8(1, atA.outgoingCount);
    TEST_ASSERT_EQUAL_UINT16(7, f.a.routes().select(3)->nextHopId);
    TEST_ASSERT_TRUE(f.admin.broadcastStaticRoute(path, 3, f.adminPrivate, 7, next));
    TEST_ASSERT_EQUAL_UINT32(2, f.adminSaved.own);
    atA = f.a.receive(next.bytes, next.size, 8, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(atA.staticRouteInstalled);
    TEST_ASSERT_EQUAL_UINT16(2, f.a.routes().select(3)->nextHopId);
}

void test_bad_src_and_storage_failure_do_not_install() {
    Fixture f;
    const std::uint16_t path[] = {1, 2, 3};
    lmcp::OutgoingPacket packet{}, forwarded[2]{};
    std::uint8_t body[4]{};
    f.adminSaved.fail = true;
    TEST_ASSERT_FALSE(f.admin.broadcastStaticRoute(path, 3, f.adminPrivate, 1, packet));
    TEST_ASSERT_EQUAL_UINT(0, packet.size);
    f.adminSaved.fail = false;
    TEST_ASSERT_TRUE(f.admin.broadcastStaticRoute(path, 3, f.adminPrivate, 2, packet));
    auto bad = packet;
    bad.bytes[bad.size - 1] ^= 1;
    TEST_ASSERT_TRUE(f.a.receive(bad.bytes, bad.size, 3, false, forwarded,
                                 body, sizeof(body)).check == lmcp::ProcessResult::SecurityFailed);
    TEST_ASSERT_NULL(f.a.routes().select(3));
    f.aSaved.fail = true;
    auto received = f.a.receive(packet.bytes, packet.size, 4, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(received.staticRouteInstallFailed);
    TEST_ASSERT_NULL(f.a.routes().select(3));
    f.aSaved.fail = false;
    TEST_ASSERT_TRUE(f.admin.retryStaticRoute(packet, f.adminPrivate, 5, bad));
    received = f.a.receive(bad.bytes, bad.size, 6, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(received.staticRouteInstalled);
    TEST_ASSERT_EQUAL_UINT32(1, f.aSaved.entries[0].counter);
    TEST_ASSERT_FALSE(f.admin.broadcastStaticRoute(path, 1, f.adminPrivate, 7, bad));
    const std::uint16_t repeated[] = {1, 2, 1};
    TEST_ASSERT_FALSE(f.admin.broadcastStaticRoute(repeated, 3, f.adminPrivate, 7, bad));
}

void test_src_codec_at_maximum_packet_size() {
    lmcp::Src message{};
    message.nodeCount = 34;
    for (unsigned i = 0; i < 34; ++i) message.nodeIds[i] = static_cast<std::uint16_t>(i + 1);
    std::uint8_t body[240]{};
    TEST_ASSERT_EQUAL_UINT(240, lmcp::srcBodySize(34));
    TEST_ASSERT_TRUE(lmcp::writeSrc(message, body, sizeof(body)));
    lmcp::Src decoded{};
    TEST_ASSERT_TRUE(lmcp::readSrc(body, sizeof(body), decoded));
    TEST_ASSERT_EQUAL_UINT16(34, decoded.nodeIds[33]);
    TEST_ASSERT_EQUAL_UINT(0, lmcp::srcBodySize(35));
    TEST_ASSERT_FALSE(lmcp::writeSrc(message, body, sizeof(body) - 1));
    TEST_ASSERT_FALSE(lmcp::readSrc(body, sizeof(body) - 1, decoded));

    Fixture f;
    std::uint16_t path[35]{};
    for (unsigned i = 0; i < 35; ++i) path[i] = static_cast<std::uint16_t>(i + 20);
    lmcp::OutgoingPacket packet{};
    TEST_ASSERT_TRUE(f.admin.broadcastStaticRoute(path, 34, f.adminPrivate, 1, packet));
    TEST_ASSERT_EQUAL_UINT(255, packet.size);
    lmcp::PacketHeader header{};
    TEST_ASSERT_TRUE(lmcp::checkPacketFormat(packet.bytes, packet.size, 0x1234, header) ==
                     lmcp::PacketFormatResult::Ok);
    TEST_ASSERT_FALSE(f.admin.broadcastStaticRoute(path, 35, f.adminPrivate, 2, packet));
    TEST_ASSERT_EQUAL_UINT(0, packet.size);
}

void test_reboot_keeps_counter_and_rejects_old_configuration() {
    Fixture f;
    const std::uint16_t path[] = {1, 2, 3};
    lmcp::OutgoingPacket first{}, retry{}, second{}, forwarded[2]{};
    std::uint8_t body[4]{};
    TEST_ASSERT_TRUE(f.admin.broadcastStaticRoute(path, 3, f.adminPrivate, 1, first));
    TEST_ASSERT_TRUE(f.b.receive(first.bytes, first.size, 2, false, forwarded,
                                  body, sizeof(body)).staticRouteInstalled);
    TEST_ASSERT_TRUE(f.admin.retryStaticRoute(first, f.adminPrivate, 3, retry));

    lmcp::StaticCounterRecord reloaded[4]{};
    std::memcpy(reloaded, f.bSaved.entries, sizeof(reloaded));
    lmcp::StaticRouteState state(reloaded, 4, f.bSaved.own, saveStatic, &f.bSaved);
    lmcp::RouteEntry routes[2]{};
    lmcp::DuplicateRecord seen[4]{};
    lmcp::KnownIdentity known[2]{};
    lmcp::IdentityStore identities(known, 2);
    lmcp::Node rebooted(2, 0x1234, true, 3, routes, 2, seen, 4, 1000, 0,
                        saveSequence, nullptr, nullptr, nullptr, nullptr, nullptr,
                        &identities, f.rootPublic, &f.bRecord, &state);
    TEST_ASSERT_TRUE(rebooted.start(4, 0));
    auto result = rebooted.receive(retry.bytes, retry.size, 5, false, forwarded,
                                    body, sizeof(body));
    TEST_ASSERT_TRUE(result.check == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_FALSE(result.staticRouteInstalled);
    TEST_ASSERT_NULL(rebooted.routes().select(3));

    TEST_ASSERT_TRUE(f.admin.broadcastStaticRoute(path, 3, f.adminPrivate, 6, second));
    result = rebooted.receive(second.bytes, second.size, 7, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(result.staticRouteInstalled);
    TEST_ASSERT_EQUAL_UINT32(2, f.bSaved.entries[0].counter);
    TEST_ASSERT_EQUAL_UINT16(1, rebooted.routes().select(1)->nextHopId);
}

void test_role_update_blocks_old_admin_record() {
    Fixture f;
    const std::uint16_t path[] = {1, 2, 3};
    lmcp::OutgoingPacket configured{}, update{}, forwarded[2]{};
    std::uint8_t body[4]{};
    TEST_ASSERT_TRUE(f.admin.broadcastStaticRoute(path, 3, f.adminPrivate, 1, configured));
    auto revoked = f.adminRecord;
    revoked.roles = 0;
    revoked.recordVersion = 2;
    f.sign(revoked);
    TEST_ASSERT_TRUE(f.admin.broadcastIdentityUpdate(revoked, 2, update));
    TEST_ASSERT_TRUE(f.a.receive(update.bytes, update.size, 3, false, forwarded,
                                 body, sizeof(body)).check == lmcp::ProcessResult::Accepted);
    // The old SRC is correctly signed, but its administrator record is now stale.
    auto stale = configured;
    lmcp::PacketHeader header{};
    TEST_ASSERT_TRUE(lmcp::readHeader(stale.bytes, stale.size, header));
    ++header.packetId;
    TEST_ASSERT_TRUE(lmcp::writeHeader(header, stale.bytes, stale.size));
    TEST_ASSERT_TRUE(lmcp::signSrcPacket(stale.bytes, stale.size, f.adminPrivate));
    auto result = f.a.receive(stale.bytes, stale.size, 4, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(result.check == lmcp::ProcessResult::SecurityFailed);
    TEST_ASSERT_NULL(f.a.routes().select(3));
    TEST_ASSERT_FALSE(f.admin.broadcastStaticRoute(path, 3, f.adminPrivate, 5, stale));
}

void test_node_without_static_table_still_forwards_valid_src() {
    Fixture f;
    const std::uint16_t path[] = {1, 2, 3};
    lmcp::OutgoingPacket packet{}, forwarded[2]{};
    TEST_ASSERT_TRUE(f.admin.broadcastStaticRoute(path, 3, f.adminPrivate, 1, packet));
    lmcp::RouteEntry routes[1]{};
    lmcp::DuplicateRecord seen[4]{};
    lmcp::KnownIdentity known[2]{};
    lmcp::IdentityStore identities(known, 2);
    lmcp::Node node(4, 0x1234, false, 3, routes, 1, seen, 4, 1000, 0,
                    saveSequence, nullptr, nullptr, nullptr, nullptr, nullptr,
                    &identities, f.rootPublic);
    TEST_ASSERT_TRUE(node.start(0, 0));
    std::uint8_t body[4]{};
    auto received = node.receive(packet.bytes, packet.size, 2, false,
                                 forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(received.check == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_EQUAL_UINT8(1, received.outgoingCount);
    TEST_ASSERT_FALSE(received.staticRouteInstalled);
    TEST_ASSERT_NULL(node.routes().select(3));
    received = node.receive(packet.bytes, packet.size, 3, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(received.check == lmcp::ProcessResult::Repeated);
    TEST_ASSERT_EQUAL_UINT8(0, received.outgoingCount);
    packet.bytes[packet.size - 1] ^= 1;
    received = node.receive(packet.bytes, packet.size, 4, false, forwarded, body, sizeof(body));
    TEST_ASSERT_TRUE(received.check == lmcp::ProcessResult::SecurityFailed);
    TEST_ASSERT_EQUAL_UINT8(0, received.outgoingCount);
}

void test_intermediate_needs_space_for_both_routes() {
    Fixture f;
    const std::uint16_t path[] = {1, 2, 3};
    lmcp::OutgoingPacket packet{}, forwarded[2]{};
    TEST_ASSERT_TRUE(f.admin.broadcastStaticRoute(path, 3, f.adminPrivate, 1, packet));
    lmcp::RouteEntry oneSlot[1]{};
    lmcp::DuplicateRecord seen[4]{};
    lmcp::KnownIdentity known[2]{};
    lmcp::IdentityStore identities(known, 2);
    PersistentCounters saved{};
    lmcp::StaticCounterRecord records[2]{};
    lmcp::StaticRouteState state(records, 2, 0, saveStatic, &saved);
    lmcp::Node b(2, 0x1234, true, 3, oneSlot, 1, seen, 4, 1000, 0,
                 saveSequence, nullptr, nullptr, nullptr, nullptr, nullptr,
                 &identities, f.rootPublic, &f.bRecord, &state);
    TEST_ASSERT_TRUE(b.start(0, 0));
    std::uint8_t body[4]{};
    auto result = b.receive(packet.bytes, packet.size, 2, false, forwarded,
                            body, sizeof(body));
    TEST_ASSERT_TRUE(result.staticRouteInstallFailed);
    TEST_ASSERT_EQUAL_UINT8(1, result.outgoingCount);
    TEST_ASSERT_NULL(b.routes().select(1));
    TEST_ASSERT_NULL(b.routes().select(3));
    TEST_ASSERT_FALSE(saved.entries[0].valid);
}

void test_reversed_path_uses_same_counter_record() {
    Fixture f;
    const std::uint16_t forward[] = {1, 2, 3};
    const std::uint16_t reverse[] = {3, 2, 1};
    lmcp::OutgoingPacket packet{}, forwarded[2]{};
    std::uint8_t body[4]{};
    TEST_ASSERT_TRUE(f.admin.broadcastStaticRoute(forward, 3, f.adminPrivate, 1, packet));
    TEST_ASSERT_TRUE(f.b.receive(packet.bytes, packet.size, 2, false, forwarded,
                                 body, sizeof(body)).staticRouteInstalled);
    TEST_ASSERT_TRUE(f.admin.broadcastStaticRoute(reverse, 3, f.adminPrivate, 3, packet));
    TEST_ASSERT_TRUE(f.b.receive(packet.bytes, packet.size, 4, false, forwarded,
                                 body, sizeof(body)).staticRouteInstalled);
    TEST_ASSERT_EQUAL_UINT16(1, f.bSaved.entries[0].sourceId);
    TEST_ASSERT_EQUAL_UINT16(3, f.bSaved.entries[0].destinationId);
    TEST_ASSERT_EQUAL_UINT32(2, f.bSaved.entries[0].counter);
    TEST_ASSERT_FALSE(f.bSaved.entries[1].valid);
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_static_route_install_retry_failure_and_fallback);
    RUN_TEST(test_bad_src_and_storage_failure_do_not_install);
    RUN_TEST(test_src_codec_at_maximum_packet_size);
    RUN_TEST(test_reboot_keeps_counter_and_rejects_old_configuration);
    RUN_TEST(test_role_update_blocks_old_admin_record);
    RUN_TEST(test_node_without_static_table_still_forwards_valid_src);
    RUN_TEST(test_intermediate_needs_space_for_both_routes);
    RUN_TEST(test_reversed_path_uses_same_counter_record);
    return UNITY_END();
}
