#include "LMCP.h"
#include "internal/monocypher/monocypher-ed25519.h"
#include "unity.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>

namespace {

struct StoredSequence {
    std::uint32_t value;
    unsigned writes;
    bool fail;
};

bool saveSequence(void* context, std::uint32_t value) {
    auto& storage = *static_cast<StoredSequence*>(context);
    ++storage.writes;
    if (storage.fail) return false;
    storage.value = value;
    return true;
}

bool saveSequenceFile(void* context, std::uint32_t value) {
    const auto& path = *static_cast<std::string*>(context);
    const std::string temporary = path + ".tmp";
    {
        std::ofstream output(temporary, std::ios::binary | std::ios::trunc);
        if (!output.write(reinterpret_cast<const char*>(&value), sizeof(value))) return false;
        output.flush();
        if (!output.good()) return false;
    }
    return std::rename(temporary.c_str(), path.c_str()) == 0;
}

bool loadSequenceFile(const char* path, std::uint32_t& value) {
    std::ifstream input(path, std::ios::binary);
    if (!input.read(reinterpret_cast<char*>(&value), sizeof(value))) return false;
    return input.peek() == std::char_traits<char>::eof();
}

struct SignedIdentity {
    std::uint8_t rootPrivate[64]{}, rootPublic[32]{};
    lmcp::IdentityRecord record{};

    explicit SignedIdentity(std::uint16_t nodeId, std::uint8_t roles = 1) {
        std::uint8_t seed[32]{};
        seed[0] = 1;
        crypto_ed25519_key_pair(rootPrivate, rootPublic, seed);
        std::uint8_t nodePrivate[64]{};
        seed[0] = 2;
        crypto_ed25519_key_pair(nodePrivate, record.publicSigningKey, seed);
        record.networkId = 0x1234;
        record.nodeId = nodeId;
        record.roles = roles;
        record.recordVersion = 1;
        std::uint8_t bytes[lmcp::IDENTITY_RECORD_SIZE]{};
        lmcp::writeIdentityRecord(record, bytes, sizeof(bytes));
        crypto_ed25519_sign(record.rootSignature, rootPrivate, bytes,
                            sizeof(bytes) - lmcp::ROOT_SIGNATURE_SIZE);
    }
};

void test_three_nodes_discover_route_when_packets_arrive() {
    lmcp::RouteEntry aRoutes[3]{}, bRoutes[3]{}, cRoutes[3]{};
    lmcp::DuplicateRecord aSeen[8]{}, bSeen[8]{}, cSeen[8]{};
    StoredSequence aStored{0, 0, false}, bStored{0, 0, false}, cStored{4, 0, false};
    SignedIdentity bIdentity(2);
    lmcp::Node a(1, 0x1234, 2, aRoutes, 3, aSeen, 8, 1000, 0, saveSequence, &aStored);
    lmcp::Node b(2, 0x1234, 2, bRoutes, 3, bSeen, 8, 1000, 0, saveSequence, &bStored,
                 nullptr, 0, nullptr, nullptr, nullptr, nullptr,
                 bIdentity.rootPublic, &bIdentity.record);
    lmcp::Node c(3, 0x1234, 2, cRoutes, 3, cSeen, 8, 1000, 4, saveSequence, &cStored);
    TEST_ASSERT_TRUE(a.start(0, 0));
    TEST_ASSERT_TRUE(b.start(0, 0));
    TEST_ASSERT_TRUE(c.start(0, 0));
    lmcp::OutgoingPacket request{}, fromB[2]{}, fromC[2]{}, replyFromB[2]{}, fromA[2]{}, spare[2]{};
    std::uint8_t body[32]{};
    TEST_ASSERT_TRUE(a.requestRoute(3, 2, 0, request));
    TEST_ASSERT_EQUAL_UINT32(1, a.destinationSequence());
    TEST_ASSERT_EQUAL_UINT32(1, aStored.value);

    auto atB = b.receive(request.bytes, request.size, 1, false, fromB, body, sizeof(body));
    TEST_ASSERT_TRUE(atB.check == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_EQUAL_UINT8(1, atB.outgoingCount);
    TEST_ASSERT_EQUAL_UINT16(1, b.routes().select(1)->nextHopId);
    auto echo = a.receive(fromB[0].bytes, fromB[0].size, 2, false, spare, body, sizeof(body));
    TEST_ASSERT_TRUE(echo.check == lmcp::ProcessResult::Repeated);
    TEST_ASSERT_EQUAL_UINT8(0, echo.outgoingCount);

    auto atC = c.receive(fromB[0].bytes, fromB[0].size, 3, false, fromC, body, sizeof(body));
    TEST_ASSERT_TRUE(atC.check == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_EQUAL_UINT8(1, atC.outgoingCount);
    TEST_ASSERT_EQUAL_UINT16(2, c.routes().select(1)->nextHopId);
    TEST_ASSERT_EQUAL_UINT32(5, cStored.value);
    TEST_ASSERT_TRUE(c.rememberSent(fromC[0]));
    lmcp::OutgoingPacket retry{};
    TEST_ASSERT_TRUE(c.retryPending(retry));
    TEST_ASSERT_EQUAL_UINT(fromC[0].size, retry.size);
    TEST_ASSERT_EQUAL_MEMORY(fromC[0].bytes, retry.bytes, retry.size);

    auto replyAtB = b.receive(fromC[0].bytes, fromC[0].size, 4, false,
                              replyFromB, body, sizeof(body));
    TEST_ASSERT_TRUE(replyAtB.check == lmcp::ProcessResult::Accepted);
    // B forwards the RREP without a HACK; C hears the forward instead. See §5.3.3.
    TEST_ASSERT_EQUAL_UINT8(1, replyAtB.outgoingCount);
    TEST_ASSERT_EQUAL_UINT16(3, b.routes().select(3)->nextHopId);
    lmcp::PacketHeader forwardHeader{};
    TEST_ASSERT_TRUE(lmcp::readHeader(replyFromB[0].bytes, replyFromB[0].size, forwardHeader));
    TEST_ASSERT_EQUAL_HEX8(static_cast<std::uint8_t>(lmcp::MessageType::RREP), forwardHeader.messageType);
    auto overheardAtC = c.receive(replyFromB[0].bytes, replyFromB[0].size, 5, false,
                                  spare, body, sizeof(body));
    TEST_ASSERT_TRUE(overheardAtC.check == lmcp::ProcessResult::WrongNextHop);
    TEST_ASSERT_TRUE(overheardAtC.hopAcknowledged);
    TEST_ASSERT_EQUAL_UINT8(0, overheardAtC.outgoingCount);
    TEST_ASSERT_FALSE(c.retryPending(retry));
    TEST_ASSERT_TRUE(b.rememberSent(replyFromB[0]));

    auto replyAtA = a.receive(replyFromB[0].bytes, replyFromB[0].size, 6, false,
                              fromA, body, sizeof(body));
    TEST_ASSERT_TRUE(replyAtA.check == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_EQUAL_UINT8(1, replyAtA.outgoingCount);
    TEST_ASSERT_EQUAL_UINT16(2, a.routes().select(3)->nextHopId);
    TEST_ASSERT_EQUAL_UINT8(2, a.routes().select(3)->hopCount);
    auto hackAtB = b.receive(fromA[0].bytes, fromA[0].size, 7, false,
                             spare, body, sizeof(body));
    TEST_ASSERT_TRUE(hackAtB.hopAcknowledged);
    TEST_ASSERT_FALSE(b.retryPending(retry));

    auto repeatAtB = b.receive(fromC[0].bytes, fromC[0].size, 8, false,
                               spare, body, sizeof(body));
    TEST_ASSERT_TRUE(repeatAtB.check == lmcp::ProcessResult::Repeated);
    TEST_ASSERT_EQUAL_UINT8(1, repeatAtB.outgoingCount);
    lmcp::PacketHeader repeatHeader{};
    TEST_ASSERT_TRUE(lmcp::readHeader(spare[0].bytes, spare[0].size, repeatHeader));
    TEST_ASSERT_EQUAL_HEX8(static_cast<std::uint8_t>(lmcp::MessageType::HACK), repeatHeader.messageType);
}

void test_relay_role_requires_a_verified_identity() {
    lmcp::RouteEntry sourceRoutes[1]{}, unprivilegedRoutes[1]{}, forgedRoutes[1]{};
    lmcp::DuplicateRecord sourceSeen[2]{}, unprivilegedSeen[2]{}, forgedSeen[2]{};
    StoredSequence stored{0, 0, false};
    SignedIdentity noRelay(2, 0);
    lmcp::Node source(1, 0x1234, 2, sourceRoutes, 1, sourceSeen, 2, 1000, 0,
                      saveSequence, &stored);
    lmcp::Node unprivileged(2, 0x1234, 2, unprivilegedRoutes, 1, unprivilegedSeen, 2,
                            1000, 0, saveSequence, &stored, nullptr, 0, nullptr, nullptr,
                            nullptr, nullptr, noRelay.rootPublic, &noRelay.record);
    TEST_ASSERT_TRUE(source.start(0, 0));
    TEST_ASSERT_TRUE(unprivileged.start(0, 0));
    lmcp::OutgoingPacket request{}, forwarded[2]{};
    std::uint8_t body[8]{};
    TEST_ASSERT_TRUE(source.requestRoute(3, 2, 0, request));
    auto result = unprivileged.receive(request.bytes, request.size, 1, false,
                                       forwarded, body, sizeof(body));
    TEST_ASSERT_EQUAL_UINT8(0, result.outgoingCount);

    noRelay.record.roles = 1; // The root signature still authorizes roles = 0.
    lmcp::Node forged(2, 0x1234, 2, forgedRoutes, 1, forgedSeen, 2, 1000, 0,
                      saveSequence, &stored, nullptr, 0, nullptr, nullptr, nullptr,
                      nullptr, noRelay.rootPublic, &noRelay.record);
    TEST_ASSERT_TRUE(forged.start(0, 0));
    result = forged.receive(request.bytes, request.size, 1, false,
                            forwarded, body, sizeof(body));
    TEST_ASSERT_EQUAL_UINT8(0, result.outgoingCount);
}

void test_route_miss_does_not_acknowledge_data() {
    lmcp::RouteEntry routes[1]{};
    lmcp::DuplicateRecord seen[2]{};
    StoredSequence stored{0, 0, false};
    SignedIdentity relayIdentity(2);
    lmcp::Node relay(2, 0x1234, 2, routes, 1, seen, 2, 1000, 0,
                     saveSequence, &stored, nullptr, 0, nullptr, nullptr, nullptr, nullptr,
                     relayIdentity.rootPublic, &relayIdentity.record);
    TEST_ASSERT_TRUE(relay.start(0, 0));
    lmcp::PacketHeader data{};
    data.messageType = static_cast<std::uint8_t>(lmcp::MessageType::DATA);
    data.networkId = 0x1234;
    data.sourceId = 1;
    data.destinationId = 3;
    data.nextHopId = 2;
    data.currentSenderId = 1;
    data.hopLimit = 2;
    data.packetId = 8;
    std::uint8_t packet[32]{};
    TEST_ASSERT_TRUE(lmcp::writeHeader(data, packet, sizeof(packet)));
    lmcp::OutgoingPacket output[2]{};
    std::uint8_t body[2]{};
    auto result = relay.receive(packet, sizeof(packet), 1, false, output, body, sizeof(body));
    TEST_ASSERT_TRUE(result.check == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_EQUAL_UINT8(0, result.outgoingCount);
}

lmcp::PacketHeader headerOf(const lmcp::OutgoingPacket& packet) {
    lmcp::PacketHeader header{};
    TEST_ASSERT_TRUE(lmcp::readHeader(packet.bytes, packet.size, header));
    return header;
}

// The relay forwards a first copy without HACK, and the sender takes the
// overheard forward as the hop acknowledgement. See architecture.md §5.3.3.
void test_overheard_forward_acknowledges_data() {
    StoredSequence stored{0, 0, false};
    lmcp::RouteEntry aRoutes[1]{}, bRoutes[1]{};
    lmcp::DuplicateRecord aSeen[4]{}, bSeen[4]{};
    SignedIdentity relayIdentity(2);
    lmcp::Node a(1, 0x1234, 3, aRoutes, 1, aSeen, 4, 1000, 0, saveSequence, &stored);
    lmcp::Node b(2, 0x1234, 3, bRoutes, 1, bSeen, 4, 1000, 0, saveSequence, &stored,
                 nullptr, 0, nullptr, nullptr, nullptr, nullptr,
                 relayIdentity.rootPublic, &relayIdentity.record);
    TEST_ASSERT_TRUE(a.start(0, 0));
    TEST_ASSERT_TRUE(b.start(0, 0));
    TEST_ASSERT_TRUE(b.routes().acceptDynamic(3, 3, 1, 1));

    lmcp::PacketHeader data{};
    data.messageType = static_cast<std::uint8_t>(lmcp::MessageType::DATA);
    data.networkId = 0x1234;
    data.sourceId = 1;
    data.destinationId = 3;
    data.nextHopId = 2;
    data.currentSenderId = 1;
    data.hopLimit = 3;
    data.packetId = 8;
    lmcp::OutgoingPacket sent{};
    sent.size = 40;
    for (std::size_t i = 0; i < sent.size; ++i) sent.bytes[i] = static_cast<std::uint8_t>(i * 7);
    TEST_ASSERT_TRUE(lmcp::writeHeader(data, sent.bytes, sent.size));
    TEST_ASSERT_TRUE(a.rememberSent(sent));

    lmcp::OutgoingPacket atB[2]{}, atA[2]{}, retry{};
    std::uint8_t body[8]{};
    auto relayed = b.receive(sent.bytes, sent.size, 1, false, atB, body, sizeof(body));
    TEST_ASSERT_TRUE(relayed.check == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_EQUAL_UINT8(1, relayed.outgoingCount);
    const lmcp::PacketHeader forward = headerOf(atB[0]);
    TEST_ASSERT_EQUAL_HEX8(data.messageType, forward.messageType);
    TEST_ASSERT_EQUAL_UINT16(3, forward.nextHopId);
    TEST_ASSERT_EQUAL_UINT16(2, forward.currentSenderId);

    // Changed copies do not acknowledge the packet.
    for (int change = 0; change < 5; ++change) {
        lmcp::OutgoingPacket copy = atB[0];
        lmcp::PacketHeader header = forward;
        if (change == 0) copy.bytes[lmcp::HEADER_SIZE + 3] ^= 1;
        if (change == 1) header.currentSenderId = 4;
        if (change == 2) header.hopLimit = data.hopLimit;
        if (change == 3) header.packetId = 9;
        if (change == 4) header.destinationId = 5;
        TEST_ASSERT_TRUE(lmcp::writeHeader(header, copy.bytes, copy.size));
        auto heard = a.receive(copy.bytes, copy.size, 2, false, atA, body, sizeof(body));
        TEST_ASSERT_TRUE(heard.check == lmcp::ProcessResult::WrongNextHop);
        TEST_ASSERT_FALSE(heard.hopAcknowledged);
        TEST_ASSERT_TRUE(a.retryPending(retry));
    }

    auto heard = a.receive(atB[0].bytes, atB[0].size, 3, false, atA, body, sizeof(body));
    TEST_ASSERT_TRUE(heard.check == lmcp::ProcessResult::WrongNextHop);
    TEST_ASSERT_TRUE(heard.hopAcknowledged);
    TEST_ASSERT_EQUAL_UINT8(0, heard.outgoingCount);
    TEST_ASSERT_FALSE(a.retryPending(retry));
    heard = a.receive(atB[0].bytes, atB[0].size, 4, false, atA, body, sizeof(body));
    TEST_ASSERT_FALSE(heard.hopAcknowledged);

    // A retransmission means the sender missed the forward, so the relay sends HACK.
    auto repeated = b.receive(sent.bytes, sent.size, 5, true, atB, body, sizeof(body));
    TEST_ASSERT_TRUE(repeated.check == lmcp::ProcessResult::Repeated);
    TEST_ASSERT_EQUAL_UINT8(1, repeated.outgoingCount);
    TEST_ASSERT_EQUAL_HEX8(static_cast<std::uint8_t>(lmcp::MessageType::HACK),
                           headerOf(atB[0]).messageType);
}

void test_ignored_node_is_not_heard_directly() {
    lmcp::RouteEntry aRoutes[3]{}, bRoutes[3]{}, cRoutes[3]{};
    lmcp::DuplicateRecord aSeen[8]{}, bSeen[8]{}, cSeen[8]{};
    StoredSequence aStored{0, 0, false}, bStored{0, 0, false}, cStored{0, 0, false};
    SignedIdentity bIdentity(2);
    lmcp::Node a(1, 0x1234, 2, aRoutes, 3, aSeen, 8, 1000, 0, saveSequence, &aStored);
    lmcp::Node b(2, 0x1234, 2, bRoutes, 3, bSeen, 8, 1000, 0, saveSequence, &bStored,
                 nullptr, 0, nullptr, nullptr, nullptr, nullptr,
                 bIdentity.rootPublic, &bIdentity.record);
    lmcp::Node c(3, 0x1234, 2, cRoutes, 3, cSeen, 8, 1000, 0, saveSequence, &cStored);
    TEST_ASSERT_TRUE(a.start(0, 0));
    TEST_ASSERT_TRUE(b.start(0, 0));
    TEST_ASSERT_TRUE(c.start(0, 0));

    // The list rejects this node, 0 and broadcast, keeps one entry per node,
    // and holds at most MAX_IGNORED_NODES.
    TEST_ASSERT_FALSE(c.ignore(3));
    TEST_ASSERT_FALSE(c.ignore(0));
    TEST_ASSERT_FALSE(c.ignore(0xffff));
    TEST_ASSERT_TRUE(c.ignore(1));
    TEST_ASSERT_TRUE(c.ignore(1));
    TEST_ASSERT_EQUAL_UINT(1, c.ignoredCount());
    for (std::uint16_t id = 10; id < 10 + lmcp::Node::MAX_IGNORED_NODES - 1; ++id)
        TEST_ASSERT_TRUE(c.ignore(id));
    TEST_ASSERT_FALSE(c.ignore(99));
    c.stopIgnoring();
    TEST_ASSERT_FALSE(c.isIgnoring(1));
    TEST_ASSERT_TRUE(c.ignore(1));

    lmcp::OutgoingPacket request{}, fromB[2]{}, fromC[2]{}, spare[2]{};
    std::uint8_t body[32]{};
    TEST_ASSERT_TRUE(a.requestRoute(3, 2, 0, request));
    // C hears A's own broadcast and drops it, so it learns no route to A from it.
    auto direct = c.receive(request.bytes, request.size, 1, false, spare, body, sizeof(body));
    TEST_ASSERT_TRUE(direct.check == lmcp::ProcessResult::Ignored);
    TEST_ASSERT_EQUAL_UINT8(0, direct.outgoingCount);
    TEST_ASSERT_NULL(c.routes().select(1));

    // B's forward of the same RREQ, with Source ID A, is accepted: route via B.
    auto atB = b.receive(request.bytes, request.size, 2, false, fromB, body, sizeof(body));
    TEST_ASSERT_EQUAL_UINT8(1, atB.outgoingCount);
    auto atC = c.receive(fromB[0].bytes, fromB[0].size, 3, false, fromC, body, sizeof(body));
    TEST_ASSERT_TRUE(atC.check == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_EQUAL_UINT8(1, atC.outgoingCount);
    TEST_ASSERT_EQUAL_UINT16(2, c.routes().select(1)->nextHopId);
}

void test_sequence_save_failure_prevents_transmission_and_restart_reuses_saved_value() {
    StoredSequence aStored{0, 0, true}, cStored{4, 0, true};
    lmcp::RouteEntry aRoutes[2]{}, cRoutes[2]{};
    lmcp::DuplicateRecord aSeen[4]{}, cSeen[4]{};
    lmcp::Node a(1, 0x1234, 2, aRoutes, 2, aSeen, 4, 1000, 0,
                 saveSequence, &aStored);
    lmcp::Node c(3, 0x1234, 2, cRoutes, 2, cSeen, 4, 1000, 4,
                 saveSequence, &cStored);
    TEST_ASSERT_TRUE(a.start(0, 0));
    TEST_ASSERT_TRUE(c.start(0, 0));
    lmcp::OutgoingPacket request{};
    TEST_ASSERT_FALSE(a.requestRoute(3, 2, 0, request));
    TEST_ASSERT_EQUAL_UINT(0, request.size);
    TEST_ASSERT_EQUAL_UINT32(0, aStored.value);
    aStored.fail = false;
    TEST_ASSERT_TRUE(a.requestRoute(3, 2, 1, request));
    TEST_ASSERT_EQUAL_UINT32(2, aStored.value);

    lmcp::OutgoingPacket response[2]{};
    std::uint8_t body[8]{};
    auto atC = c.receive(request.bytes, request.size, 2, false,
                         response, body, sizeof(body));
    TEST_ASSERT_TRUE(atC.check == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_EQUAL_UINT8(0, atC.outgoingCount);
    TEST_ASSERT_EQUAL_UINT(0, response[0].size);
    TEST_ASSERT_EQUAL_UINT32(4, cStored.value);

    lmcp::RouteEntry rebootRoutes[2]{};
    lmcp::DuplicateRecord rebootSeen[4]{};
    lmcp::Node rebootedA(1, 0x1234, 2, rebootRoutes, 2, rebootSeen, 4,
                         1000, aStored.value, saveSequence, &aStored);
    TEST_ASSERT_TRUE(rebootedA.start(0, 0));
    TEST_ASSERT_TRUE(rebootedA.requestRoute(3, 2, 1, request));
    TEST_ASSERT_EQUAL_UINT32(3, aStored.value);
}

void test_sequence_loads_from_file_after_reboot() {
    std::string path = "lmcp-node-sequence-test.bin";
    std::remove(path.c_str());
    std::uint32_t retained = 0;
    {
        lmcp::RouteEntry routes[1]{};
        lmcp::DuplicateRecord seen[2]{};
        lmcp::Node node(1, 0x1234, 2, routes, 1, seen, 2, 1000,
                        retained, saveSequenceFile, &path);
        TEST_ASSERT_TRUE(node.start(0, 0));
        lmcp::OutgoingPacket packet{};
        TEST_ASSERT_TRUE(node.requestRoute(3, 2, 0, packet));
    }
    TEST_ASSERT_TRUE(loadSequenceFile(path.c_str(), retained));
    TEST_ASSERT_EQUAL_UINT32(1, retained);
    {
        lmcp::RouteEntry routes[1]{};
        lmcp::DuplicateRecord seen[2]{};
        lmcp::Node rebooted(1, 0x1234, 2, routes, 1, seen, 2, 1000,
                            retained, saveSequenceFile, &path);
        TEST_ASSERT_TRUE(rebooted.start(0, 0));
        lmcp::OutgoingPacket packet{};
        TEST_ASSERT_TRUE(rebooted.requestRoute(3, 2, 1, packet));
    }
    TEST_ASSERT_TRUE(loadSequenceFile(path.c_str(), retained));
    TEST_ASSERT_EQUAL_UINT32(2, retained);
    TEST_ASSERT_EQUAL_INT(0, std::remove(path.c_str()));
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_three_nodes_discover_route_when_packets_arrive);
    RUN_TEST(test_relay_role_requires_a_verified_identity);
    RUN_TEST(test_route_miss_does_not_acknowledge_data);
    RUN_TEST(test_overheard_forward_acknowledges_data);
    RUN_TEST(test_ignored_node_is_not_heard_directly);
    RUN_TEST(test_sequence_save_failure_prevents_transmission_and_restart_reuses_saved_value);
    RUN_TEST(test_sequence_loads_from_file_after_reboot);
    return UNITY_END();
}
