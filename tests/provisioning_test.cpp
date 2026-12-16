#include "Provisioning.h"
#include "internal/ByteOrder.h"
#include "internal/KeystreamRandom.h"
#include "internal/monocypher/monocypher-ed25519.h"
#include "unity.h"

#include <cstring>
#include <map>
#include <string>
#include <vector>

// The board side of provisioning over a text connection, and the random
// generator boards use.
namespace {

struct Flash : LMCP::Platform {
    std::map<std::string, std::vector<std::uint8_t>> values;
    std::uint8_t next = 1;
    std::string failKey;
    std::uint32_t now() override { return 0; }
    bool randomBytes(std::uint8_t* buffer, std::size_t size) override {
        for (std::size_t i = 0; i < size; ++i) buffer[i] = next++;
        return true;
    }
    bool load(const char* key, std::uint8_t* buffer, std::size_t capacity, std::size_t& size) override {
        auto found = values.find(key);
        if (found == values.end() || found->second.size() > capacity) return false;
        size = found->second.size();
        if (size != 0) std::memcpy(buffer, found->second.data(), size);
        return true;
    }
    bool save(const char* key, const std::uint8_t* data, std::size_t size) override {
        if (failKey == key) return false;
        values[key].assign(data, data + size);
        return true;
    }
    bool transmit(const std::uint8_t*, std::size_t) override { return true; }
    std::uint32_t timeOnAir(std::size_t size) override { return static_cast<std::uint32_t>(size); }
};

std::string hex(const std::uint8_t* bytes, std::size_t size) {
    static const char digits[] = "0123456789abcdef";
    std::string text;
    for (std::size_t i = 0; i < size; ++i) {
        text += digits[bytes[i] >> 4];
        text += digits[bytes[i] & 15];
    }
    return text;
}

std::vector<std::uint8_t> unhex(const std::string& text) {
    std::vector<std::uint8_t> bytes;
    for (std::size_t i = 0; i + 1 < text.size(); i += 2)
        bytes.push_back(static_cast<std::uint8_t>(std::stoi(text.substr(i, 2), nullptr, 16)));
    return bytes;
}

// What the provisioning tool does: sign a record for the board's public key.
struct Root {
    std::uint8_t secret[64]{}, key[32]{};
    explicit Root(std::uint8_t seedByte = 0x51) {
        std::uint8_t seed[32]{};
        seed[0] = seedByte;
        crypto_ed25519_key_pair(secret, key, seed);
    }
    std::string record(const std::vector<std::uint8_t>& publicKey, std::uint16_t node,
                       std::uint8_t roles = LMCP::ROLE_ENDPOINT, std::uint16_t version = 1) const {
        LMCP::IdentityRecord record{};
        record.networkId = 0x1234;
        record.nodeId = node;
        record.roles = roles;
        record.recordVersion = version;
        std::memcpy(record.publicSigningKey, publicKey.data(), 32);
        std::uint8_t bytes[LMCP::IDENTITY_RECORD_SIZE]{};
        LMCP::writeIdentityRecord(record, bytes, sizeof(bytes));
        crypto_ed25519_sign(record.rootSignature, secret, bytes,
                            LMCP::IDENTITY_RECORD_SIZE - LMCP::ROOT_SIGNATURE_SIZE);
        LMCP::writeIdentityRecord(record, bytes, sizeof(bytes));
        return hex(bytes, sizeof(bytes));
    }
    std::string rootHex() const { return hex(key, sizeof(key)); }
};

std::string names(std::initializer_list<std::pair<std::uint16_t, const char*>> entries) {
    std::vector<std::uint8_t> bytes;
    for (const auto& entry : entries) {
        bytes.push_back(static_cast<std::uint8_t>(entry.first >> 8));
        bytes.push_back(static_cast<std::uint8_t>(entry.first));
        bytes.push_back(static_cast<std::uint8_t>(std::strlen(entry.second)));
        bytes.insert(bytes.end(), entry.second, entry.second + std::strlen(entry.second));
    }
    return hex(bytes.data(), bytes.size());
}

std::string ask(LMCP::Provisioner& board, const std::string& line) {
    char reply[LMCP::Provisioner::MAX_LINE];
    const std::size_t length = board.handle(line.c_str(), reply, sizeof(reply));
    return std::string(reply, length);
}

std::vector<std::uint8_t> publicKeyFrom(const LMCP::Provisioner& board) {
    char line[200];
    const std::size_t length = board.hello(line, sizeof(line));
    const std::string text(line, length);
    TEST_ASSERT_EQUAL_STRING_LEN("LMCP HELLO v1 pub=", text.c_str(), 18);
    return unhex(text.substr(18));
}

void test_first_provisioning_stores_everything_stack_needs() {
    Flash flash;
    Root root;
    LMCP::Provisioner board(flash);
    TEST_ASSERT_TRUE(board.start());
    TEST_ASSERT_FALSE(board.provisioned());
    const auto publicKey = publicKeyFrom(board);
    TEST_ASSERT_EQUAL_UINT(32, publicKey.size());
    const std::string info = ask(board, "LMCP INFO");
    TEST_ASSERT_EQUAL_STRING(("LMCP INFO v1 state=waiting pub=" + hex(publicKey.data(), 32)).c_str(), info.c_str());

    const std::string reply = ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 1) +
                                  " root=" + root.rootHex() + " lease=120000 names=" +
                                  names({{1, "drone"}, {2, "relay1"}, {3, "ground"}}));
    TEST_ASSERT_EQUAL_STRING("LMCP OK node=0001", reply.c_str());
    TEST_ASSERT_TRUE(board.provisioned());
    char line[200];
    TEST_ASSERT_EQUAL_UINT(0, board.hello(line, sizeof(line)));

    // The stored key is the one whose public half the board announced.
    const auto& key = flash.values[LMCP::storage::SIGNING_KEY];
    TEST_ASSERT_EQUAL_UINT(64, key.size());
    TEST_ASSERT_EQUAL_MEMORY(publicKey.data(), key.data() + 32, 32);
    TEST_ASSERT_EQUAL_UINT32(120000, LMCP::detail::readUint32(flash.values[LMCP::storage::DEFAULT_LEASE].data()));

    // Stack starts from exactly what provisioning stored, and knows the names.
    LMCP::Stack stack(flash);
    TEST_ASSERT_TRUE(stack.begin() == LMCP::BeginResult::Ok);
    TEST_ASSERT_EQUAL_UINT16(1, stack.nodeId());
    TEST_ASSERT_EQUAL_UINT16(3, stack.idOf("Ground"));

    // After a restart the board reports itself as provisioned.
    LMCP::Provisioner restarted(flash);
    TEST_ASSERT_TRUE(restarted.start());
    TEST_ASSERT_TRUE(restarted.provisioned());
    TEST_ASSERT_EQUAL_STRING(("LMCP INFO v1 state=provisioned node=0001 net=1234 version=1 pub=" +
                              hex(publicKey.data(), 32)).c_str(), ask(restarted, "LMCP INFO").c_str());
}

void test_provisioning_refuses_bad_records() {
    Flash flash;
    Root root, other(0x77);
    LMCP::Provisioner board(flash);
    TEST_ASSERT_TRUE(board.start());
    const auto publicKey = publicKeyFrom(board);
    std::vector<std::uint8_t> otherKey(32, 0xaa);

    TEST_ASSERT_EQUAL_STRING("LMCP ERROR format", ask(board, "LMCP PROVISION root=" + root.rootHex()).c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR format",
        ask(board, "LMCP PROVISION rec=zz root=" + root.rootHex()).c_str());
    // Signed by another root.
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR signature",
        ask(board, "LMCP PROVISION rec=" + other.record(publicKey, 1) + " root=" + root.rootHex()).c_str());
    // A record for another board's key.
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR wrong-board",
        ask(board, "LMCP PROVISION rec=" + root.record(otherKey, 1) + " root=" + root.rootHex()).c_str());
    // Names must be lowercase letters, digits, '-' or '_'.
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR names",
        ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 1) + " root=" + root.rootHex() +
                   " names=" + names({{1, "Drone"}})).c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR lease",
        ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 1) + " root=" + root.rootHex() +
                   " lease=0").c_str());
    TEST_ASSERT_FALSE(board.provisioned());
    TEST_ASSERT_EQUAL_UINT(0, flash.values.size());

    // A storage failure part way leaves the board waiting: no identity record.
    flash.failKey = LMCP::storage::NAMES;
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR storage",
        ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 1) + " root=" + root.rootHex()).c_str());
    TEST_ASSERT_FALSE(board.provisioned());
    TEST_ASSERT_EQUAL_UINT(0, flash.values.count(LMCP::storage::IDENTITY));
    flash.failKey.clear();
    TEST_ASSERT_EQUAL_STRING("LMCP OK node=0001",
        ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 1) + " root=" + root.rootHex()).c_str());
}

void test_provisioned_board_accepts_only_newer_record_from_same_root() {
    Flash flash;
    Root root, other(0x77);
    LMCP::Provisioner board(flash);
    TEST_ASSERT_TRUE(board.start());
    const auto publicKey = publicKeyFrom(board);
    TEST_ASSERT_EQUAL_STRING("LMCP OK node=0002",
        ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 2) + " root=" + root.rootHex()).c_str());
    // A different root needs a wipe.
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR root",
        ask(board, "LMCP PROVISION rec=" + other.record(publicKey, 2, LMCP::ROLE_RELAY, 2) +
                   " root=" + other.rootHex()).c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR version",
        ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 2, LMCP::ROLE_RELAY, 1) +
                   " root=" + root.rootHex()).c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR node",
        ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 3, LMCP::ROLE_RELAY, 2) +
                   " root=" + root.rootHex()).c_str());
    // A newer record with new roles.
    flash.values[LMCP::storage::SEQUENCE] = {0, 0, 0, 9};
    TEST_ASSERT_EQUAL_STRING("LMCP OK node=0002",
        ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 2, LMCP::ROLE_RELAY, 2) +
                   " root=" + root.rootHex()).c_str());
    LMCP::IdentityRecord stored{};
    TEST_ASSERT_TRUE(LMCP::readIdentityRecord(flash.values[LMCP::storage::IDENTITY].data(),
                                              LMCP::IDENTITY_RECORD_SIZE, stored));
    TEST_ASSERT_EQUAL_UINT8(LMCP::ROLE_RELAY, stored.roles);
    TEST_ASSERT_EQUAL_UINT16(2, stored.recordVersion);
    // The update keeps the node's state, such as its sequence.
    TEST_ASSERT_EQUAL_UINT8(9, flash.values[LMCP::storage::SEQUENCE][3]);
}

void test_names_sync_and_other_lines() {
    Flash flash;
    Root root;
    LMCP::Provisioner board(flash);
    TEST_ASSERT_TRUE(board.start());
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR not-provisioned",
        ask(board, "LMCP NAMES names=" + names({{1, "drone"}})).c_str());
    const auto publicKey = publicKeyFrom(board);
    ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 1) + " root=" + root.rootHex());
    TEST_ASSERT_EQUAL_STRING("LMCP OK names=2",
        ask(board, "LMCP NAMES names=" + names({{1, "drone"}, {4, "relay2"}})).c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR names", ask(board, "LMCP NAMES names=00").c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR names",
        ask(board, "LMCP NAMES names=" + names({{0, "zero"}})).c_str());
    // Lines that are not LMCP commands, and LMCP's own replies, get no answer.
    TEST_ASSERT_EQUAL_STRING("", ask(board, "hello world").c_str());
    TEST_ASSERT_EQUAL_STRING("", ask(board, "LMCP OK node=0001").c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR unknown-command", ask(board, "LMCP REBOOT").c_str());
}

struct Broadcasts {
    std::vector<std::pair<std::string, bool>> seen;
    const char* answer = nullptr;
    static const char* handle(void* context, const std::uint8_t* record, bool own) {
        auto* self = static_cast<Broadcasts*>(context);
        self->seen.emplace_back(hex(record, LMCP::IDENTITY_RECORD_SIZE), own);
        return self->answer;
    }
};

void test_update_passes_verified_records_to_the_node() {
    Flash flash;
    Root root, other(0x77);
    LMCP::Provisioner board(flash);
    TEST_ASSERT_TRUE(board.start());
    const auto publicKey = publicKeyFrom(board);
    const std::vector<std::uint8_t> otherKey(32, 0x42);
    const std::string relayRecord = root.record(otherKey, 2, LMCP::ROLE_RELAY, 3);
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR not-provisioned", ask(board, "LMCP UPDATE rec=" + relayRecord).c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP OK node=0001",
                             ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 1) + " root=" + root.rootHex()).c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR not-supported", ask(board, "LMCP UPDATE rec=" + relayRecord).c_str());

    Broadcasts broadcasts;
    board.onRecord(&Broadcasts::handle, &broadcasts);
    TEST_ASSERT_EQUAL_STRING("LMCP OK sent", ask(board, "LMCP UPDATE rec=" + relayRecord).c_str());
    TEST_ASSERT_EQUAL_UINT(1, broadcasts.seen.size());
    TEST_ASSERT_EQUAL_STRING(relayRecord.c_str(), broadcasts.seen[0].first.c_str());
    TEST_ASSERT_FALSE(broadcasts.seen[0].second);
    broadcasts.answer = "not-started";
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR not-started", ask(board, "LMCP UPDATE rec=" + relayRecord).c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR signature",
                             ask(board, "LMCP UPDATE rec=" + other.record(otherKey, 2, LMCP::ROLE_RELAY, 4)).c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR format", ask(board, "LMCP UPDATE rec=" + relayRecord.substr(2)).c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR record",
                             ask(board, "LMCP UPDATE rec=" + root.record(otherKey, 2, 0x80, 4)).c_str());
    TEST_ASSERT_EQUAL_UINT(2, broadcasts.seen.size());  // nothing for the refused ones

    // The board's own newer record, given over USB, also reaches the node.
    broadcasts.answer = nullptr;
    const std::string own = root.record(publicKey, 1, LMCP::ROLE_RELAY | LMCP::ROLE_ENDPOINT, 2);
    TEST_ASSERT_EQUAL_STRING("LMCP OK node=0001", ask(board, "LMCP PROVISION rec=" + own + " root=" + root.rootHex()).c_str());
    TEST_ASSERT_EQUAL_UINT(3, broadcasts.seen.size());
    TEST_ASSERT_EQUAL_STRING(own.c_str(), broadcasts.seen[2].first.c_str());
    TEST_ASSERT_TRUE(broadcasts.seen[2].second);
}

// The running node saves newer records it hears over the radio. An older
// record given over USB afterwards must not replace it, and a refusal by the
// node reaches the tool.
void test_record_saved_by_the_node_is_not_rolled_back() {
    Flash flash;
    Root root;
    LMCP::Provisioner board(flash);
    TEST_ASSERT_TRUE(board.start());
    const auto publicKey = publicKeyFrom(board);
    TEST_ASSERT_EQUAL_STRING("LMCP OK node=0001",
        ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 1) + " root=" + root.rootHex()).c_str());
    // Version 3 arrives over the radio and the node saves it.
    const std::string third = root.record(publicKey, 1, LMCP::ROLE_ENDPOINT, 3);
    flash.values[LMCP::storage::IDENTITY] = unhex(third);
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR version",
        ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 1, LMCP::ROLE_RELAY, 2) +
                   " root=" + root.rootHex()).c_str());
    TEST_ASSERT_EQUAL_STRING(third.c_str(),
        hex(flash.values[LMCP::storage::IDENTITY].data(), LMCP::IDENTITY_RECORD_SIZE).c_str());

    Broadcasts broadcasts;
    board.onRecord(&Broadcasts::handle, &broadcasts);
    broadcasts.answer = "refused";
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR refused",
        ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 1, LMCP::ROLE_RELAY, 4) +
                   " root=" + root.rootHex()).c_str());
    // A node that is not running applies the saved record when it starts.
    broadcasts.answer = "not-started";
    TEST_ASSERT_EQUAL_STRING("LMCP OK node=0001",
        ask(board, "LMCP PROVISION rec=" + root.record(publicKey, 1, LMCP::ROLE_RELAY, 5) +
                   " root=" + root.rootHex()).c_str());
}

void test_keystream_random() {
    LMCP::KeystreamRandom random;
    std::uint8_t out[100]{};
    TEST_ASSERT_FALSE(random.fill(out, sizeof(out)));
    std::uint8_t seed[32];
    for (std::uint8_t i = 0; i < 32; ++i) seed[i] = i;
    random.mix(seed, 16);
    TEST_ASSERT_FALSE(random.ready());
    random.mix(seed, sizeof(seed));
    TEST_ASSERT_TRUE(random.ready());
    std::uint8_t first[100]{}, second[100]{};
    TEST_ASSERT_TRUE(random.fill(first, sizeof(first)));
    TEST_ASSERT_TRUE(random.fill(second, sizeof(second)));
    TEST_ASSERT_TRUE(std::memcmp(first, second, sizeof(first)) != 0);
    // The same seed gives the same output; a different one does not.
    LMCP::KeystreamRandom same, different;
    same.mix(seed, 16);
    same.mix(seed, sizeof(seed));
    seed[0] ^= 1;
    different.mix(seed, 16);
    different.mix(seed, sizeof(seed));
    std::uint8_t a[100]{}, b[100]{};
    TEST_ASSERT_TRUE(same.fill(a, sizeof(a)));
    TEST_ASSERT_TRUE(different.fill(b, sizeof(b)));
    TEST_ASSERT_EQUAL_MEMORY(first, a, sizeof(a));
    TEST_ASSERT_TRUE(std::memcmp(a, b, sizeof(a)) != 0);
    unsigned ones = 0;
    for (std::uint8_t byte : first)
        for (int bit = 0; bit < 8; ++bit) ones += (byte >> bit) & 1;
    TEST_ASSERT_TRUE(ones > 320 && ones < 480);
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_first_provisioning_stores_everything_stack_needs);
    RUN_TEST(test_provisioning_refuses_bad_records);
    RUN_TEST(test_provisioned_board_accepts_only_newer_record_from_same_root);
    RUN_TEST(test_names_sync_and_other_lines);
    RUN_TEST(test_update_passes_verified_records_to_the_node);
    RUN_TEST(test_record_saved_by_the_node_is_not_rolled_back);
    RUN_TEST(test_keystream_random);
    return UNITY_END();
}
