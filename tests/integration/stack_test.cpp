#include "AppLink.h"
#include "Stack.h"
#include "internal/ByteOrder.h"
#include "internal/monocypher/monocypher-ed25519.h"
#include "unity.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <string>
#include <vector>

// Complete nodes built with LMCP::Stack: drone (1) -> relay (2) -> ground (3).
// The ground station is an administrator, like the real command node.
// The drone and the ground station are out of range of each other unless a
// test puts all three in one room.
namespace {

struct Air;

// One board: a clock shared with the others, flash as a key-value map, and
// a radio that hands packets to the simulated channel.
struct TestPlatform : LMCP::Platform {
    Air* air = nullptr;
    unsigned index = 0;
    std::map<std::string, std::vector<std::uint8_t>> flash;
    std::uint32_t nextRandom = 1;
    unsigned saves = 0;
    bool failSaves = false;
    std::string failKey;
    // The radio refuses every packet of this message type; refusals are counted.
    std::uint8_t refuseType = 0;
    unsigned refused = 0;

    std::uint32_t now() override;
    bool randomBytes(std::uint8_t* buffer, std::size_t size) override {
        for (std::size_t i = 0; i < size; ++i) {
            nextRandom = nextRandom * 1103515245u + 12345u + index;
            buffer[i] = static_cast<std::uint8_t>(nextRandom >> 16);
        }
        return true;
    }
    bool load(const char* key, std::uint8_t* buffer, std::size_t capacity, std::size_t& size) override {
        auto found = flash.find(key);
        if (found == flash.end() || found->second.size() > capacity) return false;
        size = found->second.size();
        if (size != 0) std::memcpy(buffer, found->second.data(), size);
        return true;
    }
    bool save(const char* key, const std::uint8_t* data, std::size_t size) override {
        if (failSaves || failKey == key) return false;
        ++saves;
        flash[key].assign(data, data + size);
        return true;
    }
    bool transmit(const std::uint8_t* packet, std::size_t size) override;
    bool channelBusy() override;
    // 1 ms per byte: the largest packet takes 255 ms.
    std::uint32_t timeOnAir(std::size_t size) override { return static_cast<std::uint32_t>(size); }
};

struct InFlight {
    unsigned from;
    std::uint32_t arrives;
    std::vector<std::uint8_t> bytes;
    std::uint32_t starts;
};

struct Recorded {
    LMCP::StackEventType type;
    std::uint16_t peer;
    LMCP::SendError error;
    LMCP::MessageEventType messageType;
    LMCP::ResponseStatus status;
    std::vector<std::uint8_t> data;
    LMCP::CheckResult result;
    std::uint32_t roundTrip;
};

void record(void* context, const LMCP::StackEvent& event) {
    auto& list = *static_cast<std::vector<Recorded>*>(context);
    Recorded entry{event.type, event.peer, event.error, LMCP::MessageEventType::Response,
                   LMCP::ResponseStatus::Ok, {}, event.result, event.roundTrip};
    if (event.data != nullptr) entry.data.assign(event.data, event.data + event.size);
    if (event.message != nullptr) {
        entry.messageType = event.message->type;
        entry.status = event.message->status;
        if (event.message->content != nullptr)
            entry.data.assign(event.message->content, event.message->content + event.message->size);
    }
    list.push_back(entry);
}

struct Air {
    std::uint32_t clock = 0;
    TestPlatform platforms[3];
    std::vector<InFlight> flying;
    bool inRange[3][3] = {{false, true, false}, {true, false, true}, {false, true, false}};
    bool switchedOff[3] = {false, false, false};
    // What the receiver's radio measures for packets from each sender:
    // rssi[from][to] in dBm, snr[from][to] in units of 0.25 dB.
    std::int16_t rssi[3][3] = {{0, -80, -120}, {-82, 0, -95}, {-121, -96, 0}};
    std::int8_t snr[3][3] = {{0, 36, -40}, {34, 0, 12}, {-44, 10, 0}};
    std::uint8_t rootPrivate[64]{}, rootPublic[32]{};
    unsigned transmissions = 0;
    // The next `dropCount` packets of message type `dropType` reach no one.
    std::uint8_t dropType = 0;
    unsigned dropCount = 0;
    // The first packet of each listed message type reaches no one.
    std::vector<std::uint8_t> dropOnce;
    // The last packet each node transmitted, for tests that make a node hear it again.
    std::vector<std::uint8_t> lastSent[3];
    // Packets that overlap in time at a receiver are both lost there, and a
    // board hears nothing while it transmits. Off unless a test turns it on.
    bool collisions = false;
    std::vector<InFlight> recent;

    Air() {
        std::uint8_t seed[32]{};
        seed[0] = 0x51;
        crypto_ed25519_key_pair(rootPrivate, rootPublic, seed);
        const std::uint8_t roles[3] = {LMCP::ROLE_ENDPOINT, LMCP::ROLE_RELAY,
                                       LMCP::ROLE_ENDPOINT | LMCP::ROLE_ADMINISTRATOR};
        const char* names[3] = {"drone", "relay", "ground"};
        std::vector<std::uint8_t> nameList;
        for (unsigned i = 0; i < 3; ++i) {
            nameList.push_back(0);
            nameList.push_back(static_cast<std::uint8_t>(i + 1));
            nameList.push_back(static_cast<std::uint8_t>(std::strlen(names[i])));
            nameList.insert(nameList.end(), names[i], names[i] + std::strlen(names[i]));
        }
        for (unsigned i = 0; i < 3; ++i) {
            TestPlatform& board = platforms[i];
            board.air = this;
            board.index = i;
            board.nextRandom = 17 * (i + 1);
            std::uint8_t key[64]{};
            LMCP::IdentityRecord record{};
            seed[0] = static_cast<std::uint8_t>(i + 1);
            crypto_ed25519_key_pair(key, record.publicSigningKey, seed);
            record.networkId = 0x1234;
            record.nodeId = static_cast<std::uint16_t>(i + 1);
            record.roles = roles[i];
            record.recordVersion = 1;
            std::uint8_t bytes[LMCP::IDENTITY_RECORD_SIZE]{};
            LMCP::writeIdentityRecord(record, bytes, sizeof(bytes));
            crypto_ed25519_sign(record.rootSignature, rootPrivate, bytes,
                                LMCP::IDENTITY_RECORD_SIZE - LMCP::ROOT_SIGNATURE_SIZE);
            LMCP::writeIdentityRecord(record, bytes, sizeof(bytes));
            board.flash[LMCP::storage::IDENTITY].assign(bytes, bytes + sizeof(bytes));
            board.flash[LMCP::storage::SIGNING_KEY].assign(key, key + sizeof(key));
            board.flash[LMCP::storage::ROOT_KEY].assign(rootPublic, rootPublic + sizeof(rootPublic));
            board.flash[LMCP::storage::SEQUENCE].assign(4, 0);
            board.flash[LMCP::storage::PACKET_POSITION].assign(2, 0);
            board.flash[LMCP::storage::NAMES] = nameList;
        }
    }

    // Boards on one bench hear each other well.
    void allInOneRoom() {
        for (auto& row : inRange)
            for (bool& cell : row) cell = true;
        for (unsigned i = 0; i < 3; ++i) inRange[i][i] = false;
        snr[0][2] = snr[2][0] = 30;
        rssi[0][2] = rssi[2][0] = -70;
    }

    void send(unsigned from, const std::uint8_t* packet, std::size_t size) {
        ++transmissions;
        flying.push_back({from, clock + platforms[from].timeOnAir(size),
                          std::vector<std::uint8_t>(packet, packet + size), clock});
        if (collisions) recent.push_back(flying.back());
    }

    // Whether another transmission overlapped this packet at the receiver.
    bool collided(const InFlight& packet, unsigned to) const {
        for (const InFlight& other : recent) {
            if (other.from == packet.from && other.starts == packet.starts) continue;
            if (other.from != to && !inRange[other.from][to]) continue;
            if (static_cast<std::int32_t>(other.starts - packet.arrives) < 0 &&
                static_cast<std::int32_t>(packet.starts - other.arrives) < 0) return true;
        }
        return false;
    }

    bool busy(unsigned at) const {
        for (const InFlight& packet : flying)
            if (packet.from == at || inRange[packet.from][at]) return true;
        return false;
    }
};

std::uint32_t TestPlatform::now() { return air->clock; }
bool TestPlatform::transmit(const std::uint8_t* packet, std::size_t size) {
    if (air->switchedOff[index]) return true;
    if (refuseType != 0 && size > 1 && packet[1] == refuseType) {
        ++refused;
        return false;
    }
    air->lastSent[index].assign(packet, packet + size);
    air->send(index, packet, size);
    return true;
}
bool TestPlatform::channelBusy() { return air->busy(index); }

LMCP::StackSettings fastSettings() {
    LMCP::StackSettings settings = LMCP::defaultStackSettings();
    settings.duplicateRetention = 2000;
    return settings;
}

// Three Stacks on one simulated channel.
struct Mesh {
    Air air;
    LMCP::Stack drone{air.platforms[0], fastSettings()};
    LMCP::Stack relay{air.platforms[1], fastSettings()};
    LMCP::Stack ground{air.platforms[2], fastSettings()};

    Mesh() = default;
    explicit Mesh(const LMCP::StackSettings& settings)
        : drone{air.platforms[0], settings}, relay{air.platforms[1], settings},
          ground{air.platforms[2], settings} {}
    LMCP::Stack* stacks[3] = {&drone, &relay, &ground};
    std::vector<Recorded> events[3];

    void begin() {
        for (unsigned i = 0; i < 3; ++i) {
            TEST_ASSERT_TRUE(stacks[i]->begin() == LMCP::BeginResult::Ok);
            stacks[i]->onEvent(record, &events[i]);
        }
    }

    // Advances time in 5 ms steps, delivering packets when their airtime ends.
    void run(std::uint32_t milliseconds) {
        const std::uint32_t end = air.clock + milliseconds;
        while (air.clock < end) {
            air.clock += 5;
            std::vector<InFlight> arrived;
            for (auto it = air.flying.begin(); it != air.flying.end();) {
                if (static_cast<std::int32_t>(air.clock - it->arrives) >= 0) {
                    arrived.push_back(*it);
                    it = air.flying.erase(it);
                } else {
                    ++it;
                }
            }
            for (const InFlight& packet : arrived) {
                if (air.dropCount != 0 && packet.bytes.size() > 1 && packet.bytes[1] == air.dropType) {
                    --air.dropCount;
                    continue;
                }
                if (packet.bytes.size() > 1) {
                    auto drop = std::find(air.dropOnce.begin(), air.dropOnce.end(), packet.bytes[1]);
                    if (drop != air.dropOnce.end()) {
                        air.dropOnce.erase(drop);
                        continue;
                    }
                }
                for (unsigned to = 0; to < 3; ++to)
                    if (air.inRange[packet.from][to] && !air.switchedOff[to] &&
                        !(air.collisions && air.collided(packet, to)))
                        stacks[to]->receive(packet.bytes.data(), packet.bytes.size(),
                                            air.rssi[packet.from][to], air.snr[packet.from][to]);
            }
            for (unsigned i = 0; i < 3; ++i)
                if (!air.switchedOff[i]) stacks[i]->poll();
        }
    }

    std::size_t count(unsigned node, LMCP::StackEventType type) const {
        std::size_t n = 0;
        for (const Recorded& event : events[node]) n += event.type == type;
        return n;
    }
    const Recorded* last(unsigned node, LMCP::StackEventType type) const {
        for (auto it = events[node].rbegin(); it != events[node].rend(); ++it)
            if (it->type == type) return &*it;
        return nullptr;
    }
    std::size_t updates(unsigned node) const {
        std::size_t n = 0;
        for (const Recorded& event : events[node])
            n += event.type == LMCP::StackEventType::Message && event.messageType == LMCP::MessageEventType::Update;
        return n;
    }
    // Runs in 1 s steps and returns the longest time without a new update on node.
    std::uint32_t longestGap(unsigned node, std::uint32_t milliseconds) {
        std::uint32_t gap = 0, quiet = 0;
        std::size_t seen = updates(node);
        for (std::uint32_t t = 0; t < milliseconds; t += 1000) {
            run(1000);
            quiet = updates(node) > seen ? 0 : quiet + 1000;
            seen = updates(node);
            if (quiet > gap) gap = quiet;
        }
        return gap;
    }
    const Recorded* lastMessage(unsigned node, LMCP::MessageEventType type) const {
        for (auto it = events[node].rbegin(); it != events[node].rend(); ++it)
            if (it->type == LMCP::StackEventType::Message && it->messageType == type) return &*it;
        return nullptr;
    }
};

void test_begin_checks_provisioning() {
    Air air;
    // Nothing stored: the board waits for provisioning.
    air.platforms[0].flash.clear();
    LMCP::Stack empty(air.platforms[0]);
    TEST_ASSERT_TRUE(empty.begin() == LMCP::BeginResult::NotProvisioned);
    TEST_ASSERT_FALSE(empty.started());

    // A record changed after signing is refused.
    air.platforms[1].flash[LMCP::storage::IDENTITY][10] ^= 1;
    LMCP::Stack tampered(air.platforms[1]);
    TEST_ASSERT_TRUE(tampered.begin() == LMCP::BeginResult::InvalidCredentials);

    // A provisioned board that lost its sequence must not restart it at 0. See §6.3.
    air.platforms[2].flash.erase(LMCP::storage::SEQUENCE);
    LMCP::Stack noSequence(air.platforms[2]);
    TEST_ASSERT_TRUE(noSequence.begin() == LMCP::BeginResult::StorageFailed);
    air.platforms[2].flash[LMCP::storage::SEQUENCE].assign(4, 0);
    LMCP::Stack ready(air.platforms[2]);
    TEST_ASSERT_TRUE(ready.begin() == LMCP::BeginResult::Ok);
    TEST_ASSERT_TRUE(ready.begin() == LMCP::BeginResult::AlreadyStarted);
    TEST_ASSERT_EQUAL_UINT16(3, ready.nodeId());
    TEST_ASSERT_EQUAL_UINT16(0x1234, ready.networkId());
}

void test_names_are_case_insensitive() {
    Air air;
    LMCP::Stack stack(air.platforms[0]);
    TEST_ASSERT_TRUE(stack.begin() == LMCP::BeginResult::Ok);
    TEST_ASSERT_EQUAL_UINT16(3, stack.idOf("ground"));
    TEST_ASSERT_EQUAL_UINT16(3, stack.idOf("Ground"));
    TEST_ASSERT_EQUAL_UINT16(2, stack.idOf("RELAY"));
    TEST_ASSERT_EQUAL_UINT16(0, stack.idOf("groundx"));
    TEST_ASSERT_EQUAL_UINT16(0, stack.idOf("groun"));
    TEST_ASSERT_EQUAL_STRING("drone", stack.nameOf(1));
    TEST_ASSERT_NULL(stack.nameOf(9));
}

void test_send_finds_route_and_authenticates_through_relay() {
    Mesh mesh;
    mesh.begin();
    const std::uint8_t reading[] = {0xa1, 40, 87};
    // No route and no session yet: the Stack does both, then sends.
    TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
    mesh.run(20000);
    TEST_ASSERT_TRUE(mesh.drone.isConnected(3));
    TEST_ASSERT_TRUE(mesh.ground.isConnected(1));
    TEST_ASSERT_EQUAL_UINT(1, mesh.count(0, LMCP::StackEventType::Connected));
    const Recorded* data = mesh.last(2, LMCP::StackEventType::Data);
    TEST_ASSERT_NOT_NULL(data);
    TEST_ASSERT_EQUAL_UINT16(1, data->peer);
    TEST_ASSERT_EQUAL_UINT(sizeof(reading), data->data.size());
    TEST_ASSERT_EQUAL_MEMORY(reading, data->data.data(), sizeof(reading));
    // The relay forwards but cannot read it.
    TEST_ASSERT_EQUAL_UINT(0, mesh.count(1, LMCP::StackEventType::Data));
    TEST_ASSERT_EQUAL_UINT(0, mesh.count(0, LMCP::StackEventType::SendFailed));
    TEST_ASSERT_EQUAL_UINT(0, mesh.drone.queuedPackets());

    // With the session in place, the reply goes out at once, unreliable this time.
    const std::uint8_t command[] = {0x10};
    TEST_ASSERT_TRUE(mesh.ground.send(1, command, sizeof(command), false));
    mesh.run(3000);
    data = mesh.last(0, LMCP::StackEventType::Data);
    TEST_ASSERT_NOT_NULL(data);
    TEST_ASSERT_EQUAL_UINT16(3, data->peer);
    TEST_ASSERT_EQUAL_HEX8(0x10, data->data[0]);
}

LMCP::ResponseStatus answerBattery(void*, std::uint16_t, const std::uint8_t*, std::size_t,
                                   std::uint8_t* reply, std::size_t, std::size_t& size) {
    reply[0] = 0x0f;
    reply[1] = 0xa0;
    size = 2;
    return LMCP::ResponseStatus::Ok;
}

bool publishAltitude(void* context, std::uint16_t, std::uint8_t* update, std::size_t, std::size_t& size) {
    auto& altitude = *static_cast<std::uint8_t*>(context);
    update[0] = altitude++;
    size = 1;
    return true;
}

// The drone and ground cannot hear each other, so neither can tell the other
// is transmitting. Their messages collide at the relay; random hop waits keep
// the retries from colliding again every time.
void test_simultaneous_messages_through_the_relay_get_through() {
    Mesh mesh;
    mesh.begin();
    const std::uint8_t first[] = {0x01};
    TEST_ASSERT_TRUE(mesh.drone.send(3, first, sizeof(first)));
    mesh.run(20000);
    TEST_ASSERT_TRUE(mesh.drone.isConnected(3));
    mesh.air.collisions = true;
    for (unsigned round = 0; round < 5; ++round) {
        const std::uint8_t up[] = {0x20, static_cast<std::uint8_t>(round)};
        const std::uint8_t down[] = {0x30, static_cast<std::uint8_t>(round)};
        TEST_ASSERT_TRUE(mesh.drone.send(3, up, sizeof(up)));
        TEST_ASSERT_TRUE(mesh.ground.send(1, down, sizeof(down)));
        mesh.run(10000);
        const Recorded* atGround = mesh.last(2, LMCP::StackEventType::Data);
        const Recorded* atDrone = mesh.last(0, LMCP::StackEventType::Data);
        TEST_ASSERT_NOT_NULL(atGround);
        TEST_ASSERT_NOT_NULL(atDrone);
        TEST_ASSERT_EQUAL_HEX8(round, atGround->data[1]);
        TEST_ASSERT_EQUAL_HEX8(round, atDrone->data[1]);
    }
    TEST_ASSERT_EQUAL_UINT(0, mesh.count(0, LMCP::StackEventType::SendFailed));
    TEST_ASSERT_EQUAL_UINT(0, mesh.count(2, LMCP::StackEventType::SendFailed));
}

// Both ends start authenticating at once and the ground station's AUTHA is
// lost. The ground station has the higher ID, so it ignores the drone's
// AUTHA, and the drone never hears it should give way. Both must not time out
// together and start over in step, again and again. See §4.2.
void test_lost_authentication_start_when_both_start_at_once() {
    Mesh mesh;
    mesh.begin();
    mesh.air.dropType = static_cast<std::uint8_t>(LMCP::MessageType::AUTHA);
    mesh.air.dropCount = 1;
    const std::uint8_t up[] = {0x21};
    const std::uint8_t down[] = {0x31};
    TEST_ASSERT_TRUE(mesh.drone.send(3, up, sizeof(up)));
    TEST_ASSERT_TRUE(mesh.ground.send(1, down, sizeof(down)));
    mesh.run(30000);
    TEST_ASSERT_EQUAL_UINT(0, mesh.air.dropCount);
    TEST_ASSERT_EQUAL_UINT(0, mesh.count(0, LMCP::StackEventType::SendFailed));
    TEST_ASSERT_EQUAL_UINT(0, mesh.count(2, LMCP::StackEventType::SendFailed));
    const Recorded* atGround = mesh.last(2, LMCP::StackEventType::Data);
    const Recorded* atDrone = mesh.last(0, LMCP::StackEventType::Data);
    TEST_ASSERT_NOT_NULL(atGround);
    TEST_ASSERT_NOT_NULL(atDrone);
    TEST_ASSERT_EQUAL_HEX8(0x21, atGround->data[0]);
    TEST_ASSERT_EQUAL_HEX8(0x31, atDrone->data[0]);
    TEST_ASSERT_EQUAL_UINT(1, mesh.drone.monitor()->counters().routeDiscoveries);
}

// As above, and the first AUTHO is lost too. The drone has given way and
// answered the ground station's attempt: it must keep waiting for the
// repeated AUTHO, not drop the answer when its own attempt's time runs out.
void test_node_that_gives_way_finishes_the_other_handshake() {
    Mesh mesh;
    mesh.begin();
    mesh.air.dropOnce = {static_cast<std::uint8_t>(LMCP::MessageType::AUTHA),
                         static_cast<std::uint8_t>(LMCP::MessageType::AUTHO)};
    const std::uint8_t up[] = {0x21};
    const std::uint8_t down[] = {0x31};
    TEST_ASSERT_TRUE(mesh.drone.send(3, up, sizeof(up)));
    TEST_ASSERT_TRUE(mesh.ground.send(1, down, sizeof(down)));
    mesh.run(30000);
    TEST_ASSERT_EQUAL_UINT(0, mesh.air.dropOnce.size());
    TEST_ASSERT_EQUAL_UINT(0, mesh.count(0, LMCP::StackEventType::SendFailed));
    TEST_ASSERT_EQUAL_UINT(0, mesh.count(2, LMCP::StackEventType::SendFailed));
    const Recorded* atGround = mesh.last(2, LMCP::StackEventType::Data);
    const Recorded* atDrone = mesh.last(0, LMCP::StackEventType::Data);
    TEST_ASSERT_NOT_NULL(atGround);
    TEST_ASSERT_NOT_NULL(atDrone);
    TEST_ASSERT_EQUAL_HEX8(0x21, atGround->data[0]);
    TEST_ASSERT_EQUAL_HEX8(0x31, atDrone->data[0]);
    TEST_ASSERT_EQUAL_UINT(1, mesh.drone.monitor()->counters().routeDiscoveries);
}

std::size_t updatesAt(const Mesh& mesh, unsigned node) {
    std::size_t updates = 0;
    for (const Recorded& event : mesh.events[node])
        updates += event.type == LMCP::StackEventType::Message &&
                   event.messageType == LMCP::MessageEventType::Update;
    return updates;
}

// The publisher loses its route to the subscriber, for example because a hop
// failed. It finds the route again when the next update is due, instead of
// skipping updates until the subscriber renews half a lease later.
void test_publisher_that_loses_its_route_reconnects() {
    Mesh mesh;
    mesh.begin();
    std::uint8_t altitude = 40;
    TEST_ASSERT_TRUE(mesh.drone.offer("telemetry", nullptr, publishAltitude, &altitude));
    TEST_ASSERT_TRUE(mesh.ground.subscribe(1, "telemetry", 2000, 300000));
    mesh.run(20000);
    const std::size_t before = updatesAt(mesh, 2);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(5, before);
    TEST_ASSERT_TRUE(mesh.drone.node()->routes().remove(3, LMCP::RouteType::Dynamic));
    mesh.run(20000);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(before + 6, updatesAt(mesh, 2));
}

void test_request_and_subscription_by_name() {
    Mesh mesh;
    mesh.begin();
    std::uint8_t altitude = 40;
    TEST_ASSERT_TRUE(mesh.drone.offer("battery", answerBattery, nullptr, nullptr));
    TEST_ASSERT_TRUE(mesh.drone.offer("telemetry", nullptr, publishAltitude, &altitude));
    const std::uint16_t drone = mesh.ground.idOf("Drone");
    TEST_ASSERT_TRUE(mesh.ground.request(drone, "Battery"));
    TEST_ASSERT_TRUE(mesh.ground.subscribe(drone, "telemetry", 2000, 10000));
    mesh.run(30000);

    const Recorded* response = mesh.lastMessage(2, LMCP::MessageEventType::Response);
    TEST_ASSERT_NOT_NULL(response);
    TEST_ASSERT_TRUE(response->status == LMCP::ResponseStatus::Ok);
    TEST_ASSERT_EQUAL_UINT(2, response->data.size());
    TEST_ASSERT_EQUAL_HEX8(0x0f, response->data[0]);
    TEST_ASSERT_NOT_NULL(mesh.lastMessage(2, LMCP::MessageEventType::SubscriptionStarted));
    std::size_t updates = 0;
    for (const Recorded& event : mesh.events[2])
        updates += event.type == LMCP::StackEventType::Message &&
                   event.messageType == LMCP::MessageEventType::Update;
    // About one every 2 s once subscribed; renewals keep it going past the 10 s lease.
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(8, updates);
    TEST_ASSERT_NULL(mesh.lastMessage(2, LMCP::MessageEventType::SubscriptionEnded));

    TEST_ASSERT_TRUE(mesh.ground.unsubscribe(drone, "TELEMETRY"));
    mesh.run(3000);
    const std::size_t after = mesh.events[2].size();
    mesh.run(6000);
    TEST_ASSERT_EQUAL_UINT(after, mesh.events[2].size());
}

void test_bench_mode_still_routes_through_relay() {
    Mesh mesh;
    mesh.air.allInOneRoom();
    mesh.begin();
    TEST_ASSERT_TRUE(mesh.drone.ignore(mesh.drone.idOf("ground")));
    TEST_ASSERT_TRUE(mesh.ground.ignore(mesh.ground.idOf("drone")));
    const std::uint8_t reading[] = {7};
    TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
    mesh.run(20000);
    TEST_ASSERT_NOT_NULL(mesh.last(2, LMCP::StackEventType::Data));
    const LMCP::RouteEntry* route = mesh.drone.node()->routes().select(3);
    TEST_ASSERT_NOT_NULL(route);
    TEST_ASSERT_EQUAL_UINT16(2, route->nextHopId);
    TEST_ASSERT_EQUAL_UINT8(2, route->hopCount);
}

// A packet the radio keeps refusing is dropped after a few tries, so the
// packets behind it are not held up for ever.
void test_packet_the_radio_refuses_does_not_block_the_queue() {
    Mesh mesh;
    mesh.begin();
    mesh.air.platforms[0].refuseType = static_cast<std::uint8_t>(LMCP::MessageType::RREQ);
    const std::uint8_t reading[] = {0xa1};
    TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
    mesh.run(1000);
    const unsigned refused = mesh.air.platforms[0].refused;
    TEST_ASSERT_TRUE(refused > 0);
    TEST_ASSERT_TRUE(refused <= 5);
    // The radio works again: the next message gets through.
    mesh.air.platforms[0].refuseType = 0;
    TEST_ASSERT_TRUE(mesh.drone.ping(2));
    mesh.run(10000);
    TEST_ASSERT_TRUE(mesh.drone.isConnected(2));
}

void test_lost_authentication_reply_does_not_block_the_responder() {
    Mesh mesh;
    mesh.begin();
    // The first AUTHREP from ground is lost. Ground waits for an AUTHO that
    // never comes; the drone's next AUTHA must still get an answer.
    mesh.air.dropType = static_cast<std::uint8_t>(LMCP::MessageType::AUTHREP);
    mesh.air.dropCount = 1;
    const std::uint8_t reading[] = {0xa1};
    TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
    mesh.run(30000);
    TEST_ASSERT_EQUAL_UINT(0, mesh.air.dropCount);
    TEST_ASSERT_TRUE(mesh.drone.isConnected(3));
    TEST_ASSERT_TRUE(mesh.ground.isConnected(1));
    TEST_ASSERT_NOT_NULL(mesh.last(2, LMCP::StackEventType::Data));
    TEST_ASSERT_EQUAL_UINT(0, mesh.count(0, LMCP::StackEventType::SendFailed));
}

void test_unanswered_response_does_not_block_other_peers() {
    Mesh mesh;
    mesh.begin();
    // The relay answers the drone, but the drone is switched off before the AUTHO.
    mesh.air.dropType = static_cast<std::uint8_t>(LMCP::MessageType::AUTHREP);
    mesh.air.dropCount = 3;
    TEST_ASSERT_TRUE(mesh.drone.ping(2));
    mesh.run(200);
    while (mesh.air.dropCount == 3) mesh.run(5);
    mesh.air.switchedOff[0] = true;
    mesh.air.dropCount = 0;
    // While the relay waits for the drone's AUTHO it answers no one else, but
    // once its wait ends it authenticates with ground.
    TEST_ASSERT_TRUE(mesh.ground.ping(2));
    mesh.run(30000);
    if (!mesh.ground.isConnected(2)) {
        TEST_ASSERT_TRUE(mesh.ground.ping(2));
        mesh.run(30000);
    }
    TEST_ASSERT_TRUE(mesh.ground.isConnected(2));
}

void test_unreachable_peer_reports_failure() {
    Mesh mesh;
    mesh.air.switchedOff[1] = true;
    mesh.begin();
    const std::uint8_t reading[] = {1};
    TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
    mesh.run(30000);
    const Recorded* failed = mesh.last(0, LMCP::StackEventType::SendFailed);
    TEST_ASSERT_NOT_NULL(failed);
    TEST_ASSERT_EQUAL_UINT16(3, failed->peer);
    TEST_ASSERT_TRUE(failed->error == LMCP::SendError::NoRoute);
    TEST_ASSERT_FALSE(mesh.drone.isConnected(3));
}

void test_relay_lost_after_connecting_reports_failure() {
    Mesh mesh;
    mesh.begin();
    const std::uint8_t reading[] = {1};
    TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
    mesh.run(20000);
    TEST_ASSERT_TRUE(mesh.drone.isConnected(3));
    mesh.air.switchedOff[1] = true;
    TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
    mesh.run(10000);
    const Recorded* failed = mesh.last(0, LMCP::StackEventType::SendFailed);
    TEST_ASSERT_NOT_NULL(failed);
    TEST_ASSERT_EQUAL_UINT16(3, failed->peer);
    // The failed dynamic route is removed. See §6.4.
    TEST_ASSERT_NULL(mesh.drone.node()->routes().select(3));
}

// Every attempt of the drone's DATA is lost, but the drone hears the relay
// meanwhile: a collision, so the route stays. A second failure in a row
// removes it. See §6.4.
void loseDataWhileRelayIsHeard(Mesh& mesh, std::uint8_t value) {
    mesh.air.dropType = static_cast<std::uint8_t>(LMCP::MessageType::DATA);
    mesh.air.dropCount = 3;
    const std::size_t failures = mesh.count(0, LMCP::StackEventType::SendFailed);
    const std::uint8_t reading[] = {value};
    TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
    mesh.run(100);
    const std::vector<std::uint8_t> relayPacket = mesh.air.lastSent[1];
    TEST_ASSERT_FALSE(relayPacket.empty());
    mesh.drone.receive(relayPacket.data(), relayPacket.size(), -80, 36);
    mesh.run(10000);
    TEST_ASSERT_EQUAL_UINT(0, mesh.air.dropCount);
    TEST_ASSERT_EQUAL_UINT(failures + 1, mesh.count(0, LMCP::StackEventType::SendFailed));
}

void test_hop_lost_to_a_collision_keeps_the_route() {
    Mesh mesh;
    mesh.begin();
    const std::uint8_t first[] = {1};
    TEST_ASSERT_TRUE(mesh.drone.send(3, first, sizeof(first)));
    mesh.run(20000);
    TEST_ASSERT_EQUAL_UINT(1, mesh.count(2, LMCP::StackEventType::Data));
    loseDataWhileRelayIsHeard(mesh, 2);
    TEST_ASSERT_NOT_NULL(mesh.drone.node()->routes().select(3));
    // The kept route still works, and its success resets the count.
    const std::uint8_t third[] = {3};
    TEST_ASSERT_TRUE(mesh.drone.send(3, third, sizeof(third)));
    mesh.run(5000);
    TEST_ASSERT_EQUAL_UINT(2, mesh.count(2, LMCP::StackEventType::Data));
    TEST_ASSERT_EQUAL_HEX8(3, mesh.last(2, LMCP::StackEventType::Data)->data[0]);
    loseDataWhileRelayIsHeard(mesh, 4);
    TEST_ASSERT_NOT_NULL(mesh.drone.node()->routes().select(3));
}

void test_second_hop_failure_in_a_row_removes_the_route() {
    Mesh mesh;
    mesh.begin();
    const std::uint8_t first[] = {1};
    TEST_ASSERT_TRUE(mesh.drone.send(3, first, sizeof(first)));
    mesh.run(20000);
    loseDataWhileRelayIsHeard(mesh, 2);
    TEST_ASSERT_NOT_NULL(mesh.drone.node()->routes().select(3));
    loseDataWhileRelayIsHeard(mesh, 3);
    TEST_ASSERT_NULL(mesh.drone.node()->routes().select(3));
}

void test_restart_keeps_sequence_and_known_identities() {
    Air air;
    std::uint32_t sequenceBefore = 0;
    {
        Mesh mesh;
        mesh.begin();
        const std::uint8_t reading[] = {1};
        TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
        mesh.run(20000);
        TEST_ASSERT_TRUE(mesh.drone.isConnected(3));
        sequenceBefore = mesh.drone.node()->destinationSequence();
        TEST_ASSERT_GREATER_THAN_UINT32(0, sequenceBefore);
        air.platforms[0].flash = mesh.air.platforms[0].flash;
    }
    // The stored sequence and the ground station's known version survive.
    const auto& stored = air.platforms[0].flash[LMCP::storage::SEQUENCE];
    TEST_ASSERT_EQUAL_UINT32(sequenceBefore, LMCP::detail::readUint32(stored.data()));
    TEST_ASSERT_EQUAL_UINT(5, air.platforms[0].flash[LMCP::storage::KNOWN].size());
    LMCP::Stack restarted(air.platforms[0], fastSettings());
    TEST_ASSERT_TRUE(restarted.begin() == LMCP::BeginResult::Ok);
    TEST_ASSERT_EQUAL_UINT32(sequenceBefore, restarted.node()->destinationSequence());
    // No session survives a restart.
    TEST_ASSERT_FALSE(restarted.isConnected(3));
}

void test_saved_packet_position_lets_a_restarted_node_send_at_once() {
    Air air;
    LMCP::Stack first(air.platforms[0], fastSettings());
    TEST_ASSERT_TRUE(first.begin() == LMCP::BeginResult::Ok);
    const std::uint8_t reading[] = {1};
    // At once after starting: the first ID block is saved, then the RREQ goes out.
    TEST_ASSERT_TRUE(first.send(3, reading, sizeof(reading)));
    first.poll();
    TEST_ASSERT_EQUAL_UINT(1, air.transmissions);
    const auto& saved = air.platforms[0].flash[LMCP::storage::PACKET_POSITION];
    TEST_ASSERT_EQUAL_HEX16(LMCP::PACKET_ID_BLOCK, LMCP::detail::readUint16(saved.data()));
    const std::uint16_t firstId = LMCP::detail::readUint16(air.flying.back().bytes.data() + 13);
    TEST_ASSERT_EQUAL_HEX16(0, firstId);
    air.flying.clear();  // the first packet's airtime has ended

    // After a restart, sending starts at once and after every reserved ID.
    LMCP::Stack restarted(air.platforms[0], fastSettings());
    TEST_ASSERT_TRUE(restarted.begin() == LMCP::BeginResult::Ok);
    TEST_ASSERT_TRUE(restarted.send(3, reading, sizeof(reading)));
    restarted.poll();
    TEST_ASSERT_EQUAL_UINT(2, air.transmissions);
    const std::uint16_t nextId = LMCP::detail::readUint16(air.flying.back().bytes.data() + 13);
    TEST_ASSERT_EQUAL_HEX16(LMCP::PACKET_ID_BLOCK, nextId);
    TEST_ASSERT_EQUAL_HEX16(2 * LMCP::PACKET_ID_BLOCK, LMCP::detail::readUint16(saved.data()));
}

void test_without_saved_position_node_waits_after_restart() {
    Air air;
    air.platforms[0].flash.erase(LMCP::storage::PACKET_POSITION);
    LMCP::Stack stack(air.platforms[0], fastSettings());
    TEST_ASSERT_TRUE(stack.begin() == LMCP::BeginResult::Ok);
    const std::uint8_t reading[] = {1};
    TEST_ASSERT_TRUE(stack.send(3, reading, sizeof(reading)));
    // The reuse wait is the duplicate retention time, 2000 ms here. See §3.1.
    for (air.clock = 0; air.clock < 1990; air.clock += 10) stack.poll();
    TEST_ASSERT_EQUAL_UINT(0, air.transmissions);
    for (; air.clock < 2100; air.clock += 10) stack.poll();
    TEST_ASSERT_EQUAL_UINT(1, air.transmissions);
}

void test_failed_packet_position_save_sends_nothing() {
    Air air;
    LMCP::Stack stack(air.platforms[0], fastSettings());
    TEST_ASSERT_TRUE(stack.begin() == LMCP::BeginResult::Ok);
    std::vector<Recorded> events;
    stack.onEvent(record, &events);
    air.platforms[0].failSaves = true;
    const std::uint8_t reading[] = {1};
    TEST_ASSERT_TRUE(stack.send(3, reading, sizeof(reading)));
    stack.poll();
    TEST_ASSERT_EQUAL_UINT(0, air.transmissions);
    TEST_ASSERT_EQUAL_UINT(1, events.size());
    TEST_ASSERT_TRUE(events[0].type == LMCP::StackEventType::SendFailed);
    TEST_ASSERT_TRUE(events[0].error == LMCP::SendError::StorageFailed);
}

void test_failed_sequence_save_sends_no_route_request() {
    Mesh mesh;
    mesh.begin();
    mesh.air.platforms[0].failKey = LMCP::storage::SEQUENCE;
    const std::uint8_t reading[] = {1};
    TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
    const unsigned before = mesh.air.transmissions;
    mesh.run(1000);
    TEST_ASSERT_EQUAL_UINT(before, mesh.air.transmissions);
    const Recorded* failed = mesh.last(0, LMCP::StackEventType::SendFailed);
    TEST_ASSERT_NOT_NULL(failed);
    TEST_ASSERT_TRUE(failed->error == LMCP::SendError::StorageFailed);
}

// What lmcp roles does: the root signs a newer record, and any node broadcasts it.
std::vector<std::uint8_t> signedRecord(const Air& air, unsigned index, std::uint8_t roles,
                                       std::uint16_t version, const std::uint8_t* rootPrivate) {
    LMCP::IdentityRecord record{};
    const auto& stored = air.platforms[index].flash.at(LMCP::storage::IDENTITY);
    LMCP::readIdentityRecord(stored.data(), stored.size(), record);
    record.roles = roles;
    record.recordVersion = version;
    std::uint8_t bytes[LMCP::IDENTITY_RECORD_SIZE]{};
    LMCP::writeIdentityRecord(record, bytes, sizeof(bytes));
    crypto_ed25519_sign(record.rootSignature, rootPrivate, bytes,
                        LMCP::IDENTITY_RECORD_SIZE - LMCP::ROOT_SIGNATURE_SIZE);
    LMCP::writeIdentityRecord(record, bytes, sizeof(bytes));
    return std::vector<std::uint8_t>(bytes, bytes + sizeof(bytes));
}

void test_broadcast_identity_reaches_the_node_through_a_relay() {
    Mesh mesh;
    mesh.begin();
    // The ground station broadcasts new roles for the drone, which only the relay hears.
    const auto update = signedRecord(mesh.air, 0, LMCP::ROLE_RELAY | LMCP::ROLE_ENDPOINT, 2, mesh.air.rootPrivate);
    TEST_ASSERT_TRUE(mesh.ground.broadcastIdentity(update.data(), update.size()));
    mesh.run(3000);
    // The drone keeps its new record, and the relay remembers the new version.
    TEST_ASSERT_TRUE(mesh.air.platforms[0].flash[LMCP::storage::IDENTITY] == update);
    const auto& known = mesh.air.platforms[1].flash[LMCP::storage::KNOWN];
    const std::uint8_t entry[] = {0x00, 0x01, 0x00, 0x02, LMCP::ROLE_RELAY | LMCP::ROLE_ENDPOINT};
    bool found = false;
    for (std::size_t at = 0; at + 5 <= known.size(); at += 5) found |= std::memcmp(known.data() + at, entry, 5) == 0;
    TEST_ASSERT_TRUE(found);

    // The same record may be sent again. An older one, a record not signed by
    // the root, or a wrong size is refused.
    TEST_ASSERT_TRUE(mesh.ground.broadcastIdentity(update.data(), update.size()));
    const auto older = signedRecord(mesh.air, 0, LMCP::ROLE_ENDPOINT, 1, mesh.air.rootPrivate);
    TEST_ASSERT_FALSE(mesh.ground.broadcastIdentity(older.data(), older.size()));
    std::uint8_t otherRoot[64]{}, otherPublic[32]{}, seed[32]{9};
    crypto_ed25519_key_pair(otherRoot, otherPublic, seed);
    const auto forged = signedRecord(mesh.air, 0, LMCP::ROLE_ENDPOINT, 3, otherRoot);
    TEST_ASSERT_FALSE(mesh.ground.broadcastIdentity(forged.data(), forged.size()));
    TEST_ASSERT_FALSE(mesh.ground.broadcastIdentity(update.data(), update.size() - 1));
}

void test_identity_update_ends_sessions_on_both_sides() {
    Mesh mesh;
    mesh.begin();
    const std::uint8_t reading[] = {7};
    TEST_ASSERT_TRUE(mesh.ground.send(1, reading, sizeof(reading)));
    mesh.run(10000);
    TEST_ASSERT_TRUE(mesh.ground.isConnected(1));
    TEST_ASSERT_TRUE(mesh.drone.isConnected(3));

    // The drone's roles change. Its sessions were authenticated with the old
    // record, so they end on the drone and on the node that accepted the update.
    const auto update = signedRecord(mesh.air, 0, LMCP::ROLE_RELAY | LMCP::ROLE_ENDPOINT, 2, mesh.air.rootPrivate);
    TEST_ASSERT_TRUE(mesh.ground.broadcastIdentity(update.data(), update.size()));
    mesh.run(3000);
    TEST_ASSERT_FALSE(mesh.ground.isConnected(1));
    TEST_ASSERT_FALSE(mesh.drone.isConnected(3));

    // Both authenticate again with the new record and communicate as before.
    const std::size_t before = mesh.count(0, LMCP::StackEventType::Data);
    TEST_ASSERT_TRUE(mesh.ground.send(1, reading, sizeof(reading)));
    mesh.run(10000);
    TEST_ASSERT_EQUAL_UINT(before + 1, mesh.count(0, LMCP::StackEventType::Data));
    TEST_ASSERT_TRUE(mesh.ground.isConnected(1));

    // The same record again changes nothing.
    TEST_ASSERT_TRUE(mesh.ground.broadcastIdentity(update.data(), update.size()));
    mesh.run(3000);
    TEST_ASSERT_TRUE(mesh.ground.isConnected(1));
    TEST_ASSERT_TRUE(mesh.drone.isConnected(3));
}

const LMCP::NeighbourStats* neighbour(const LMCP::NeighbourStats* list, std::size_t count, std::uint16_t id) {
    for (std::size_t i = 0; i < count; ++i)
        if (list[i].active && list[i].nodeId == id) return &list[i];
    return nullptr;
}

void test_health_reports_reach_an_administrator() {
    Mesh mesh;
    mesh.begin();
    TEST_ASSERT_TRUE(mesh.ground.subscribe(1, LMCP::HEALTH_TOPIC, 10000, 60000));
    mesh.run(35000);
    const Recorded* update = mesh.lastMessage(2, LMCP::MessageEventType::Update);
    TEST_ASSERT_NOT_NULL(update);
    LMCP::HealthReport report{};
    TEST_ASSERT_TRUE(LMCP::readHealthReport(update->data.data(), update->data.size(), report));
    TEST_ASSERT_EQUAL_UINT8(1, report.version);
    TEST_ASSERT_TRUE(report.uptime >= 20 && report.uptime <= 35);
    TEST_ASSERT_TRUE(report.counters.packetsSent > 0);
    TEST_ASSERT_TRUE(report.counters.airtime > 0);

    // The drone reaches the ground station in two hops through the relay.
    bool route = false;
    for (std::uint8_t i = 0; i < report.routeCount; ++i)
        route |= report.routes[i].destinationId == 3 && report.routes[i].nextHopId == 2 &&
                 report.routes[i].hopCount == 2;
    TEST_ASSERT_TRUE(route);

    // It hears only the relay, with the signal the simulated radio measured.
    TEST_ASSERT_EQUAL_UINT8(1, report.neighbourCount);
    const LMCP::NeighbourStats& relay = report.neighbours[0];
    TEST_ASSERT_EQUAL_UINT16(2, relay.nodeId);
    TEST_ASSERT_TRUE(relay.packetsHeard > 0);
    TEST_ASSERT_EQUAL_INT32(-82 * static_cast<std::int32_t>(relay.packetsHeard), relay.rssiTotal);
    TEST_ASSERT_EQUAL_INT32(34 * static_cast<std::int32_t>(relay.packetsHeard), relay.snrTotal);
    TEST_ASSERT_TRUE(relay.lastHeard <= 10);
    TEST_ASSERT_TRUE(relay.hopSends > 0);
    TEST_ASSERT_TRUE(relay.hopTransmissions >= relay.hopSends);
    TEST_ASSERT_EQUAL_UINT32(0, relay.hopFailures);
    TEST_ASSERT_EQUAL_UINT32(0, report.counters.securityDrops);

    // A report fits one PUBLISH: the fixed part, one route, one neighbour.
    TEST_ASSERT_TRUE(update->data.size() <= LMCP::MAX_MESSAGE_CONTENT_SIZE);
}

void test_health_is_only_for_administrators() {
    Mesh mesh;
    mesh.begin();
    // The relay is not an administrator, so the drone refuses it.
    TEST_ASSERT_TRUE(mesh.relay.subscribe(1, LMCP::HEALTH_TOPIC, 10000, 60000));
    mesh.run(20000);
    const Recorded* refused = mesh.lastMessage(1, LMCP::MessageEventType::SubscriptionRefused);
    TEST_ASSERT_NOT_NULL(refused);
    TEST_ASSERT_TRUE(refused->status == LMCP::ResponseStatus::Refused);
    TEST_ASSERT_EQUAL_UINT(0, mesh.updates(1));

    // Applications cannot offer the reserved topic, in any case.
    TEST_ASSERT_FALSE(mesh.drone.offer("lmcp.health", nullptr, publishAltitude, nullptr));
    TEST_ASSERT_FALSE(mesh.drone.offer("LMCP.Health", nullptr, publishAltitude, nullptr));
}

void test_monitoring_measures_overheard_links_and_failures() {
    Mesh mesh;
    mesh.air.allInOneRoom();
    mesh.begin();
    const std::uint8_t reading[] = {1};
    TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
    mesh.run(10000);
    // The drone talks to the ground station directly; the relay still hears
    // both, so the unused links are measured too.
    const LMCP::Monitor* relay = mesh.relay.monitor();
    TEST_ASSERT_NOT_NULL(relay);
    const LMCP::NeighbourStats* drone = neighbour(relay->neighbours(), relay->capacity(), 1);
    const LMCP::NeighbourStats* ground = neighbour(relay->neighbours(), relay->capacity(), 3);
    TEST_ASSERT_NOT_NULL(drone);
    TEST_ASSERT_NOT_NULL(ground);
    TEST_ASSERT_TRUE(drone->packetsHeard > 0);
    TEST_ASSERT_EQUAL_INT32(-80 * static_cast<std::int32_t>(drone->packetsHeard), drone->rssiTotal);
    TEST_ASSERT_EQUAL_UINT32(0, drone->hopSends);  // the relay never sent to it
    TEST_ASSERT_TRUE(mesh.drone.monitor()->counters().routeDiscoveries >= 1);

    // The ground station switches off: the drone's hops to it fail.
    mesh.air.switchedOff[2] = true;
    TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
    mesh.run(20000);
    const LMCP::Monitor* own = mesh.drone.monitor();
    const LMCP::NeighbourStats* lost = neighbour(own->neighbours(), own->capacity(), 3);
    TEST_ASSERT_NOT_NULL(lost);
    TEST_ASSERT_TRUE(lost->hopFailures >= 1);
    TEST_ASSERT_TRUE(lost->hopTransmissions > lost->hopSends);
    TEST_ASSERT_TRUE(own->counters().packetsSent > 0);
}

// An application on a node's USB port, seen through AppLink.
struct App {
    std::vector<std::string> lines;
    std::vector<Recorded>* events = nullptr;
    LMCP::AppLink* link = nullptr;

    static void write(void* context, const char* line, std::size_t length) {
        static_cast<App*>(context)->lines.emplace_back(line, length);
    }
    static void event(void* context, const LMCP::StackEvent& event) {
        App& app = *static_cast<App*>(context);
        record(app.events, event);
        app.link->event(event);
    }
    const std::string* find(const std::string& start) const {
        for (auto it = lines.rbegin(); it != lines.rend(); ++it)
            if (it->compare(0, start.size(), start) == 0) return &*it;
        return nullptr;
    }
};

std::vector<std::uint8_t> hexData(const std::string& line) {
    std::vector<std::uint8_t> bytes;
    const std::size_t at = line.find(" data=");
    if (at == std::string::npos) return bytes;
    for (std::size_t i = at + 6; i + 1 < line.size() && line[i] != ' '; i += 2)
        bytes.push_back(static_cast<std::uint8_t>(std::stoul(line.substr(i, 2), nullptr, 16)));
    return bytes;
}

void test_app_link_reports_health_and_carries_data() {
    Mesh mesh;
    mesh.begin();
    App groundApp, droneApp;
    LMCP::AppLink groundLink(mesh.ground, App::write, &groundApp);
    LMCP::AppLink droneLink(mesh.drone, App::write, &droneApp);
    groundApp.events = &mesh.events[2];
    groundApp.link = &groundLink;
    droneApp.events = &mesh.events[0];
    droneApp.link = &droneLink;
    mesh.ground.onEvent(App::event, &groundApp);
    mesh.drone.onEvent(App::event, &droneApp);

    // Lines that are not for the application are left to provisioning.
    TEST_ASSERT_FALSE(groundLink.handle("LMCP INFO"));
    TEST_ASSERT_FALSE(groundLink.handle("hello"));
    // Nothing is reported before the application attaches.
    TEST_ASSERT_TRUE(groundLink.handle("LMCP ATTACH"));
    TEST_ASSERT_EQUAL_STRING("LMCP ATTACHED v1 node=3 net=1234", groundApp.lines.back().c_str());
    TEST_ASSERT_TRUE(droneLink.handle("LMCP ATTACH"));
    TEST_ASSERT_TRUE(groundLink.handle("LMCP NAMES?"));
    const std::size_t n = groundApp.lines.size();
    TEST_ASSERT_EQUAL_STRING("LMCP NAME id=1 name=drone", groundApp.lines[n - 4].c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP NAME id=3 name=ground", groundApp.lines[n - 2].c_str());
    TEST_ASSERT_EQUAL_STRING("LMCP OK", groundApp.lines[n - 1].c_str());

    // The node's own report, straight away.
    TEST_ASSERT_TRUE(groundLink.handle("LMCP HEALTH"));
    LMCP::HealthReport report{};
    std::vector<std::uint8_t> own = hexData(groundApp.lines.back());
    TEST_ASSERT_EQUAL_STRING_LEN("LMCP HEALTH node=3 data=", groundApp.lines.back().c_str(), 24);
    TEST_ASSERT_TRUE(LMCP::readHealthReport(own.data(), own.size(), report));

    // The drone's reports through the mesh.
    TEST_ASSERT_TRUE(groundLink.handle("LMCP SUBSCRIBE to=1 topic=lmcp.health every=10000"));
    TEST_ASSERT_EQUAL_STRING("LMCP OK", groundApp.lines.back().c_str());
    mesh.run(25000);
    TEST_ASSERT_NOT_NULL(groundApp.find("LMCP CONNECTED peer=1"));
    const std::string* started = groundApp.find("LMCP SUBSCRIBED from=1 topic=1558 every=10000");
    TEST_ASSERT_NOT_NULL(started);
    const std::string* publish = groundApp.find("LMCP PUBLISH from=1 topic=1558 seq=");
    TEST_ASSERT_NOT_NULL(publish);
    std::vector<std::uint8_t> drone = hexData(*publish);
    TEST_ASSERT_TRUE(LMCP::readHealthReport(drone.data(), drone.size(), report));
    TEST_ASSERT_EQUAL_UINT16(2, report.neighbours[0].nodeId);

    // A ping and a confirmed message, which the drone's application receives.
    TEST_ASSERT_TRUE(groundLink.handle("LMCP PING to=1"));
    TEST_ASSERT_EQUAL_STRING("LMCP OK", groundApp.lines.back().c_str());
    TEST_ASSERT_TRUE(groundLink.handle("LMCP SEND to=1 data=01686921"));
    TEST_ASSERT_EQUAL_STRING("LMCP OK", groundApp.lines.back().c_str());
    mesh.run(10000);
    const std::string* pong = groundApp.find("LMCP PONG from=1 result=ok ms=");
    TEST_ASSERT_NOT_NULL(pong);
    TEST_ASSERT_NOT_NULL(groundApp.find("LMCP DELIVERY to=1 result=ok"));
    TEST_ASSERT_NOT_NULL(droneApp.find("LMCP RECV from=3 data=01686921"));

    // Unsubscribing ends the reports.
    TEST_ASSERT_TRUE(groundLink.handle("LMCP UNSUBSCRIBE to=1 topic=lmcp.health"));
    TEST_ASSERT_EQUAL_STRING("LMCP OK", groundApp.lines.back().c_str());
}

void test_app_link_refuses_bad_commands() {
    Mesh mesh;
    mesh.begin();
    App app;
    LMCP::AppLink link(mesh.ground, App::write, &app);
    const char* bad[] = {
        "LMCP SEND to=1",                 // no data
        "LMCP SEND to=1 data=abc",        // odd length
        "LMCP SEND to=1 data=zz",
        "LMCP SEND to=0 data=00",
        "LMCP SEND to=65535 data=00",
        "LMCP PING",
        "LMCP PING to=x",
        "LMCP SUBSCRIBE to=1 topic=lmcp.health",
        "LMCP SUBSCRIBE to=1 topic=lmcp.health every=0",
        "LMCP SUBSCRIBE to=1 every=1000",
        "LMCP SUBSCRIBE to=1 topic=t every=1000 lease=x",
    };
    for (const char* line : bad) {
        TEST_ASSERT_TRUE_MESSAGE(link.handle(line), line);
        TEST_ASSERT_EQUAL_STRING_MESSAGE("LMCP ERROR format", app.lines.back().c_str(), line);
    }
    // Too long for one packet.
    std::string tooLong = "LMCP SEND to=1 data=" + std::string(2 * (LMCP::MAX_APPLICATION_DATA_SIZE + 1), '0');
    TEST_ASSERT_TRUE(link.handle(tooLong.c_str()));
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR format", app.lines.back().c_str());
    // One ping at a time.
    TEST_ASSERT_TRUE(link.handle("LMCP PING to=1"));
    TEST_ASSERT_TRUE(link.handle("LMCP PING to=1"));
    TEST_ASSERT_EQUAL_STRING("LMCP ERROR busy", app.lines.back().c_str());
    // Not attached: no reports.
    mesh.run(15000);
    TEST_ASSERT_NULL(app.find("LMCP PONG"));
}

void test_routes_avoid_weak_links() {
    for (int check = 0; check < 2; ++check) {
        LMCP::StackSettings settings = fastSettings();
        if (check == 1) settings.minimumRouteSnr = LMCP::ANY_ROUTE_SNR;
        Mesh mesh(settings);
        mesh.air.allInOneRoom();
        // The drone and the ground station hear each other, but only just.
        mesh.air.snr[0][2] = mesh.air.snr[2][0] = -32;  // -8 dB
        mesh.begin();
        const std::uint8_t reading[] = {3};
        TEST_ASSERT_TRUE(mesh.drone.send(3, reading, sizeof(reading)));
        mesh.run(15000);
        TEST_ASSERT_NOT_NULL(mesh.last(2, LMCP::StackEventType::Data));
        const LMCP::RouteEntry* route = mesh.drone.node()->routes().select(3);
        TEST_ASSERT_NOT_NULL(route);
        if (check == 0) {
            // The weak link is not used: two hops through the relay.
            TEST_ASSERT_EQUAL_UINT16(2, route->nextHopId);
            TEST_ASSERT_EQUAL_UINT8(2, route->hopCount);
            TEST_ASSERT_TRUE(mesh.ground.monitor()->counters().otherDrops > 0);
        } else {
            // Without the check, the fewest hops win.
            TEST_ASSERT_EQUAL_UINT16(3, route->nextHopId);
            TEST_ASSERT_EQUAL_UINT8(1, route->hopCount);
        }
    }
}

void test_confirmed_send_reports_delivery() {
    Mesh mesh;
    mesh.begin();
    const std::uint8_t reading[] = {5};
    TEST_ASSERT_TRUE(mesh.drone.sendConfirmed(3, reading, sizeof(reading)));
    TEST_ASSERT_FALSE(mesh.drone.sendConfirmed(3, reading, sizeof(reading)));  // one at a time
    mesh.run(20000);
    const Recorded* delivery = mesh.last(0, LMCP::StackEventType::Delivery);
    TEST_ASSERT_NOT_NULL(delivery);
    TEST_ASSERT_EQUAL_UINT16(3, delivery->peer);
    TEST_ASSERT_TRUE(delivery->result == LMCP::CheckResult::Ok);
    TEST_ASSERT_EQUAL_UINT(1, mesh.count(2, LMCP::StackEventType::Data));

    // The relay still confirms its hop, but the ground station is gone. By
    // the repeat the relay has dropped its route, so the drone learns that.
    mesh.air.switchedOff[2] = true;
    TEST_ASSERT_TRUE(mesh.drone.sendConfirmed(3, reading, sizeof(reading)));
    mesh.run(30000);
    TEST_ASSERT_EQUAL_UINT(2, mesh.count(0, LMCP::StackEventType::Delivery));
    const Recorded* lost = mesh.last(0, LMCP::StackEventType::Delivery);
    TEST_ASSERT_TRUE(lost->result == LMCP::CheckResult::Failed);
    TEST_ASSERT_TRUE(lost->error == LMCP::SendError::NoRoute);
}

// The data arrives but its ACK is lost. The sender sends the same packet
// again, the ground station answers the repeat with another ACK, and the
// application gets the data once. See §4.3.3 and §7.1.
void test_confirmed_send_with_a_lost_ack_is_sent_again() {
    Mesh mesh;
    mesh.begin();
    const std::uint8_t first[] = {4};
    TEST_ASSERT_TRUE(mesh.drone.sendConfirmed(3, first, sizeof(first)));
    mesh.run(20000);
    TEST_ASSERT_EQUAL_UINT(1, mesh.count(2, LMCP::StackEventType::Data));
    mesh.air.dropType = static_cast<std::uint8_t>(LMCP::MessageType::ACK);
    mesh.air.dropCount = 1;
    const std::uint8_t reading[] = {5};
    TEST_ASSERT_TRUE(mesh.drone.sendConfirmed(3, reading, sizeof(reading)));
    mesh.run(20000);
    TEST_ASSERT_EQUAL_UINT(0, mesh.air.dropCount);
    TEST_ASSERT_EQUAL_UINT(2, mesh.count(0, LMCP::StackEventType::Delivery));
    TEST_ASSERT_TRUE(mesh.last(0, LMCP::StackEventType::Delivery)->result == LMCP::CheckResult::Ok);
    TEST_ASSERT_EQUAL_UINT(2, mesh.count(2, LMCP::StackEventType::Data));
    TEST_ASSERT_EQUAL_HEX8(5, mesh.last(2, LMCP::StackEventType::Data)->data[0]);
}

void test_confirmed_send_and_ping_to_unreachable_peer_fail() {
    Mesh mesh;
    mesh.air.switchedOff[2] = true;
    mesh.begin();
    const std::uint8_t reading[] = {5};
    TEST_ASSERT_TRUE(mesh.drone.sendConfirmed(3, reading, sizeof(reading)));
    mesh.run(60000);
    const Recorded* delivery = mesh.last(0, LMCP::StackEventType::Delivery);
    TEST_ASSERT_NOT_NULL(delivery);
    TEST_ASSERT_TRUE(delivery->result == LMCP::CheckResult::Failed);
    TEST_ASSERT_TRUE(delivery->error == LMCP::SendError::NoRoute);
    TEST_ASSERT_EQUAL_UINT(0, mesh.count(0, LMCP::StackEventType::SendFailed));  // one outcome only

    TEST_ASSERT_TRUE(mesh.drone.ping(3));
    mesh.run(60000);
    const Recorded* pong = mesh.last(0, LMCP::StackEventType::Pong);
    TEST_ASSERT_NOT_NULL(pong);
    TEST_ASSERT_TRUE(pong->result == LMCP::CheckResult::Failed);
}

void test_ping_reports_round_trip() {
    Mesh mesh;
    mesh.begin();
    TEST_ASSERT_TRUE(mesh.drone.ping(3));
    TEST_ASSERT_FALSE(mesh.drone.ping(3));  // one at a time
    mesh.run(20000);
    const Recorded* pong = mesh.last(0, LMCP::StackEventType::Pong);
    TEST_ASSERT_NOT_NULL(pong);
    TEST_ASSERT_TRUE(pong->result == LMCP::CheckResult::Ok);
    // PING and PONG each cross two hops of at least 31 ms on this test radio.
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32(4 * 31, pong->roundTrip);
    TEST_ASSERT_LESS_THAN_UINT32(5000, pong->roundTrip);

    mesh.air.switchedOff[2] = true;
    TEST_ASSERT_TRUE(mesh.drone.ping(3));
    mesh.run(30000);
    TEST_ASSERT_EQUAL_UINT(2, mesh.count(0, LMCP::StackEventType::Pong));
    TEST_ASSERT_TRUE(mesh.last(0, LMCP::StackEventType::Pong)->result == LMCP::CheckResult::NoAnswer);
}

LMCP::StackSettings shortSessions() {
    LMCP::StackSettings settings = fastSettings();
    settings.sessionLifetime = 30000;
    settings.sessionRenewal = 10000;
    return settings;
}

void test_sessions_in_use_are_renewed_before_they_expire() {
    Mesh mesh(shortSessions());
    mesh.begin();
    std::uint8_t altitude = 0;
    TEST_ASSERT_TRUE(mesh.drone.offer("telemetry", nullptr, publishAltitude, &altitude));
    TEST_ASSERT_TRUE(mesh.ground.subscribe(1, "telemetry", 2000, 20000));
    mesh.run(15000);
    TEST_ASSERT_NOT_NULL(mesh.lastMessage(2, LMCP::MessageEventType::SubscriptionStarted));
    // Four session lifetimes: the ground station renews each session before it
    // expires, so updates never stop and nobody reports a new connection.
    const std::uint32_t gap = mesh.longestGap(2, 120000);
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(4000, gap);
    TEST_ASSERT_NULL(mesh.lastMessage(2, LMCP::MessageEventType::SubscriptionEnded));
    TEST_ASSERT_EQUAL_UINT(1, mesh.count(2, LMCP::StackEventType::Connected));
    TEST_ASSERT_EQUAL_UINT(0, mesh.count(2, LMCP::StackEventType::SendFailed));
    std::uint32_t expiry = 0;
    TEST_ASSERT_TRUE(mesh.ground.node()->sessionWith(1)->expiryTime(expiry));
    TEST_ASSERT_TRUE(static_cast<std::int32_t>(expiry - mesh.air.clock) > 10000);
}

void test_renewal_with_a_lost_reply_keeps_the_route() {
    Mesh mesh(shortSessions());
    mesh.begin();
    std::uint8_t altitude = 0;
    TEST_ASSERT_TRUE(mesh.drone.offer("telemetry", nullptr, publishAltitude, &altitude));
    TEST_ASSERT_TRUE(mesh.ground.subscribe(1, "telemetry", 2000, 20000));
    mesh.run(15000);
    TEST_ASSERT_NOT_NULL(mesh.lastMessage(2, LMCP::MessageEventType::SubscriptionStarted));
    // The next AUTHREP, the one answering a renewal, is lost. The old session
    // still works, so the route stays and updates keep arriving.
    mesh.air.dropType = static_cast<std::uint8_t>(LMCP::MessageType::AUTHREP);
    mesh.air.dropCount = 1;
    for (std::uint32_t t = 0; t < 60000; t += 100) {
        mesh.run(100);
        TEST_ASSERT_NOT_NULL(mesh.ground.node()->routes().select(1));
    }
    TEST_ASSERT_EQUAL_UINT(0, mesh.air.dropCount);
    const std::uint32_t gap = mesh.longestGap(2, 30000);
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(4000, gap);
    TEST_ASSERT_EQUAL_UINT(0, mesh.count(2, LMCP::StackEventType::SendFailed));
}

void test_idle_sessions_are_left_to_expire() {
    Mesh mesh(shortSessions());
    mesh.begin();
    const std::uint8_t reading[] = {1};
    TEST_ASSERT_TRUE(mesh.ground.send(1, reading, sizeof(reading)));
    mesh.run(10000);
    TEST_ASSERT_TRUE(mesh.ground.isConnected(1));
    const unsigned before = mesh.air.transmissions;
    mesh.run(60000);
    TEST_ASSERT_FALSE(mesh.ground.isConnected(1));
    TEST_ASSERT_EQUAL_UINT(before, mesh.air.transmissions);  // no renewal traffic
}

void test_subscription_survives_a_lost_session() {
    Mesh mesh;
    mesh.begin();
    std::uint8_t altitude = 0;
    TEST_ASSERT_TRUE(mesh.drone.offer("telemetry", nullptr, publishAltitude, &altitude));
    // Renewals start at half the lease, and an unanswered one is noticed after
    // the 10 s response wait, so the lease must be longer than 20 s.
    TEST_ASSERT_TRUE(mesh.ground.subscribe(1, "telemetry", 2000, 60000));
    mesh.run(15000);
    TEST_ASSERT_NOT_NULL(mesh.lastMessage(2, LMCP::MessageEventType::SubscriptionStarted));

    // The drone loses its session, as after a restart. The ground station's
    // next renewal gets no answer, so it authenticates again and renews.
    mesh.drone.node()->sessionWith(3)->clear();
    mesh.run(60000);
    std::size_t before = mesh.updates(2);
    mesh.run(10000);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(before + 3, mesh.updates(2));
    TEST_ASSERT_NULL(mesh.lastMessage(2, LMCP::MessageEventType::SubscriptionEnded));

    // Now the ground station itself loses the session: its renewal cannot be
    // sent, so it connects again when the renewal is due.
    mesh.ground.node()->sessionWith(1)->clear();
    mesh.run(60000);
    before = mesh.updates(2);
    mesh.run(10000);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(before + 3, mesh.updates(2));
    TEST_ASSERT_NULL(mesh.lastMessage(2, LMCP::MessageEventType::SubscriptionEnded));
}

void test_unanswered_request_reconnects() {
    Mesh mesh;
    mesh.begin();
    TEST_ASSERT_TRUE(mesh.drone.offer("battery", answerBattery, nullptr, nullptr));
    TEST_ASSERT_TRUE(mesh.ground.request(1, "battery", nullptr, 0));
    mesh.run(15000);
    TEST_ASSERT_NOT_NULL(mesh.lastMessage(2, LMCP::MessageEventType::Response));

    // The drone loses its session, as after a restart. Requests over the
    // ground station's old session get no answer. One miss could be a lost
    // packet, so the ground station keeps the session; after the second miss
    // in a row it authenticates again, and the next request is answered.
    mesh.drone.node()->sessionWith(3)->clear();
    const std::size_t answers = mesh.events[2].size();
    const std::uint32_t discoveries = mesh.ground.monitor()->counters().routeDiscoveries;
    TEST_ASSERT_TRUE(mesh.ground.request(1, "battery", nullptr, 0));
    mesh.run(30000);
    TEST_ASSERT_NOT_NULL(mesh.lastMessage(2, LMCP::MessageEventType::RequestTimedOut));
    TEST_ASSERT_EQUAL_UINT32(discoveries, mesh.ground.monitor()->counters().routeDiscoveries);
    TEST_ASSERT_TRUE(mesh.ground.request(1, "battery", nullptr, 0));
    mesh.run(30000);
    TEST_ASSERT_TRUE(mesh.ground.request(1, "battery", nullptr, 0));
    mesh.run(15000);
    bool answered = false;
    for (std::size_t i = answers; i < mesh.events[2].size(); ++i)
        answered |= mesh.events[2][i].type == LMCP::StackEventType::Message &&
                    mesh.events[2][i].messageType == LMCP::MessageEventType::Response;
    TEST_ASSERT_TRUE(answered);
}

void test_rejects_bad_destinations() {
    Mesh mesh;
    mesh.begin();
    const std::uint8_t reading[] = {1};
    TEST_ASSERT_FALSE(mesh.drone.send(1, reading, sizeof(reading)));
    TEST_ASSERT_FALSE(mesh.drone.send(0xffff, reading, sizeof(reading)));
    TEST_ASSERT_FALSE(mesh.drone.send(0, reading, sizeof(reading)));
    std::uint8_t large[LMCP::MAX_APPLICATION_DATA_SIZE + 1]{};
    TEST_ASSERT_FALSE(mesh.drone.send(3, large, sizeof(large)));
    LMCP::Stack unstarted(mesh.air.platforms[0]);
    TEST_ASSERT_FALSE(unstarted.send(3, reading, sizeof(reading)));
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_begin_checks_provisioning);
    RUN_TEST(test_names_are_case_insensitive);
    RUN_TEST(test_send_finds_route_and_authenticates_through_relay);
    RUN_TEST(test_request_and_subscription_by_name);
    RUN_TEST(test_bench_mode_still_routes_through_relay);
    RUN_TEST(test_simultaneous_messages_through_the_relay_get_through);
    RUN_TEST(test_lost_authentication_start_when_both_start_at_once);
    RUN_TEST(test_node_that_gives_way_finishes_the_other_handshake);
    RUN_TEST(test_publisher_that_loses_its_route_reconnects);
    RUN_TEST(test_packet_the_radio_refuses_does_not_block_the_queue);
    RUN_TEST(test_lost_authentication_reply_does_not_block_the_responder);
    RUN_TEST(test_unanswered_response_does_not_block_other_peers);
    RUN_TEST(test_unreachable_peer_reports_failure);
    RUN_TEST(test_relay_lost_after_connecting_reports_failure);
    RUN_TEST(test_hop_lost_to_a_collision_keeps_the_route);
    RUN_TEST(test_second_hop_failure_in_a_row_removes_the_route);
    RUN_TEST(test_restart_keeps_sequence_and_known_identities);
    RUN_TEST(test_saved_packet_position_lets_a_restarted_node_send_at_once);
    RUN_TEST(test_without_saved_position_node_waits_after_restart);
    RUN_TEST(test_failed_packet_position_save_sends_nothing);
    RUN_TEST(test_failed_sequence_save_sends_no_route_request);
    RUN_TEST(test_unanswered_request_reconnects);
    RUN_TEST(test_rejects_bad_destinations);
    RUN_TEST(test_broadcast_identity_reaches_the_node_through_a_relay);
    RUN_TEST(test_identity_update_ends_sessions_on_both_sides);
    RUN_TEST(test_confirmed_send_reports_delivery);
    RUN_TEST(test_confirmed_send_with_a_lost_ack_is_sent_again);
    RUN_TEST(test_confirmed_send_and_ping_to_unreachable_peer_fail);
    RUN_TEST(test_ping_reports_round_trip);
    RUN_TEST(test_sessions_in_use_are_renewed_before_they_expire);
    RUN_TEST(test_renewal_with_a_lost_reply_keeps_the_route);
    RUN_TEST(test_idle_sessions_are_left_to_expire);
    RUN_TEST(test_subscription_survives_a_lost_session);
    RUN_TEST(test_health_reports_reach_an_administrator);
    RUN_TEST(test_health_is_only_for_administrators);
    RUN_TEST(test_monitoring_measures_overheard_links_and_failures);
    RUN_TEST(test_app_link_reports_health_and_carries_data);
    RUN_TEST(test_app_link_refuses_bad_commands);
    RUN_TEST(test_routes_avoid_weak_links);
    return UNITY_END();
}
