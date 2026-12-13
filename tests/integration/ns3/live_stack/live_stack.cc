// Three complete nodes built with lmcp::Stack over simulated LoRa radios:
// drone (1) -> relay (2) -> ground (3). The ground station requests the
// drone's battery reading and subscribes to its telemetry by name; Stack finds
// the route, authenticates, retries and renews on its own.
#include "Stack.h"
#include "internal/ByteOrder.h"
#include "internal/monocypher/monocypher-ed25519.h"
#include "ns3/core-module.h"
#include "ns3/lorawan-module.h"
#include "ns3/mobility-module.h"
#include "ns3/network-module.h"
#include "ns3/propagation-module.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

using namespace ns3;
using namespace ns3::lorawan;

namespace {

constexpr uint32_t frequency = 433000000;
constexpr uint32_t bandwidth = 125000;
constexpr uint8_t spreadingFactor = 7;
constexpr unsigned SESSION_KEY_INTERFACE = 5;
const char* names[3] = {"drone", "relay", "ground"};
std::array<Ptr<SimpleEndDeviceLoraPhy>, 3> radios;
std::array<lmcp::Stack*, 3> stacks{};
std::map<uint64_t, unsigned> transmitters;
LoraTxParameters tx;
bool benchMode = false;
bool groundHeardDrone = false;
bool gotBattery = false;
unsigned updates = 0;
std::uint32_t lost = 0;
bool subscribed = false;
bool sendFailed = false;
std::uint8_t altitude = 40;
std::vector<std::array<uint8_t, lmcp::SESSION_VALUE_SIZE>> loggedSessions;

void emitBytes(unsigned interfaceId, const std::vector<uint8_t>& bytes, int source, int destination);

// Writes each new session's keys to the capture so Wireshark can decrypt
// the radio frames, like a TLS key log. Same layout as live_routing.
void logSessionKeys() {
    for (auto* stack : stacks) {
        if (stack == nullptr || stack->node() == nullptr) continue;
        for (std::uint16_t peer = 1; peer <= stacks.size(); ++peer) {
            const lmcp::Session* session = stack->node()->sessionWith(peer);
            if (session == nullptr || !session->isActive()) continue;
            const lmcp::SessionKeys& keys = session->keys();
            std::array<uint8_t, lmcp::SESSION_VALUE_SIZE> value{};
            std::copy(std::begin(keys.sessionValue()), std::end(keys.sessionValue()), value.begin());
            if (std::find(loggedSessions.begin(), loggedSessions.end(), value) != loggedSessions.end())
                continue;
            loggedSessions.push_back(value);
            std::vector<uint8_t> record;
            for (std::uint16_t id : {keys.networkId(), keys.initiatorId(), keys.responderId()}) {
                record.push_back(static_cast<uint8_t>(id >> 8));
                record.push_back(static_cast<uint8_t>(id));
            }
            record.insert(record.end(), value.begin(), value.end());
            record.insert(record.end(), std::begin(keys.initiatorToResponderKey()),
                          std::end(keys.initiatorToResponderKey()));
            record.insert(record.end(), std::begin(keys.responderToInitiatorKey()),
                          std::end(keys.responderToInitiatorKey()));
            emitBytes(SESSION_KEY_INTERFACE, record, keys.initiatorId() - 1, keys.responderId() - 1);
        }
    }
}

void emitBytes(unsigned interfaceId, const std::vector<uint8_t>& bytes, int source, int destination) {
    if (interfaceId != SESSION_KEY_INTERFACE) logSessionKeys();
    std::ostringstream line;
    line << "LMCP_CAPTURE " << interfaceId << ' ' << Simulator::Now().GetNanoSeconds()
         << ' ' << source << ' ' << destination << ' ';
    for (uint8_t byte : bytes)
        line << std::hex << std::setfill('0') << std::setw(2) << static_cast<unsigned>(byte);
    std::cout << line.str() << std::endl;
}

void listen(unsigned node) {
    const auto state = radios[node]->GetState();
    if (state != EndDeviceLoraPhy::State::SLEEP && state != EndDeviceLoraPhy::State::STANDBY) return;
    radios[node]->ReceiveSingle(frequency, IQPolarity::UP, spreadingFactor, bandwidth, 20,
                                EndDeviceLoraPhy::RxTimeoutCallback());
}

// What a board gives Stack, backed by the ns-3 radio and a map as flash.
struct SimPlatform : lmcp::Platform {
    unsigned index = 0;
    std::map<std::string, std::vector<std::uint8_t>> flash;
    std::uint32_t nextRandom = 1;

    std::uint32_t now() override {
        return static_cast<std::uint32_t>(Simulator::Now().GetMilliSeconds());
    }
    bool randomBytes(std::uint8_t* buffer, std::size_t size) override {
        for (std::size_t i = 0; i < size; ++i) {
            nextRandom = nextRandom * 1103515245u + 12345u;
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
        flash[key].assign(data, data + size);
        return true;
    }
    bool transmit(const std::uint8_t* packet, std::size_t size) override {
        for (unsigned node = 0; node < radios.size(); ++node)
            if (node != index) listen(node);
        radios[index]->Send(Create<Packet>(packet, size), frequency, IQPolarity::UP, tx, 14);
        return true;
    }
    // The simulated radio can only send from standby, so listening counts as busy.
    bool channelBusy() override {
        const auto state = radios[index]->GetState();
        return state != EndDeviceLoraPhy::State::SLEEP && state != EndDeviceLoraPhy::State::STANDBY;
    }
    std::uint32_t timeOnAir(std::size_t size) override {
        return static_cast<std::uint32_t>(
            LoraPhy::GetTimeOnAir(static_cast<uint32_t>(size), tx).GetMilliSeconds()) + 1;
    }
};

std::array<SimPlatform, 3> platforms;

void provision(const std::uint8_t (&rootPrivate)[64], const std::uint8_t (&rootPublic)[32]) {
    const std::uint8_t roles[3] = {lmcp::ROLE_ENDPOINT, lmcp::ROLE_RELAY, lmcp::ROLE_ENDPOINT};
    std::vector<std::uint8_t> nameList;
    for (unsigned i = 0; i < 3; ++i) {
        nameList.push_back(0);
        nameList.push_back(static_cast<std::uint8_t>(i + 1));
        nameList.push_back(static_cast<std::uint8_t>(std::strlen(names[i])));
        nameList.insert(nameList.end(), names[i], names[i] + std::strlen(names[i]));
    }
    for (unsigned i = 0; i < 3; ++i) {
        SimPlatform& board = platforms[i];
        board.index = i;
        board.nextRandom = 1 + 97 * i;
        std::uint8_t seed[32]{}, key[64]{};
        seed[0] = static_cast<std::uint8_t>(i + 1);
        lmcp::IdentityRecord record{};
        crypto_ed25519_key_pair(key, record.publicSigningKey, seed);
        record.networkId = 0x1234;
        record.nodeId = static_cast<std::uint16_t>(i + 1);
        record.roles = roles[i];
        record.recordVersion = 1;
        std::uint8_t bytes[lmcp::IDENTITY_RECORD_SIZE]{};
        lmcp::writeIdentityRecord(record, bytes, sizeof(bytes));
        crypto_ed25519_sign(record.rootSignature, rootPrivate, bytes,
                            lmcp::IDENTITY_RECORD_SIZE - lmcp::ROOT_SIGNATURE_SIZE);
        lmcp::writeIdentityRecord(record, bytes, sizeof(bytes));
        board.flash[lmcp::storage::IDENTITY].assign(bytes, bytes + sizeof(bytes));
        board.flash[lmcp::storage::SIGNING_KEY].assign(key, key + sizeof(key));
        board.flash[lmcp::storage::ROOT_KEY].assign(rootPublic, rootPublic + 32);
        board.flash[lmcp::storage::SEQUENCE].assign(4, 0);
        board.flash[lmcp::storage::PACKET_POSITION].assign(2, 0);
        board.flash[lmcp::storage::NAMES] = nameList;
    }
}

void onTransmit(unsigned source, Ptr<const Packet> packet, uint32_t) {
    transmitters[packet->GetUid()] = source;
    std::vector<uint8_t> bytes(packet->GetSize());
    packet->CopyData(bytes.data(), bytes.size());
    emitBytes(source == 0 ? 0 : 2, bytes, static_cast<int>(source), -1);
}

void onReceive(unsigned destination, Ptr<const Packet> packet) {
    const auto sender = transmitters.find(packet->GetUid());
    const int source = sender == transmitters.end() ? -2 : static_cast<int>(sender->second);
    std::vector<uint8_t> bytes(packet->GetSize());
    packet->CopyData(bytes.data(), bytes.size());
    emitBytes(destination == 1 ? 1 : 3, bytes, source, static_cast<int>(destination));
    if (destination == 2 && source == 0 && !stacks[2]->node()->isIgnoring(1)) groundHeardDrone = true;
    stacks[destination]->receive(bytes.data(), bytes.size());
}

void poll() {
    // Radios listen when another node starts sending (see transmit), so an
    // idle radio stays in standby and can send.
    for (auto* stack : stacks) stack->poll();
    Simulator::Schedule(MilliSeconds(10), &poll);
}

lmcp::ResponseStatus answerBattery(void*, std::uint16_t, const std::uint8_t*, std::size_t,
                                   std::uint8_t* reply, std::size_t, std::size_t& size) {
    reply[0] = 0x0f;
    reply[1] = 0xa0;
    size = 2;
    return lmcp::ResponseStatus::Ok;
}

bool publishTelemetry(void*, std::uint16_t, std::uint8_t* update, std::size_t, std::size_t& size) {
    update[0] = 0xa1;
    update[1] = altitude++;
    update[2] = 87;
    size = 3;
    return true;
}

void groundEvent(void*, const lmcp::StackEvent& event) {
    if (event.type == lmcp::StackEventType::Connected)
        std::cout << "STACK ground: connected to " << stacks[2]->nameOf(event.peer) << "\n";
    if (event.type == lmcp::StackEventType::SendFailed) {
        sendFailed = true;
        std::cout << "STACK ground: send to " << event.peer << " failed, error "
                  << static_cast<unsigned>(event.error) << "\n";
    }
    if (event.type != lmcp::StackEventType::Message) return;
    const lmcp::MessageEvent& message = *event.message;
    if (message.type == lmcp::MessageEventType::Response && message.size == 2) {
        gotBattery = true;
        std::cout << "STACK ground: battery " << ((message.content[0] << 8) | message.content[1])
                  << " mV\n";
    }
    if (message.type == lmcp::MessageEventType::SubscriptionStarted) {
        subscribed = true;
        std::cout << "STACK ground: subscribed to telemetry, every " << message.interval
                  << " ms, lease " << message.lease << " ms\n";
    }
    if (message.type == lmcp::MessageEventType::Update && message.size == 3) {
        ++updates;
        lost = message.lost;
        std::cout << "STACK ground: telemetry #" << static_cast<unsigned>(message.sequence)
                  << " altitude " << static_cast<unsigned>(message.content[1]) << " m, lost "
                  << message.lost << "\n";
    }
}

void start() {
    // By name, in any case; Stack resolves names to Node IDs locally.
    const std::uint16_t drone = stacks[2]->idOf("Drone");
    if (!stacks[2]->request(drone, "battery") ||
        !stacks[2]->subscribe(drone, "Telemetry", 3000, 8000)) sendFailed = true;
}

} // namespace

int main(int argc, char** argv) {
    CommandLine command(__FILE__);
    command.AddValue("bench", "Place all radios in range; drone and ground ignore each other", benchMode);
    command.Parse(argc, argv);

    std::uint8_t seed[32]{}, rootPrivate[64]{}, rootPublic[32]{};
    seed[0] = 0x51;
    crypto_ed25519_key_pair(rootPrivate, rootPublic, seed);
    provision(rootPrivate, rootPublic);

    tx.spreadingFactor = spreadingFactor;
    tx.bandwidthHz = bandwidth;
    tx.codingRate = CodingRate::CR_4_5;
    tx.lowDataRateOptimize = false;
    tx.preambleLenSymb = 8;
    tx.implicitHeader = false;
    tx.crcEnabled = true;

    auto loss = CreateObject<RangePropagationLossModel>();
    loss->SetAttribute("MaxRange", DoubleValue(150));
    auto delay = CreateObject<ConstantSpeedPropagationDelayModel>();
    auto channel = CreateObject<LoraChannel>(loss, delay);
    for (unsigned i = 0; i < radios.size(); ++i) {
        radios[i] = CreateObject<SimpleEndDeviceLoraPhy>();
        auto position = CreateObject<ConstantPositionMobilityModel>();
        position->SetPosition(Vector(i * (benchMode ? 1.0 : 100.0), 0, 0));
        radios[i]->SetMobility(position);
        radios[i]->SetChannel(channel);
        channel->Add(radios[i]);
        radios[i]->TraceConnectWithoutContext("StartSending", MakeBoundCallback(&onTransmit, i));
        radios[i]->SetReceiveOkCallback(MakeBoundCallback(&onReceive, i));
    }

    lmcp::Stack drone(platforms[0]), relay(platforms[1]), ground(platforms[2]);
    stacks = {&drone, &relay, &ground};
    for (auto* stack : stacks)
        if (stack->begin() != lmcp::BeginResult::Ok) {
            std::cout << "FAIL: a node did not start\n";
            return 1;
        }
    if (benchMode && (!drone.ignore(drone.idOf("ground")) || !ground.ignore(ground.idOf("drone"))))
        return 1;
    ground.onEvent(groundEvent, nullptr);
    if (!drone.offer("battery", answerBattery, nullptr, nullptr) ||
        !drone.offer("telemetry", nullptr, publishTelemetry, nullptr)) return 1;

    Simulator::Schedule(MilliSeconds(10), &poll);
    // Each node keeps its Packet ID position, so it can send at once (§3.1).
    Simulator::Schedule(Seconds(1), &start);
    Simulator::Stop(Seconds(40));
    Simulator::Run();
    Simulator::Destroy();

    const lmcp::RouteEntry* route = ground.node()->routes().select(1);
    const bool viaRelay = route != nullptr && route->nextHopId == 2 && route->hopCount == 2;
    std::cout << "SUMMARY: battery " << (gotBattery ? "ok" : "missing") << ", subscribed "
              << (subscribed ? "yes" : "no") << ", updates " << updates << ", lost " << lost
              << ", route via relay " << (viaRelay ? "yes" : "no") << "\n";
    const bool passed = gotBattery && subscribed && updates >= 8 && lost == 0 && viaRelay &&
                        !sendFailed && !groundHeardDrone;
    std::cout << (passed ? "PASS: Stack nodes found the route, authenticated and ran messaging "
                           "across drone -> relay -> ground\n"
                         : "FAIL: Stack scenario did not complete\n");
    return passed ? 0 : 1;
}
