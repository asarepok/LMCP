#include "LMCP.h"
#include "Messaging.h"
#include "internal/monocypher/monocypher-ed25519.h"
#include "ns3/core-module.h"
#include "ns3/lorawan-module.h"
#include "ns3/mobility-module.h"
#include "ns3/network-module.h"
#include "ns3/propagation-module.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <map>
#include <sstream>
#include <vector>

using namespace ns3;
using namespace ns3::lorawan;

namespace {

constexpr uint32_t frequency = 433000000;
constexpr uint32_t bandwidth = 125000;
constexpr uint8_t spreadingFactor = 7;
std::array<Ptr<SimpleEndDeviceLoraPhy>, 3> radios;
std::array<lmcp::Node*, 3> nodes;
std::map<uint64_t, unsigned> transmitters;
LoraTxParameters tx;
bool cAcked = false;
bool bAcked = false;
bool cReceivedRequest = false;
bool aReceivedReply = false;
bool cHeardA = false;
bool secureMode = false;
bool staticMode = false;
bool messagingMode = false;
// All radios within range of each other; A and C ignore each other (Node::ignore).
bool benchMode = false;
// Application messaging scenario (architecture.md §8): C offers "battery" and
// "telemetry"; A requests one and subscribes to the other.
std::array<lmcp::Messenger*, 3> messengers{};
std::array<uint64_t, 3> busyUntil{};
std::array<unsigned, 3> endpointIndex{{0, 1, 2}};
bool aGotBattery = false;
unsigned aUpdates = 0;
unsigned aUpdatesAfterUnsubscribe = 0;
std::uint32_t aLost = 0;
bool aUnsubscribed = false;
bool aGotUnsubscribeAnswer = false;
unsigned cSubscribes = 0;
unsigned cDataiSent = 0;
std::uint8_t altitude = 40;
bool aAuthenticated = false;
bool cAuthenticated = false;
bool cReceivedData = false;
bool aGotDeliveryAck = false;
bool relayForwardedData = false;
bool sendFailed = false;
bool cReceivedPing = false;
bool aGotPong = false;
bool bForwardedPing = false;
bool bForwardedPong = false;
std::uint8_t (*administratorKey)[lmcp::SIGNING_PRIVATE_KEY_SIZE] = nullptr;

struct StoredStatic {
    lmcp::StaticCounterRecord records[4]{};
    std::uint32_t ownCounter = 0;
};

bool saveStatic(void* context, std::uint16_t administrator, std::uint16_t source,
                std::uint16_t destination, std::uint32_t counter) {
    auto& stored = *static_cast<StoredStatic*>(context);
    if (source == 0 && destination == 0) {
        stored.ownCounter = counter;
        return true;
    }
    for (auto& entry : stored.records) {
        if (entry.valid && entry.administratorId == administrator &&
            entry.sourceId == source && entry.destinationId == destination) {
            entry.counter = counter;
            return true;
        }
    }
    for (auto& entry : stored.records) {
        if (!entry.valid) {
            entry = {administrator, source, destination, counter, true};
            return true;
        }
    }
    return false;
}

bool randomBytes(void* context, std::uint8_t* output, std::size_t size) {
    auto& next = *static_cast<std::uint8_t*>(context);
    for (std::size_t i = 0; i < size; ++i) output[i] = next++;
    return true;
}

void signRecord(lmcp::IdentityRecord& record, const std::uint8_t (&rootPrivate)[64]) {
    std::uint8_t bytes[lmcp::IDENTITY_RECORD_SIZE]{};
    lmcp::writeIdentityRecord(record, bytes, sizeof(bytes));
    crypto_ed25519_sign(record.rootSignature, rootPrivate, bytes,
                        lmcp::IDENTITY_RECORD_SIZE - lmcp::ROOT_SIGNATURE_SIZE);
}

bool saveSequence(void* context, std::uint32_t value) {
    *static_cast<std::uint32_t*>(context) = value;
    return true;
}

constexpr unsigned SESSION_KEY_INTERFACE = 5;
void emitBytes(unsigned interfaceId, const std::vector<uint8_t>& bytes, int source, int destination);

void emit(unsigned interfaceId, Ptr<const Packet> packet, int source, int destination) {
    std::vector<uint8_t> bytes(packet->GetSize());
    packet->CopyData(bytes.data(), bytes.size());
    emitBytes(interfaceId, bytes, source, destination);
}

// Session keys already written to the capture, by session value.
std::vector<std::array<uint8_t, lmcp::SESSION_VALUE_SIZE>> loggedSessions;

// Writes each newly active session's keys to the capture before the next frame,
// so the dissector can decrypt DATA on the radio frames, like a TLS key log.
// Layout: Network ID, initiator ID, responder ID, session value, then the
// initiator-to-responder and responder-to-initiator keys.
void logSessionKeys() {
    for (auto* node : nodes) {
        if (node == nullptr) continue;
        for (std::uint16_t peer = 1; peer <= nodes.size(); ++peer) {
            const lmcp::Session* session = node->sessionWith(peer);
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

void receive(unsigned node) {
    // A radio that is already listening, receiving or transmitting keeps its state;
    // only an idle radio is switched to receive.
    const auto state = radios[node]->GetState();
    if (state != EndDeviceLoraPhy::State::SLEEP && state != EndDeviceLoraPhy::State::STANDBY) return;
    radios[node]->ReceiveSingle(frequency, IQPolarity::UP, spreadingFactor, bandwidth, 20,
                                EndDeviceLoraPhy::RxTimeoutCallback());
}

void transmit(unsigned source, std::vector<uint8_t> bytes) {
    // Check the channel first (architecture.md §3.5): a radio that is receiving
    // or transmitting waits and tries again. Each node waits a different time so
    // two waiting nodes do not try again together.
    const auto state = radios[source]->GetState();
    if (state == EndDeviceLoraPhy::State::RX_ACTIVE || state == EndDeviceLoraPhy::State::TX) {
        Simulator::Schedule(MilliSeconds(150 + 70 * source), &transmit, source, bytes);
        return;
    }
    for (unsigned node = 0; node < radios.size(); ++node)
        if (node != source) receive(node);
    auto packet = Create<Packet>(bytes.data(), bytes.size());
    radios[source]->Send(packet, frequency, IQPolarity::UP, tx, 14);
    lmcp::OutgoingPacket sent{};
    sent.size = bytes.size();
    std::copy(bytes.begin(), bytes.end(), sent.bytes);
    nodes[source]->rememberSent(sent);
}

void beginAuthentication() {
    lmcp::OutgoingPacket packet{};
    const auto now = static_cast<std::uint32_t>(Simulator::Now().GetMilliSeconds());
    if (!nodes[0]->beginAuthentication(3, now, packet)) {
        sendFailed = true;
        return;
    }
    transmit(0, {packet.bytes, packet.bytes + packet.size});
}

void printStaticRoute(unsigned node, std::uint16_t destination) {
    const auto* entry = nodes[node]->routes().find(destination, lmcp::RouteType::Static);
    if (entry == nullptr) return;
    std::cout << "ROUTE_INSTALL " << char('A' + node) << ": "
              << char('A' + entry->destinationId - 1) << " via "
              << char('A' + entry->nextHopId - 1) << ", "
              << unsigned(entry->hopCount)
              << (entry->hopCount == 1 ? " hop\n" : " hops\n");
}

void installStaticRoute() {
    const std::uint16_t path[] = {1, 2, 3};
    lmcp::OutgoingPacket packet{};
    const auto now = static_cast<std::uint32_t>(Simulator::Now().GetMilliSeconds());
    if (administratorKey == nullptr ||
        !nodes[0]->broadcastStaticRoute(path, 3, *administratorKey, now, packet)) {
        sendFailed = true;
        return;
    }
    printStaticRoute(0, 3);
    transmit(0, {packet.bytes, packet.bytes + packet.size});
}

void sendApplicationData() {
    const std::uint8_t telemetry[] = {0x42, 0x10, 0x20};
    lmcp::OutgoingPacket packet{};
    const auto now = static_cast<std::uint32_t>(Simulator::Now().GetMilliSeconds());
    if (!nodes[0]->sendData(3, telemetry, sizeof(telemetry), true, true, now, packet)) {
        sendFailed = true;
        return;
    }
    transmit(0, {packet.bytes, packet.bytes + packet.size});
}

const char* topicName(std::uint16_t topic) {
    if (topic == lmcp::topicId("battery")) return "battery";
    if (topic == lmcp::topicId("telemetry")) return "telemetry";
    return "unknown";
}

std::uint32_t nowMs() { return static_cast<std::uint32_t>(Simulator::Now().GetMilliSeconds()); }

// Messages leave at least 400 ms apart, after the HACK a receive may cause.
bool messengerTransmit(void* context, const lmcp::OutgoingPacket& packet) {
    const unsigned node = *static_cast<unsigned*>(context);
    const uint64_t now = Simulator::Now().GetMilliSeconds();
    const uint64_t at = std::max(now + 400, busyUntil[node]);
    busyUntil[node] = at + 400;
    std::vector<uint8_t> bytes(packet.bytes, packet.bytes + packet.size);
    Simulator::Schedule(MilliSeconds(at - now), &transmit, node, bytes);
    return true;
}

lmcp::ResponseStatus answerBattery(void*, std::uint16_t, const std::uint8_t*, std::size_t,
                                   std::uint8_t* reply, std::size_t capacity, std::size_t& size) {
    if (capacity < 2) return lmcp::ResponseStatus::Refused;
    reply[0] = 0x0f;  // 4000 mV
    reply[1] = 0xa0;
    size = 2;
    return lmcp::ResponseStatus::Ok;
}

bool publishTelemetry(void*, std::uint16_t, std::uint8_t* update, std::size_t capacity,
                      std::size_t& size) {
    if (capacity < 3) return false;
    update[0] = 0xa1;      // a made-up telemetry record: type, altitude, battery %
    update[1] = altitude++;
    update[2] = 87;
    size = 3;
    return true;
}

void unsubscribeTelemetry() {
    aUnsubscribed = true;
    if (!messengers[0]->unsubscribe(3, "telemetry", nowMs())) sendFailed = true;
}

void subscribeTelemetry() {
    if (!messengers[0]->subscribe(3, "telemetry", 3000, 8000, nowMs())) sendFailed = true;
}

void messageEvent(void*, const lmcp::MessageEvent& event) {
    std::cout << "MESSAGE A <- C: ";
    switch (event.type) {
    case lmcp::MessageEventType::Response:
        std::cout << "response " << topicName(event.topic) << " status " << unsigned(event.status);
        if (event.topic == lmcp::topicId("battery") && event.status == lmcp::ResponseStatus::Ok &&
            event.size == 2) {
            const unsigned millivolts = (event.content[0] << 8) | event.content[1];
            std::cout << ", battery " << millivolts << " mV";
            aGotBattery = millivolts == 4000;
            Simulator::Schedule(Seconds(1), &subscribeTelemetry);
        }
        break;
    case lmcp::MessageEventType::SubscriptionStarted:
        std::cout << "subscribed to " << topicName(event.topic) << ", every " << event.interval
                  << " ms, lease " << event.lease << " ms";
        break;
    case lmcp::MessageEventType::Update:
        std::cout << "update " << topicName(event.topic) << " #" << unsigned(event.sequence)
                  << " altitude " << unsigned(event.content[1]) << " m, lost " << event.lost;
        if (aUnsubscribed) ++aUpdatesAfterUnsubscribe;
        else if (++aUpdates == 5) Simulator::Schedule(MilliSeconds(500), &unsubscribeTelemetry);
        aLost = event.lost;
        break;
    default:
        std::cout << "event " << unsigned(event.type) << " for " << topicName(event.topic);
        sendFailed = true;
        break;
    }
    std::cout << '\n';
}

void pollMessengers() {
    const std::uint32_t now = nowMs();
    for (auto* messenger : messengers)
        if (messenger != nullptr) messenger->poll(now);
    Simulator::Schedule(MilliSeconds(100), &pollMessengers);
}

void startMessaging() {
    pollMessengers();
    if (!messengers[0]->request(3, "battery", nullptr, 0, nowMs())) sendFailed = true;
}

void sendHealthCheck() {
    lmcp::OutgoingPacket packet{};
    const auto now = static_cast<std::uint32_t>(Simulator::Now().GetMilliSeconds());
    if (!nodes[0]->sendPing(3, now, packet)) {
        sendFailed = true;
        return;
    }
    transmit(0, {packet.bytes, packet.bytes + packet.size});
}

void onTransmit(unsigned source, Ptr<const Packet> packet, uint32_t) {
    std::uint8_t type = 0;
    if (packet->GetSize() > 1) {
        std::uint8_t first[2];
        packet->CopyData(first, 2);
        type = first[1];
    }
    if (source == 2 && type == static_cast<std::uint8_t>(lmcp::MessageType::DATAI)) ++cDataiSent;
    transmitters[packet->GetUid()] = source;
    emit(source == 0 ? 0 : 2, packet, static_cast<int>(source), -1);
}

void onReceive(unsigned destination, Ptr<const Packet> packet) {
    const auto sender = transmitters.find(packet->GetUid());
    const int source = sender == transmitters.end() ? -2 : static_cast<int>(sender->second);
    emit(destination == 1 ? 1 : 3, packet, source, static_cast<int>(destination));
    std::vector<uint8_t> bytes(packet->GetSize());
    packet->CopyData(bytes.data(), bytes.size());
    lmcp::OutgoingPacket outputs[2]{};
    std::uint8_t plaintext[lmcp::MAX_ENCRYPTED_BODY_SIZE]{};
    const std::uint32_t now = static_cast<std::uint32_t>(Simulator::Now().GetMilliSeconds());
    const auto result = nodes[destination]->receive(bytes.data(), bytes.size(), now, false,
                                                     outputs, plaintext, sizeof(plaintext));
    // C must never act on a packet transmitted by A; in bench mode it hears A but ignores it.
    if (destination == 2 && source == 0 && result.check != lmcp::ProcessResult::Ignored) cHeardA = true;
    if (result.check == lmcp::ProcessResult::Ignored) return;
    if (result.deliverData) {
        // The plaintext the receiver decrypted, for viewing only. It is never sent.
        std::vector<uint8_t> decrypted(bytes.begin(), bytes.begin() + lmcp::HEADER_SIZE);
        decrypted.insert(decrypted.end(), plaintext, plaintext + 1 + result.dataSize);
        emitBytes(4, decrypted, static_cast<int>(result.dataSource) - 1, static_cast<int>(destination));
    }
    if (result.deliverData && result.messaging && messengers[destination] != nullptr) {
        if (destination == 2 && result.dataSize >= 1 &&
            plaintext[1] == static_cast<std::uint8_t>(lmcp::MessageKind::Subscribe)) ++cSubscribes;
        if (destination == 0 && result.dataSize >= 1 && aUnsubscribed &&
            plaintext[1] == static_cast<std::uint8_t>(lmcp::MessageKind::Response) &&
            result.dataSize >= 3 && ((plaintext[2] << 8) | plaintext[3]) == lmcp::topicId("telemetry"))
            aGotUnsubscribeAnswer = true;
        messengers[destination]->receive(result.dataSource, plaintext + 1, result.dataSize, now);
    }
    lmcp::PacketHeader header{};
    if (lmcp::readHeader(bytes.data(), bytes.size(), header) &&
        result.check == lmcp::ProcessResult::Accepted) {
        if (destination == 2 && header.messageType == static_cast<uint8_t>(lmcp::MessageType::RREQ))
            cReceivedRequest = true;
        if (destination == 0 && header.messageType == static_cast<uint8_t>(lmcp::MessageType::RREP))
            aReceivedReply = true;
    }
    // A relay forwards a first copy without HACK; the forward is the hop
    // acknowledgement. See architecture.md §5.3.3.
    lmcp::PacketHeader first{};
    const bool forwardedSame = result.outgoingCount == 1 &&
        lmcp::readHeader(outputs[0].bytes, outputs[0].size, first) &&
        first.messageType == header.messageType && first.packetId == header.packetId;
    if (destination == 2 && result.hopAcknowledged) cAcked = true;
    if (destination == 1 && result.hopAcknowledged) bAcked = true;
    if (staticMode && result.staticRouteInstalled) {
        lmcp::Src route{};
        if (lmcp::readSrc(bytes.data() + lmcp::HEADER_SIZE,
                          bytes.size() - lmcp::HEADER_SIZE, route)) {
            printStaticRoute(destination, route.nodeIds[0]);
            printStaticRoute(destination, route.nodeIds[route.nodeCount - 1]);
        }
    }
    if (secureMode || staticMode) {
        if (destination == 2 && result.sessionEstablished) cAuthenticated = true;
        if (destination == 0 && result.sessionEstablished && !aAuthenticated) {
            aAuthenticated = true;
            if (staticMode) Simulator::Schedule(Seconds(1), &sendHealthCheck);
            else if (messagingMode) Simulator::Schedule(Seconds(1), &startMessaging);
            else Simulator::Schedule(Seconds(1), &sendApplicationData);
        }
        if (destination == 2 && result.deliverData && result.dataSize == 3 &&
            plaintext[1] == 0x42 && plaintext[2] == 0x10 && plaintext[3] == 0x20)
            cReceivedData = true;
        if (destination == 0 && result.deliveryAcknowledged) aGotDeliveryAck = true;
        if (destination == 1 && header.messageType == static_cast<uint8_t>(lmcp::MessageType::DATA) &&
            forwardedSame) relayForwardedData = true;
        if (staticMode) {
            if (destination == 2 && header.messageType == static_cast<uint8_t>(lmcp::MessageType::PING) &&
                result.check == lmcp::ProcessResult::Accepted) cReceivedPing = true;
            if (destination == 0 && result.pongReceived) aGotPong = true;
            if (destination == 1 && header.messageType == static_cast<uint8_t>(lmcp::MessageType::PING) &&
                forwardedSame) bForwardedPing = true;
            if (destination == 1 && header.messageType == static_cast<uint8_t>(lmcp::MessageType::PONG) &&
                forwardedSame) bForwardedPong = true;
        }
    }
    for (unsigned i = 0; i < result.outgoingCount; ++i) {
        std::vector<uint8_t> outgoing(outputs[i].bytes, outputs[i].bytes + outputs[i].size);
        Simulator::Schedule(MilliSeconds(300 * (i + 1)), &transmit, destination, outgoing);
    }
}

} // namespace

int main(int argc, char** argv) {
    CommandLine command(__FILE__);
    command.AddValue("secure", "Run authentication and encrypted DATA after route discovery", secureMode);
    command.AddValue("static", "Install static routes and send PING/PONG through the relay", staticMode);
    command.AddValue("bench", "Place all radios in range; A and C ignore each other", benchMode);
    command.AddValue("messaging", "Authenticate, then request and subscribe with application messaging", messagingMode);
    command.Parse(argc, argv);
    if (messagingMode) secureMode = true;
    lmcp::RouteEntry aRoutes[3]{}, bRoutes[3]{}, cRoutes[3]{};
    lmcp::DuplicateRecord aSeen[12]{}, bSeen[12]{}, cSeen[12]{};
    std::uint32_t aStored = 0, bStored = 0, cStored = 4;
    std::uint8_t rootSeed[32]{}, aSeed[32]{}, bSeed[32]{}, cSeed[32]{};
    rootSeed[0] = 1; aSeed[0] = 2; bSeed[0] = 4; cSeed[0] = 3;
    std::uint8_t rootPrivate[64]{}, rootPublic[32]{}, aPrivate[64]{}, aPublic[32]{};
    std::uint8_t bPrivate[64]{}, bPublic[32]{}, cPrivate[64]{}, cPublic[32]{};
    crypto_ed25519_key_pair(rootPrivate, rootPublic, rootSeed);
    crypto_ed25519_key_pair(aPrivate, aPublic, aSeed);
    crypto_ed25519_key_pair(bPrivate, bPublic, bSeed);
    crypto_ed25519_key_pair(cPrivate, cPublic, cSeed);
    lmcp::IdentityRecord aRecord{}, bRecord{}, cRecord{};
    aRecord.networkId = bRecord.networkId = cRecord.networkId = 0x1234;
    aRecord.nodeId = 1; bRecord.nodeId = 2; cRecord.nodeId = 3;
    aRecord.roles = staticMode ? 6 : 4;
    bRecord.roles = 1; cRecord.roles = 4;
    aRecord.recordVersion = bRecord.recordVersion = cRecord.recordVersion = 1;
    std::copy(aPublic, aPublic + 32, aRecord.publicSigningKey);
    std::copy(bPublic, bPublic + 32, bRecord.publicSigningKey);
    std::copy(cPublic, cPublic + 32, cRecord.publicSigningKey);
    signRecord(aRecord, rootPrivate);
    signRecord(bRecord, rootPrivate);
    signRecord(cRecord, rootPrivate);
    administratorKey = &aPrivate;
    std::uint8_t aRandomByte = 1, cRandomByte = 91;
    lmcp::RandomSource aRandom(randomBytes, &aRandomByte), cRandom(randomBytes, &cRandomByte);
    lmcp::KnownIdentity aKnown[2]{}, bKnown[2]{}, cKnown[2]{};
    lmcp::IdentityStore aStore(aKnown, 2), bStore(bKnown, 2), cStore(cKnown, 2);
    lmcp::AuthenticationAttempt aAuth(aRecord, aPrivate, rootPublic, aRandom, aStore);
    lmcp::AuthenticationAttempt cAuth(cRecord, cPrivate, rootPublic, cRandom, cStore);
    std::uint8_t aWindow[4]{}, cWindow[4]{};
    lmcp::Session aSession(aWindow, sizeof(aWindow)), cSession(cWindow, sizeof(cWindow));
    StoredStatic aSaved{}, bSaved{}, cSaved{};
    lmcp::StaticCounterRecord aCounters[4]{}, bCounters[4]{}, cCounters[4]{};
    lmcp::StaticRouteState aStatic(aCounters, 4, 0, saveStatic, &aSaved);
    lmcp::StaticRouteState bStatic(bCounters, 4, 0, saveStatic, &bSaved);
    lmcp::StaticRouteState cStatic(cCounters, 4, 0, saveStatic, &cSaved);
    lmcp::Node a(1, 0x1234, 2, aRoutes, 3, aSeen, 12, 10000, aStored,
                 saveSequence, &aStored, &aSession, 1, nullptr, nullptr, &aAuth,
                 &aStore, rootPublic, &aRecord, staticMode ? &aStatic : nullptr);
    lmcp::Node b(2, 0x1234, 2, bRoutes, 3, bSeen, 12, 10000, bStored,
                 saveSequence, &bStored, nullptr, 0, nullptr, nullptr, nullptr,
                 &bStore, rootPublic, &bRecord, staticMode ? &bStatic : nullptr);
    lmcp::Node c(3, 0x1234, 2, cRoutes, 3, cSeen, 12, 10000, cStored,
                 saveSequence, &cStored, &cSession, 1, nullptr, nullptr, &cAuth,
                 &cStore, rootPublic, &cRecord, staticMode ? &cStatic : nullptr);
    if (!a.start(0, 0) || !b.start(0, 0) || !c.start(0, 0)) return 1;
    nodes = {&a, &b, &c};
    if (benchMode && (!a.ignore(3) || !c.ignore(1))) return 1;

    lmcp::MessengerSettings settings = lmcp::defaultMessengerSettings();
    settings.responseWait = 5000;
    settings.publishDataEvery = 3;
    lmcp::OfferedTopic aTopics[1]{}, cTopics[2]{};
    lmcp::OutstandingRequest aRequests[2]{}, cRequests[1]{};
    lmcp::PublisherSubscription aPublished[1]{}, cPublished[2]{};
    lmcp::SubscriberSubscription aSubscribed[2]{}, cSubscribed[1]{};
    lmcp::Messenger aMessenger(a, messengerTransmit, &endpointIndex[0], messageEvent, nullptr,
                               aTopics, 1, aRequests, 2, aPublished, 1, aSubscribed, 2, settings);
    lmcp::Messenger cMessenger(c, messengerTransmit, &endpointIndex[2], nullptr, nullptr,
                               cTopics, 2, cRequests, 1, cPublished, 2, cSubscribed, 1, settings);
    if (messagingMode) {
        if (!cMessenger.offer("battery", answerBattery, nullptr, nullptr) ||
            !cMessenger.offer("telemetry", nullptr, publishTelemetry, nullptr)) return 1;
        messengers = {&aMessenger, nullptr, &cMessenger};
    }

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
    tx.spreadingFactor = spreadingFactor;
    tx.bandwidthHz = bandwidth;
    tx.codingRate = CodingRate::CR_4_5;
    tx.lowDataRateOptimize = false;
    tx.preambleLenSymb = 8;
    tx.implicitHeader = false;
    tx.crcEnabled = true;

    if (staticMode) {
        Simulator::Schedule(Seconds(1), &installStaticRoute);
        Simulator::Schedule(Seconds(8), &beginAuthentication);
    } else {
        lmcp::OutgoingPacket request{};
        if (!a.requestRoute(3, 2, 0, request)) return 1;
        std::vector<uint8_t> first(request.bytes, request.bytes + request.size);
        Simulator::Schedule(Seconds(1), &transmit, 0u, first);
        if (secureMode) Simulator::Schedule(Seconds(8), &beginAuthentication);
    }
    Simulator::Stop(Seconds(messagingMode ? 50 : secureMode || staticMode ? 30 : 8));
    Simulator::Run();
    Simulator::Destroy();

    const bool routed = !cHeardA && cReceivedRequest && aReceivedReply && cAcked && bAcked &&
        aStored == 1 && cStored == 5 &&
        a.routes().select(3) != nullptr && a.routes().select(3)->nextHopId == 2 &&
        b.routes().select(3) != nullptr && b.routes().select(3)->nextHopId == 3 &&
        b.routes().select(1) != nullptr && b.routes().select(1)->nextHopId == 1 &&
        c.routes().select(1) != nullptr && c.routes().select(1)->nextHopId == 2;
    const auto* aToC = a.routes().find(3, lmcp::RouteType::Static);
    const auto* bToC = b.routes().find(3, lmcp::RouteType::Static);
    const auto* bToA = b.routes().find(1, lmcp::RouteType::Static);
    const auto* cToA = c.routes().find(1, lmcp::RouteType::Static);
    const bool staticPassed = !cHeardA && !cReceivedRequest &&
        aToC != nullptr && aToC->nextHopId == 2 && aToC->hopCount == 2 &&
        bToC != nullptr && bToC->nextHopId == 3 &&
        bToA != nullptr && bToA->nextHopId == 1 &&
        cToA != nullptr && cToA->nextHopId == 2 && cToA->hopCount == 2 &&
        aSaved.ownCounter == 1 && aAuthenticated && cAuthenticated &&
        cReceivedPing && aGotPong && bForwardedPing && bForwardedPong && !sendFailed;
    // Renewed at least once, some updates as DATAI, none lost, and nothing after unsubscribing.
    const bool messagingPassed = routed && aAuthenticated && cAuthenticated && aGotBattery &&
        aUpdates == 5 && aLost == 0 && cSubscribes >= 2 && cDataiSent >= 1 &&
        aGotUnsubscribeAnswer && aUpdatesAfterUnsubscribe == 0 && !sendFailed;
    if (messagingMode) {
        std::cout << "SUMMARY: battery " << (aGotBattery ? "ok" : "missing") << ", updates " << aUpdates
                  << ", lost " << aLost << ", SUBSCRIBE at C " << cSubscribes
                  << ", DATAI from C " << cDataiSent << ", unsubscribe answered "
                  << (aGotUnsubscribeAnswer ? "yes" : "no") << ", updates after unsubscribe "
                  << aUpdatesAfterUnsubscribe << '\n';
        std::cout << (messagingPassed ? "PASS: request, subscription, renewal and unsubscribe crossed A -> B -> C\n"
                                      : "FAIL: application messaging did not complete\n");
        messengers = {};
        return messagingPassed ? 0 : 1;
    }
    const bool passed = staticMode ? staticPassed : routed && (!secureMode ||
        (aAuthenticated && cAuthenticated && relayForwardedData && cReceivedData &&
         aGotDeliveryAck && !sendFailed));
    std::cout << (passed ? (staticMode ? "PASS: static routes carried PING and PONG across A -> B -> C\n"
                        : secureMode ? "PASS: live LMCP authentication and DATA crossed A -> B -> C\n"
                                     : "PASS: live LMCP nodes discovered A -> B -> C\n")
                         : (staticMode ? "FAIL: static routes or PING/PONG did not complete\n"
                         : secureMode ? "FAIL: live LMCP secure exchange did not complete\n"
                                      : "FAIL: live route discovery did not complete\n"));
    return passed ? 0 : 1;
}
