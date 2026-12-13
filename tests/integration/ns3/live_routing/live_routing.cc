#include "LMCP.h"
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

void emit(unsigned interfaceId, Ptr<const Packet> packet, int source, int destination) {
    std::vector<uint8_t> bytes(packet->GetSize());
    packet->CopyData(bytes.data(), bytes.size());
    std::ostringstream line;
    line << "LMCP_CAPTURE " << interfaceId << ' ' << Simulator::Now().GetNanoSeconds()
         << ' ' << source << ' ' << destination << ' ';
    for (uint8_t byte : bytes)
        line << std::hex << std::setfill('0') << std::setw(2) << static_cast<unsigned>(byte);
    std::cout << line.str() << std::endl;
}

void receive(unsigned node) {
    radios[node]->ReceiveSingle(frequency, IQPolarity::UP, spreadingFactor, bandwidth, 20,
                                EndDeviceLoraPhy::RxTimeoutCallback());
}

void transmit(unsigned source, std::vector<uint8_t> bytes) {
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
    transmitters[packet->GetUid()] = source;
    emit(source == 0 ? 0 : 2, packet, static_cast<int>(source), -1);
}

void onReceive(unsigned destination, Ptr<const Packet> packet) {
    const auto sender = transmitters.find(packet->GetUid());
    const int source = sender == transmitters.end() ? -2 : static_cast<int>(sender->second);
    emit(destination == 1 ? 1 : 3, packet, source, static_cast<int>(destination));
    std::vector<uint8_t> bytes(packet->GetSize());
    packet->CopyData(bytes.data(), bytes.size());
    if (destination == 2 && source == 0) cHeardA = true;
    lmcp::OutgoingPacket outputs[2]{};
    std::uint8_t plaintext[lmcp::MAX_ENCRYPTED_BODY_SIZE]{};
    const std::uint32_t now = static_cast<std::uint32_t>(Simulator::Now().GetMilliSeconds());
    const auto result = nodes[destination]->receive(bytes.data(), bytes.size(), now, false,
                                                     outputs, plaintext, sizeof(plaintext));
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
    command.Parse(argc, argv);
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

    auto loss = CreateObject<RangePropagationLossModel>();
    loss->SetAttribute("MaxRange", DoubleValue(150));
    auto delay = CreateObject<ConstantSpeedPropagationDelayModel>();
    auto channel = CreateObject<LoraChannel>(loss, delay);
    for (unsigned i = 0; i < radios.size(); ++i) {
        radios[i] = CreateObject<SimpleEndDeviceLoraPhy>();
        auto position = CreateObject<ConstantPositionMobilityModel>();
        position->SetPosition(Vector(i * 100.0, 0, 0));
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
    Simulator::Stop(Seconds(secureMode || staticMode ? 30 : 8));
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
