#include "LMCP.h"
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
    if (destination == 2 && result.hopAcknowledged) cAcked = true;
    if (destination == 1 && result.hopAcknowledged) bAcked = true;
    for (unsigned i = 0; i < result.outgoingCount; ++i) {
        std::vector<uint8_t> outgoing(outputs[i].bytes, outputs[i].bytes + outputs[i].size);
        Simulator::Schedule(MilliSeconds(300 * (i + 1)), &transmit, destination, outgoing);
    }
}

} // namespace

int main() {
    lmcp::RouteEntry aRoutes[3]{}, bRoutes[3]{}, cRoutes[3]{};
    lmcp::DuplicateRecord aSeen[12]{}, bSeen[12]{}, cSeen[12]{};
    std::uint32_t aStored = 0, bStored = 0, cStored = 4;
    lmcp::Node a(1, 0x1234, false, 2, aRoutes, 3, aSeen, 12, 10000, aStored,
                 saveSequence, &aStored);
    lmcp::Node b(2, 0x1234, true, 2, bRoutes, 3, bSeen, 12, 10000, bStored,
                 saveSequence, &bStored);
    lmcp::Node c(3, 0x1234, false, 2, cRoutes, 3, cSeen, 12, 10000, cStored,
                 saveSequence, &cStored);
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

    lmcp::OutgoingPacket request{};
    if (!a.requestRoute(3, 2, 0, request)) return 1;
    std::vector<uint8_t> first(request.bytes, request.bytes + request.size);
    Simulator::Schedule(Seconds(1), &transmit, 0u, first);
    Simulator::Stop(Seconds(8));
    Simulator::Run();
    Simulator::Destroy();

    const bool passed = !cHeardA && cReceivedRequest && aReceivedReply && cAcked && bAcked &&
        aStored == 1 && cStored == 5 &&
        a.routes().select(3) != nullptr && a.routes().select(3)->nextHopId == 2 &&
        b.routes().select(3) != nullptr && b.routes().select(3)->nextHopId == 3 &&
        b.routes().select(1) != nullptr && b.routes().select(1)->nextHopId == 1 &&
        c.routes().select(1) != nullptr && c.routes().select(1)->nextHopId == 2;
    std::cout << (passed ? "PASS: live LMCP nodes discovered A -> B -> C\n"
                         : "FAIL: live route discovery did not complete\n");
    return passed ? 0 : 1;
}
