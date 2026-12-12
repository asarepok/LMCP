#include "ns3/core-module.h"
#include "ns3/lorawan-module.h"
#include "ns3/mobility-module.h"
#include "ns3/network-module.h"
#include "ns3/propagation-module.h"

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
std::vector<uint8_t> message;
std::vector<uint8_t> forwardedMessage;
Ptr<SimpleEndDeviceLoraPhy> relay;
LoraTxParameters tx;
std::array<Ptr<PcapFileWrapper>, 4> captures;
constexpr uint32_t userLinkType = 147;
bool extcap = false;
bool relayReceived = false;
bool destinationReceivedDirectly = false;
bool destinationReceivedForwarded = false;

std::map<uint64_t, uint32_t> transmissions;

void emitCapture(uint32_t interfaceId, Ptr<const Packet> packet, int source, int destination) {
    if (!extcap) return;
    std::vector<uint8_t> bytes(packet->GetSize());
    packet->CopyData(bytes.data(), bytes.size());
    std::ostringstream line;
    line << "LMCP_CAPTURE " << interfaceId << ' ' << Simulator::Now().GetNanoSeconds()
         << ' ' << source << ' ' << destination << ' ';
    for (uint8_t byte : bytes) {
        line << std::hex << std::setfill('0') << std::setw(2) << static_cast<unsigned>(byte);
    }
    std::cout << line.str() << std::endl;
}

void traceTransmit(uint32_t sender, Ptr<const Packet> packet, uint32_t) {
    const uint32_t interfaceId = sender == 0 ? 0 : 2;
    captures[interfaceId]->Write(Simulator::Now(), packet);
    emitCapture(interfaceId, packet, static_cast<int>(sender), -1);
    transmissions[packet->GetUid()] = sender;
}

void receive(Ptr<SimpleEndDeviceLoraPhy> radio) {
    radio->ReceiveSingle(frequency, IQPolarity::UP, spreadingFactor, bandwidth, 20,
                         EndDeviceLoraPhy::RxTimeoutCallback());
}

void transmit(Ptr<SimpleEndDeviceLoraPhy> radio, Ptr<Packet> packet) {
    radio->Send(packet, frequency, IQPolarity::UP, tx, 14);
}

void onRelayReceive(Ptr<const Packet> packet) {
    captures[1]->Write(Simulator::Now(), packet);
    const auto source = transmissions.find(packet->GetUid());
    emitCapture(1, packet, source == transmissions.end() ? -2 : static_cast<int>(source->second), 1);
    std::vector<uint8_t> bytes(message.size());
    if (packet->GetSize() != bytes.size()) return;
    packet->CopyData(bytes.data(), bytes.size());
    if (bytes != message) return;
    relayReceived = true;
    std::cout << "B received A's packet\n";
    // This is test forwarding, not the LMCP routing implementation.
    if (bytes.size() >= 15 && bytes[0] == 1) {
        if (bytes[12] <= 1) return;
        if (bytes[8] != 0xff || bytes[9] != 0xff) { bytes[8] = 0; bytes[9] = 3; }
        bytes[10] = 0; bytes[11] = 2;
        --bytes[12];
        if (bytes[1] == 0x06 && bytes.size() == 22) ++bytes[21];
    }
    forwardedMessage = bytes;
    Simulator::Schedule(Seconds(2) - Simulator::Now() + MilliSeconds(1),
                        &transmit, relay, Create<Packet>(bytes.data(), bytes.size()));
}

void onDestinationReceive(Ptr<const Packet> packet) {
    captures[3]->Write(Simulator::Now(), packet);
    const auto source = transmissions.find(packet->GetUid());
    emitCapture(3, packet, source == transmissions.end() ? -2 : static_cast<int>(source->second), 2);
    std::vector<uint8_t> bytes(message.size());
    if (packet->GetSize() != bytes.size()) return;
    packet->CopyData(bytes.data(), bytes.size());
    if (Simulator::Now() < Seconds(2)) {
        if (bytes != message) return;
        destinationReceivedDirectly = true;
        std::cout << "C received A directly (unexpected)\n";
    } else {
        if (bytes != forwardedMessage) return;
        destinationReceivedForwarded = true;
        std::cout << "C received the packet forwarded by B\n";
    }
}
}

int main(int argc, char* argv[]) {
    CommandLine arguments;
    std::string payloadHex;
    arguments.AddValue("extcap", "Send packet events to Wireshark", extcap);
    arguments.AddValue("payload", "Hexadecimal packet bytes", payloadHex);
    arguments.Parse(argc, argv);
    if (!payloadHex.empty()) {
        if (payloadHex.size() % 2 != 0 || payloadHex.size() > 510 ||
            payloadHex.find_first_not_of("0123456789abcdefABCDEF") != std::string::npos) {
            std::cerr << "Invalid packet bytes\n";
            return 1;
        }
        message.clear();
        for (std::size_t i = 0; i < payloadHex.size(); i += 2) {
            message.push_back(static_cast<uint8_t>(std::stoul(payloadHex.substr(i, 2), nullptr, 16)));
        }
    }
    if (message.empty()) {
        std::cerr << "A packet payload is required\n";
        return 1;
    }
    const std::array<const char*, 4> captureNames = {
        "node-a-tx.pcap", "node-b-rx.pcap", "node-b-tx.pcap", "node-c-rx.pcap"};
    for (std::size_t i = 0; i < captures.size(); ++i) {
        captures[i] = CreateObject<PcapFileWrapper>();
        captures[i]->Open(captureNames[i], std::ios::out);
        if (captures[i]->Fail()) {
            std::cerr << "Could not open " << captureNames[i] << '\n';
            return 1;
        }
        captures[i]->Init(userLinkType, 65535);
        if (captures[i]->Fail()) {
            std::cerr << "Could not initialize " << captureNames[i] << '\n';
            return 1;
        }
    }

    auto loss = CreateObject<RangePropagationLossModel>();
    loss->SetAttribute("MaxRange", DoubleValue(150));
    auto delay = CreateObject<ConstantSpeedPropagationDelayModel>();
    auto channel = CreateObject<LoraChannel>(loss, delay);

    std::array<Ptr<SimpleEndDeviceLoraPhy>, 3> radios;
    for (std::size_t i = 0; i < radios.size(); ++i) {
        radios[i] = CreateObject<SimpleEndDeviceLoraPhy>();
        auto position = CreateObject<ConstantPositionMobilityModel>();
        position->SetPosition(Vector(i * 100.0, 0, 0));
        radios[i]->SetMobility(position);
        radios[i]->SetChannel(channel);
        channel->Add(radios[i]);
    }

    relay = radios[1];
    radios[0]->TraceConnectWithoutContext("StartSending", MakeBoundCallback(&traceTransmit, 0u));
    radios[1]->TraceConnectWithoutContext("StartSending", MakeBoundCallback(&traceTransmit, 1u));
    relay->SetReceiveOkCallback(MakeCallback(&onRelayReceive));
    radios[2]->SetReceiveOkCallback(MakeCallback(&onDestinationReceive));

    tx.spreadingFactor = spreadingFactor;
    tx.bandwidthHz = bandwidth;
    tx.codingRate = CodingRate::CR_4_5;
    tx.lowDataRateOptimize = false;
    tx.preambleLenSymb = 8;
    tx.implicitHeader = false;
    tx.crcEnabled = true;

    Simulator::Schedule(Seconds(1), &receive, radios[1]);
    Simulator::Schedule(Seconds(1), &receive, radios[2]);
    Simulator::Schedule(Seconds(1) + MilliSeconds(1), &transmit, radios[0],
                        Create<Packet>(message.data(), message.size()));
    Simulator::Schedule(Seconds(2), &receive, radios[2]);
    Simulator::Stop(Seconds(3));
    Simulator::Run();
    Simulator::Destroy();

    for (std::size_t i = 0; i < captures.size(); ++i) {
        captures[i]->Close();
        if (captures[i]->Fail()) {
            std::cerr << "Could not write " << captureNames[i] << '\n';
            return 1;
        }
    }

    const bool passed = relayReceived && !destinationReceivedDirectly && destinationReceivedForwarded;
    std::cout << "Wireshark captures: node-a-tx.pcap, node-b-rx.pcap, "
                 "node-b-tx.pcap, node-c-rx.pcap\n";
    std::cout << (passed ? "PASS: A -> B -> C; A cannot reach C directly\n"
                         : "FAIL: direct LoRa test did not meet its checks\n");
    return passed ? 0 : 1;
}
