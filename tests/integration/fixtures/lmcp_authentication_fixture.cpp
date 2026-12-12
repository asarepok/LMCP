#include "internal/Authentication.h"
#include "internal/Messages.h"
#include "internal/Packet.h"
#include "internal/Security.h"
#include "internal/monocypher/monocypher-ed25519.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <vector>

namespace {

struct TestRandom {
    std::uint8_t next;
};

bool fillRandom(void* context, std::uint8_t* output, std::size_t size) {
    auto& random = *static_cast<TestRandom*>(context);
    for (std::size_t i = 0; i < size; ++i) output[i] = random.next++;
    return true;
}

lmcp::IdentityRecord makeRecord(std::uint16_t nodeId, const std::uint8_t* publicKey) {
    lmcp::IdentityRecord record{};
    record.networkId = 0x1234;
    record.nodeId = nodeId;
    record.recordVersion = 1;
    std::memcpy(record.publicSigningKey, publicKey, lmcp::SIGNING_PUBLIC_KEY_SIZE);
    return record;
}

void signRecord(lmcp::IdentityRecord& record, const std::uint8_t* rootPrivate) {
    std::uint8_t bytes[lmcp::IDENTITY_RECORD_SIZE];
    lmcp::writeIdentityRecord(record, bytes, sizeof(bytes));
    crypto_ed25519_sign(record.rootSignature, rootPrivate, bytes,
                        lmcp::IDENTITY_RECORD_SIZE - lmcp::ROOT_SIGNATURE_SIZE);
}

void writeId(std::uint8_t* bytes, std::uint16_t value) {
    bytes[0] = static_cast<std::uint8_t>(value >> 8);
    bytes[1] = static_cast<std::uint8_t>(value);
}

std::vector<std::uint8_t> plainPacket(lmcp::MessageType type, std::uint16_t source,
                                      std::uint16_t destination, std::uint16_t nextHop,
                                      std::uint16_t currentSender, std::uint16_t packetId,
                                      const std::uint8_t* body, std::size_t bodySize) {
    lmcp::PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(type);
    header.networkId = 0x1234;
    header.sourceId = source;
    header.destinationId = destination;
    header.nextHopId = nextHop;
    header.currentSenderId = currentSender;
    header.hopLimit = 3;
    header.packetId = packetId;
    std::vector<std::uint8_t> packet(lmcp::HEADER_SIZE + bodySize);
    if (!lmcp::writeHeader(header, packet.data(), packet.size()) ||
        (bodySize != 0 && body == nullptr)) return {};
    if (bodySize != 0) std::memcpy(packet.data() + lmcp::HEADER_SIZE, body, bodySize);
    return packet;
}

struct Event {
    int interfaceId;
    int source;
    int destination;
    std::vector<std::uint8_t> packet;
};

void emitPath(const std::vector<std::uint8_t>& original, bool forward,
              std::vector<Event>& events) {
    const int sourceRadio = forward ? 0 : 2;
    const int destinationRadio = forward ? 2 : 0;
    const std::uint16_t destinationId = forward ? 3 : 1;
    events.push_back({sourceRadio == 0 ? 0 : 2, sourceRadio, 1, original});
    events.push_back({1, sourceRadio, 1, original});

    auto forwarded = original;
    writeId(forwarded.data() + 8, destinationId);
    writeId(forwarded.data() + 10, 2);
    if (forwarded[12] > 0) --forwarded[12];
    events.push_back({2, 1, destinationRadio, forwarded});
    events.push_back({3, 1, destinationRadio, forwarded});
}

void printEvent(const Event& event) {
    std::cout << "AUTH_EVENT " << event.interfaceId << ' ' << event.source << ' '
              << event.destination << ' ';
    for (const auto byte : event.packet) {
        std::printf("%02x", static_cast<unsigned>(byte));
    }
    std::putchar('\n');
}

} // namespace

int main() {
    std::uint8_t rootSeed[32]{}, aliceSeed[32]{}, bobSeed[32]{};
    rootSeed[0] = 1; aliceSeed[0] = 2; bobSeed[0] = 3;
    std::uint8_t rootPrivate[64], rootPublic[32], alicePrivate[64], alicePublic[32], bobPrivate[64], bobPublic[32];
    crypto_ed25519_key_pair(rootPrivate, rootPublic, rootSeed);
    crypto_ed25519_key_pair(alicePrivate, alicePublic, aliceSeed);
    crypto_ed25519_key_pair(bobPrivate, bobPublic, bobSeed);

    auto aliceRecord = makeRecord(1, alicePublic);
    auto bobRecord = makeRecord(3, bobPublic);
    signRecord(aliceRecord, rootPrivate);
    signRecord(bobRecord, rootPrivate);
    TestRandom aliceRandom{1}, bobRandom{90};
    lmcp::RandomSource aliceSource(fillRandom, &aliceRandom), bobSource(fillRandom, &bobRandom);
    lmcp::KnownIdentity aliceEntries[2]{}, bobEntries[2]{};
    lmcp::IdentityStore aliceStore(aliceEntries, 2), bobStore(bobEntries, 2);
    lmcp::AuthenticationAttempt alice(aliceRecord, alicePrivate, rootPublic, aliceSource, aliceStore);
    lmcp::AuthenticationAttempt bob(bobRecord, bobPrivate, rootPublic, bobSource, bobStore);

    lmcp::AuthA authA{};
    lmcp::AuthRep authRep{};
    lmcp::AuthO authO{};
    if (!alice.start(3, authA) || !bob.respond(1, authA, authRep) ||
        !alice.finish(3, authRep, authO) || !bob.receiveFinish(1, authO)) return 1;

    std::uint8_t aliceWindow[lmcp::DEFAULT_COUNTER_WINDOW_BYTES]{}, bobWindow[lmcp::DEFAULT_COUNTER_WINDOW_BYTES]{};
    lmcp::Session aliceSession(aliceWindow, sizeof(aliceWindow)), bobSession(bobWindow, sizeof(bobWindow));
    lmcp::PacketHeader ackHeader{};
    ackHeader.messageType = static_cast<std::uint8_t>(lmcp::MessageType::ACK);
    ackHeader.networkId = 0x1234;
    ackHeader.sourceId = 3; ackHeader.destinationId = 1;
    ackHeader.nextHopId = 2; ackHeader.currentSenderId = 3;
    ackHeader.hopLimit = 3; ackHeader.packetId = 0x103;
    std::uint8_t ackPacket[lmcp::MAX_PACKET_SIZE]{};
    std::size_t ackSize = 0;
    if (!bob.confirmResponder(bobSession, ackHeader, 0x102, ackPacket, sizeof(ackPacket), ackSize)) return 1;

    std::uint8_t authABody[lmcp::AUTHA_BODY_SIZE], authRepBody[lmcp::AUTHREP_BODY_SIZE], authOBody[lmcp::AUTHO_BODY_SIZE];
    if (!lmcp::writeAuthA(authA, authABody, sizeof(authABody)) ||
        !lmcp::writeAuthRep(authRep, authRepBody, sizeof(authRepBody)) ||
        !lmcp::writeAuthO(authO, authOBody, sizeof(authOBody))) return 1;
    std::vector<Event> events;
    emitPath(plainPacket(lmcp::MessageType::AUTHA, 1, 3, 2, 1, 0x100,
                         authABody, sizeof(authABody)), true, events);
    emitPath(plainPacket(lmcp::MessageType::AUTHREP, 3, 1, 2, 3, 0x101,
                         authRepBody, sizeof(authRepBody)), false, events);
    emitPath(plainPacket(lmcp::MessageType::AUTHO, 1, 3, 2, 1, 0x102,
                         authOBody, sizeof(authOBody)), true, events);
    events.push_back({2, 2, 1, std::vector<std::uint8_t>(ackPacket, ackPacket + ackSize)});
    auto ackForwarded = events.back().packet;
    writeId(ackForwarded.data() + 8, 1);
    writeId(ackForwarded.data() + 10, 2);
    if (ackForwarded[12] > 0) --ackForwarded[12];
    events.push_back({1, 2, 1, ackForwarded});
    events.push_back({3, 1, 0, ackForwarded});
    for (const auto& event : events) printEvent(event);
    return 0;
}
