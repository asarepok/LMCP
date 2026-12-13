#include "internal/PacketProcessor.h"
#include "internal/Messages.h"
#include "unity.h"

#include <array>
#include <cstdint>
#include <cstring>

namespace {

std::array<std::uint8_t, lmcp::HEADER_SIZE + lmcp::RREQ_BODY_SIZE> makeRequest(std::uint16_t source,
                                                                                std::uint16_t packetId,
                                                                                std::uint16_t nextHop) {
    std::array<std::uint8_t, lmcp::HEADER_SIZE + lmcp::RREQ_BODY_SIZE> packet{};
    lmcp::PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(lmcp::MessageType::RREQ);
    header.networkId = 0x1234;
    header.sourceId = source;
    header.destinationId = 0xffff;
    header.nextHopId = nextHop;
    header.currentSenderId = source;
    header.hopLimit = 3;
    header.packetId = packetId;
    const lmcp::Rreq body{3, 1, 0};
    TEST_ASSERT_TRUE(lmcp::writeHeader(header, packet.data(), packet.size()));
    TEST_ASSERT_TRUE(lmcp::writeRreq(body, packet.data() + lmcp::HEADER_SIZE,
                                     packet.size() - lmcp::HEADER_SIZE));
    return packet;
}

std::array<std::uint8_t, 32> makeData(std::uint16_t source, std::uint16_t packetId,
                                      std::uint16_t nextHop) {
    std::array<std::uint8_t, 32> packet{};
    lmcp::PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(lmcp::MessageType::DATA);
    header.networkId = 0x1234;
    header.sourceId = source;
    header.destinationId = 3;
    header.nextHopId = nextHop;
    header.currentSenderId = source;
    header.hopLimit = 3;
    header.packetId = packetId;
    TEST_ASSERT_TRUE(lmcp::writeHeader(header, packet.data(), packet.size()));
    return packet;
}

std::array<std::uint8_t, 20> makeReply(std::uint16_t source, std::uint16_t packetId,
                                       std::uint16_t nextHop) {
    std::array<std::uint8_t, 20> packet{};
    lmcp::PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(lmcp::MessageType::RREP);
    header.networkId = 0x1234;
    header.sourceId = source;
    header.destinationId = 3;
    header.nextHopId = nextHop;
    header.currentSenderId = source;
    header.hopLimit = 3;
    header.packetId = packetId;
    TEST_ASSERT_TRUE(lmcp::writeHeader(header, packet.data(), packet.size()));
    return packet;
}

void test_receive_checks_format_and_next_hop_before_duplicates() {
    lmcp::DuplicateRecord records[2]{};
    lmcp::DuplicateCache cache(records, 2, 100);
    lmcp::PacketHeader header{};
    auto packet = makeRequest(1, 7, 0xffff);
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(packet.data(), packet.size(), 0x1234, 2, header)
                     == lmcp::ReceiveCheckResult::Accepted);
    cache.remember(header, 0);
    TEST_ASSERT_TRUE(cache.contains(header, 1));
    auto wrongHop = makeData(1, 8, 2);
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(wrongHop.data(), wrongHop.size(), 0x1234, 3, header)
                     == lmcp::ReceiveCheckResult::WrongNextHop);
    auto broadcastHop = makeReply(1, 9, 0xffff);
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(broadcastHop.data(), broadcastHop.size(), 0x1234, 3, header)
                     == lmcp::ReceiveCheckResult::WrongNextHop);
    auto invalidBroadcast = makeReply(1, 10, 2);
    invalidBroadcast[6] = 0xff;
    invalidBroadcast[7] = 0xff;
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(invalidBroadcast.data(), invalidBroadcast.size(), 0x1234, 2, header)
                     == lmcp::ReceiveCheckResult::WrongNextHop);
    packet[0] = 0x7e;
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(packet.data(), packet.size(), 0x1234, 2, header)
                     == lmcp::ReceiveCheckResult::InvalidPacket);
}

void test_duplicate_cache_replaces_oldest_fixed_entry() {
    lmcp::DuplicateRecord records[2]{};
    lmcp::DuplicateCache cache(records, 2, 10);
    lmcp::PacketHeader header{};
    auto first = makeRequest(1, 1, 0xffff);
    auto second = makeRequest(1, 2, 0xffff);
    auto third = makeRequest(1, 3, 0xffff);
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(first.data(), first.size(), 0x1234, 2, header)
                     == lmcp::ReceiveCheckResult::Accepted);
    cache.remember(header, 0);
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(second.data(), second.size(), 0x1234, 2, header)
                     == lmcp::ReceiveCheckResult::Accepted);
    cache.remember(header, 0);
    TEST_ASSERT_TRUE(lmcp::checkReceivedPacket(third.data(), third.size(), 0x1234, 2, header)
                     == lmcp::ReceiveCheckResult::Accepted);
    cache.remember(header, 0);
    TEST_ASSERT_TRUE(cache.contains(header, 0));
    lmcp::PacketHeader firstHeader{};
    TEST_ASSERT_TRUE(lmcp::readHeader(first.data(), first.size(), firstHeader));
    TEST_ASSERT_TRUE(!cache.contains(firstHeader, 0));

    cache.remember(firstHeader, 20);
    TEST_ASSERT_TRUE(!cache.contains(firstHeader, 30));
}

void test_expired_slot_does_not_evict_fresh_duplicate() {
    lmcp::DuplicateRecord records[3]{};
    lmcp::DuplicateCache cache(records, 3, 10);
    lmcp::PacketHeader a{}, b{}, c{}, d{}, e{};
    a.sourceId = b.sourceId = c.sourceId = d.sourceId = e.sourceId = 1;
    a.packetId = 1; b.packetId = 2; c.packetId = 3; d.packetId = 4; e.packetId = 5;
    cache.remember(a, 0);
    cache.remember(b, 5);
    cache.remember(c, 5);
    cache.remember(d, 11);
    cache.remember(e, 11);
    TEST_ASSERT_TRUE(cache.contains(d, 11));
    TEST_ASSERT_TRUE(cache.contains(e, 11));
    TEST_ASSERT_FALSE(cache.contains(a, 11));
    cache.clear();
    cache.remember(a, 0xfffffffcu);
    TEST_ASSERT_TRUE(cache.contains(a, 2));
    TEST_ASSERT_FALSE(cache.contains(a, 6));
    TEST_ASSERT_FALSE(cache.contains(a, 0xfffffffcu));
}

void test_packet_id_allocator_waits_after_restart_and_wrap() {
    lmcp::PacketIdAllocator allocator;
    std::uint16_t packetId = 0;
    TEST_ASSERT_FALSE(allocator.allocate(0, packetId));
    TEST_ASSERT_TRUE(allocator.start(100, 10));
    TEST_ASSERT_FALSE(allocator.allocate(109, packetId));
    TEST_ASSERT_TRUE(allocator.allocate(110, packetId));
    TEST_ASSERT_EQUAL_HEX16(0, packetId);
    TEST_ASSERT_TRUE(allocator.allocate(111, packetId));
    TEST_ASSERT_EQUAL_HEX16(1, packetId);
    allocator.reset();
    TEST_ASSERT_TRUE(allocator.start(0, 10));
    TEST_ASSERT_TRUE(allocator.allocate(10, packetId));
    TEST_ASSERT_TRUE(allocator.allocate(0x8000000aU, packetId));

    lmcp::PacketIdAllocator wrapping(0xffff);
    TEST_ASSERT_TRUE(wrapping.start(0, 100));
    TEST_ASSERT_TRUE(wrapping.allocate(100, packetId));
    TEST_ASSERT_EQUAL_HEX16(0xffff, packetId);
    TEST_ASSERT_FALSE(wrapping.allocate(199, packetId));
    TEST_ASSERT_TRUE(wrapping.allocate(200, packetId));
    TEST_ASSERT_EQUAL_HEX16(0, packetId);
    wrapping.reset();
    TEST_ASSERT_FALSE(wrapping.allocate(101, packetId));
    TEST_ASSERT_FALSE(wrapping.start(0, 0x80000000u));
    lmcp::PacketIdAllocator clockWrap;
    TEST_ASSERT_TRUE(clockWrap.start(0xfffffffcu, 10));
    TEST_ASSERT_FALSE(clockWrap.allocate(5, packetId));
    TEST_ASSERT_TRUE(clockWrap.allocate(6, packetId));
}

struct SavedPosition {
    std::uint16_t value;
    unsigned saves;
    bool fail;
};

bool savePosition(void* context, std::uint16_t resumeAt) {
    auto& saved = *static_cast<SavedPosition*>(context);
    if (saved.fail) return false;
    saved.value = resumeAt;
    ++saved.saves;
    return true;
}

void test_packet_id_allocator_resumes_without_waiting() {
    SavedPosition saved{0, 0, false};
    std::uint16_t packetId = 0;
    lmcp::PacketIdAllocator allocator;
    TEST_ASSERT_FALSE(allocator.resume(0, 20000, 0, nullptr, nullptr));
    // The saved position lets the node send at once; the block is saved first.
    TEST_ASSERT_TRUE(allocator.resume(0, 20000, 0x0400, savePosition, &saved));
    TEST_ASSERT_TRUE(allocator.allocate(0, packetId));
    TEST_ASSERT_EQUAL_HEX16(0x0400, packetId);
    TEST_ASSERT_EQUAL_HEX16(0x0800, saved.value);
    TEST_ASSERT_EQUAL_UINT(1, saved.saves);
    for (unsigned i = 1; i < lmcp::PACKET_ID_BLOCK; ++i) TEST_ASSERT_TRUE(allocator.allocate(1, packetId));
    TEST_ASSERT_EQUAL_HEX16(0x07ff, packetId);
    TEST_ASSERT_EQUAL_UINT(1, saved.saves);
    TEST_ASSERT_TRUE(allocator.allocate(2, packetId));
    TEST_ASSERT_EQUAL_HEX16(0x0800, packetId);
    TEST_ASSERT_EQUAL_HEX16(0x0c00, saved.value);

    // A restart continues after every ID that could have been used.
    lmcp::PacketIdAllocator restarted;
    TEST_ASSERT_TRUE(restarted.resume(5, 20000, saved.value, savePosition, &saved));
    TEST_ASSERT_TRUE(restarted.allocate(5, packetId));
    TEST_ASSERT_EQUAL_HEX16(0x0c00, packetId);

    // Without a saved position, no ID is given out.
    SavedPosition failing{0, 0, true};
    lmcp::PacketIdAllocator unsaved;
    TEST_ASSERT_TRUE(unsaved.resume(0, 20000, 0, savePosition, &failing));
    TEST_ASSERT_FALSE(unsaved.allocate(0, packetId));
    TEST_ASSERT_TRUE(unsaved.saveFailed());
    failing.fail = false;
    TEST_ASSERT_TRUE(unsaved.allocate(1, packetId));
    TEST_ASSERT_FALSE(unsaved.saveFailed());
    TEST_ASSERT_EQUAL_HEX16(0, packetId);

    // The position wraps with the 16-bit counter.
    SavedPosition high{0, 0, false};
    lmcp::PacketIdAllocator wrapping;
    TEST_ASSERT_TRUE(wrapping.resume(0, 20000, 0xfc00, savePosition, &high));
    TEST_ASSERT_TRUE(wrapping.allocate(0, packetId));
    TEST_ASSERT_EQUAL_HEX16(0x0000, high.value);
}

bool rejectControl(void*, const lmcp::PacketHeader&, const std::uint8_t*, std::size_t) {
    return false;
}

bool validFlags(const std::uint8_t* body, std::size_t size) {
    lmcp::Data data{};
    return lmcp::readData(body, size, data);
}

void test_invalid_authenticated_flags_leave_replay_window_unchanged() {
    const std::uint8_t key[16]{}, value[8]{};
    std::uint8_t storage[4]{};
    lmcp::CounterWindow window(storage, sizeof(storage));
    auto headerBytes = makeData(1, 30, 3);
    std::uint8_t packet[64]{};
    std::memcpy(packet, headerBytes.data(), lmcp::HEADER_SIZE);
    const std::uint8_t invalidBody[] = {4};  // reserved Flags bit 2
    std::size_t packetSize = 0, plainSize = 0;
    std::uint32_t counter = 99;
    std::uint8_t plain[4]{};
    TEST_ASSERT_TRUE(lmcp::encryptPacket(key, value, 0, invalidBody, 1,
                                        packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(lmcp::decryptTrackedPacket(key, value, window, packet, packetSize,
        plain, sizeof(plain), plainSize, counter, validFlags) == lmcp::ProtectedPacketResult::Invalid);
    const std::uint8_t validBody[] = {1};
    TEST_ASSERT_TRUE(lmcp::encryptPacket(key, value, 0, validBody, 1,
                                        packet, sizeof(packet), packetSize));
    TEST_ASSERT_TRUE(lmcp::decryptTrackedPacket(key, value, window, packet, packetSize,
        plain, sizeof(plain), plainSize, counter, validFlags) == lmcp::ProtectedPacketResult::Accepted);
}

void test_processing_checks_security_before_duplicates() {
    lmcp::DuplicateRecord records[2]{};
    lmcp::DuplicateCache cache(records, 2, 100);
    lmcp::PacketHeader header{};
    std::uint8_t body[8]{};
    std::size_t bodySize = 99;
    auto request = makeRequest(1, 7, 0xffff);
    TEST_ASSERT_TRUE(lmcp::processReceivedPacket(request.data(), request.size(), 0x1234, 2, 1,
        cache, nullptr, nullptr, nullptr, header, body, sizeof(body), bodySize) == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_TRUE(cache.contains(header, 1));
    TEST_ASSERT_TRUE(lmcp::processReceivedPacket(request.data(), request.size(), 0x1234, 2, 2,
        cache, nullptr, nullptr, nullptr, header, body, sizeof(body), bodySize) == lmcp::ProcessResult::Repeated);
    // AUTHA has a larger fixed body; a correctly sized packet reaches the control verifier.
    std::array<std::uint8_t, 134> authPacket{};
    lmcp::PacketHeader authHeader = header;
    authHeader.messageType = static_cast<std::uint8_t>(lmcp::MessageType::AUTHA);
    authHeader.destinationId = 2;
    authHeader.nextHopId = 2;
    authHeader.packetId = 7;
    TEST_ASSERT_TRUE(lmcp::writeHeader(authHeader, authPacket.data(), authPacket.size()));
    TEST_ASSERT_TRUE(lmcp::processReceivedPacket(authPacket.data(), authPacket.size(), 0x1234, 2, 3,
        cache, nullptr, rejectControl, nullptr, header, body, sizeof(body), bodySize)
        == lmcp::ProcessResult::SecurityFailed);
    TEST_ASSERT_TRUE(cache.contains(authHeader, 3));
    auto transitAuth = authPacket;
    transitAuth[8] = 0;
    transitAuth[9] = 2;
    transitAuth[6] = 0;
    transitAuth[7] = 3;
    transitAuth[14] = 8;
    TEST_ASSERT_TRUE(lmcp::processReceivedPacket(transitAuth.data(), transitAuth.size(), 0x1234, 2, 3,
        cache, nullptr, nullptr, nullptr, header, body, sizeof(body), bodySize)
        == lmcp::ProcessResult::Accepted);
    auto encrypted = makeData(1, 9, 2);
    TEST_ASSERT_TRUE(lmcp::processReceivedPacket(encrypted.data(), encrypted.size(), 0x1234, 3, 3,
        cache, nullptr, nullptr, nullptr, header, body, sizeof(body), bodySize)
        == lmcp::ProcessResult::WrongNextHop);
    TEST_ASSERT_TRUE(lmcp::processReceivedPacket(encrypted.data(), encrypted.size(), 0x1234, 2, 3,
        cache, nullptr, nullptr, nullptr, header, body, sizeof(body), bodySize)
        == lmcp::ProcessResult::Accepted);
    TEST_ASSERT_TRUE(cache.contains(header, 3));
    auto localEncrypted = makeData(1, 10, 3);
    TEST_ASSERT_TRUE(lmcp::processReceivedPacket(localEncrypted.data(), localEncrypted.size(), 0x1234, 3, 4,
        cache, nullptr, nullptr, nullptr, header, body, sizeof(body), bodySize)
        == lmcp::ProcessResult::MissingSession);
    lmcp::PacketHeader missingHeader{};
    TEST_ASSERT_TRUE(lmcp::readHeader(localEncrypted.data(), localEncrypted.size(), missingHeader));
    TEST_ASSERT_FALSE(cache.contains(missingHeader, 4));
    std::array<std::uint8_t, 33> broadcastAck{};
    lmcp::PacketHeader ackHeader = missingHeader;
    ackHeader.messageType = static_cast<std::uint8_t>(lmcp::MessageType::ACK);
    ackHeader.destinationId = 0xffff;
    ackHeader.nextHopId = 0xffff;
    ackHeader.packetId = 11;
    TEST_ASSERT_TRUE(lmcp::writeHeader(ackHeader, broadcastAck.data(), broadcastAck.size()));
    TEST_ASSERT_TRUE(lmcp::processReceivedPacket(broadcastAck.data(), broadcastAck.size(), 0x1234, 3, 4,
        cache, nullptr, nullptr, nullptr, header, body, sizeof(body), bodySize)
        == lmcp::ProcessResult::InvalidPacket);
    TEST_ASSERT_FALSE(cache.contains(ackHeader, 4));
}

void test_repeated_data_actions() {
    lmcp::PacketHeader header{};
    header.messageType = static_cast<std::uint8_t>(lmcp::MessageType::DATA);
    header.destinationId = 3;
    const std::uint8_t requested[] = {1, 42};
    auto first = lmcp::packetActions(lmcp::ProcessResult::Accepted, header, 3,
                                     requested, sizeof(requested), false);
    TEST_ASSERT_TRUE(first.process);
    TEST_ASSERT_TRUE(first.sendAck);
    TEST_ASSERT_TRUE(first.sendHack);
    auto repeat = lmcp::packetActions(lmcp::ProcessResult::Repeated, header, 3,
                                      requested, sizeof(requested), false);
    TEST_ASSERT_FALSE(repeat.process);
    TEST_ASSERT_TRUE(repeat.sendAck);
    TEST_ASSERT_TRUE(repeat.sendHack);
    header.messageType = static_cast<std::uint8_t>(lmcp::MessageType::DATAI);
    repeat = lmcp::packetActions(lmcp::ProcessResult::Repeated, header, 3,
                                 requested, sizeof(requested), false);
    TEST_ASSERT_TRUE(repeat.sendAck);
    TEST_ASSERT_FALSE(repeat.sendHack);
    header.messageType = static_cast<std::uint8_t>(lmcp::MessageType::DATA);
    repeat = lmcp::packetActions(lmcp::ProcessResult::Repeated, header, 2,
                                 nullptr, 0, false);
    TEST_ASSERT_TRUE(repeat.forward);
    TEST_ASSERT_TRUE(repeat.sendHack);
    repeat = lmcp::packetActions(lmcp::ProcessResult::Repeated, header, 2,
                                 nullptr, 0, true);
    TEST_ASSERT_FALSE(repeat.forward);
    header.messageType = static_cast<std::uint8_t>(lmcp::MessageType::RREP);
    repeat = lmcp::packetActions(lmcp::ProcessResult::Repeated, header, 2,
                                 nullptr, 0, false);
    TEST_ASSERT_FALSE(repeat.forward);
    TEST_ASSERT_TRUE(repeat.sendHack);
    first = lmcp::packetActions(lmcp::ProcessResult::Accepted, header, 2,
                                nullptr, 0, false);
    TEST_ASSERT_TRUE(first.process);
    TEST_ASSERT_TRUE(first.forward);
}

void test_hop_ack_and_exact_retry() {
    auto bytes = makeData(1, 42, 2);
    lmcp::PacketHeader sent{};
    TEST_ASSERT_TRUE(lmcp::readHeader(bytes.data(), bytes.size(), sent));
    lmcp::PacketIdAllocator ids;
    TEST_ASSERT_TRUE(ids.start(0, 0));
    std::uint8_t ack[19]{};
    std::size_t ackSize = 0;
    TEST_ASSERT_TRUE(lmcp::makeHopAck(sent, 2, 0x1234, ids, 0, ack, sizeof(ack), ackSize));
    TEST_ASSERT_EQUAL_UINT(19, ackSize);
    lmcp::PacketHeader reply{};
    TEST_ASSERT_TRUE(lmcp::readHeader(ack, ackSize, reply));
    TEST_ASSERT_TRUE(lmcp::matchesHopAck(sent, 2, reply, ack + 15, 4));
    TEST_ASSERT_FALSE(lmcp::matchesHopAck(sent, 3, reply, ack + 15, 4));
    ack[18] ^= 1;
    TEST_ASSERT_FALSE(lmcp::matchesHopAck(sent, 2, reply, ack + 15, 4));
    std::uint8_t saved[32]{}, retry[32]{};
    lmcp::PendingPacket pending(saved, sizeof(saved));
    TEST_ASSERT_TRUE(pending.store(bytes.data(), bytes.size()));
    std::size_t retrySize = 0;
    TEST_ASSERT_TRUE(pending.copy(retry, sizeof(retry), retrySize));
    TEST_ASSERT_EQUAL_UINT(bytes.size(), retrySize);
    TEST_ASSERT_EQUAL_MEMORY(bytes.data(), retry, retrySize);
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_receive_checks_format_and_next_hop_before_duplicates);
    RUN_TEST(test_duplicate_cache_replaces_oldest_fixed_entry);
    RUN_TEST(test_expired_slot_does_not_evict_fresh_duplicate);
    RUN_TEST(test_packet_id_allocator_waits_after_restart_and_wrap);
    RUN_TEST(test_packet_id_allocator_resumes_without_waiting);
    RUN_TEST(test_processing_checks_security_before_duplicates);
    RUN_TEST(test_repeated_data_actions);
    RUN_TEST(test_hop_ack_and_exact_retry);
    RUN_TEST(test_invalid_authenticated_flags_leave_replay_window_unchanged);
    return UNITY_END();
}
