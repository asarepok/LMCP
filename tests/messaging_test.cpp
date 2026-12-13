#include "Messaging.h"
#include "unity.h"

#include <cstring>

// Application messaging codec and topic values. See architecture.md §8.
namespace {

void test_topic_value_matches_specification_example() {
    // architecture.md §8.2: FNV-1a("telemetry") = 0xC0D0AF80, folded to 0x6F50.
    TEST_ASSERT_EQUAL_HEX16(0x6f50, lmcp::topicId("telemetry"));
    TEST_ASSERT_EQUAL_HEX16(0x811c ^ 0x9dc5, lmcp::topicId(""));
    // Case-insensitive for ASCII letters only (§8.2).
    TEST_ASSERT_EQUAL_HEX16(0x6f50, lmcp::topicId("Telemetry"));
    TEST_ASSERT_EQUAL_HEX16(0x6f50, lmcp::topicId("TELEMETRY"));
    TEST_ASSERT_NOT_EQUAL(lmcp::topicId("telemetry_1"), lmcp::topicId("telemetry-1"));
    // Two different names with the same value.
    TEST_ASSERT_EQUAL_HEX16(lmcp::topicId("gh"), lmcp::topicId("ne"));
}

void test_message_header_round_trip() {
    const std::uint8_t content[] = {0xaa, 0xbb, 0xcc};
    std::uint8_t buffer[lmcp::MAX_APPLICATION_DATA_SIZE];
    std::size_t size = 0;
    TEST_ASSERT_TRUE(lmcp::writeAppMessage({lmcp::MessageKind::Publish, 0x6f50, 7, content, 3},
                                           buffer, sizeof(buffer), size));
    const std::uint8_t expected[] = {0x04, 0x6f, 0x50, 0x07, 0xaa, 0xbb, 0xcc};
    TEST_ASSERT_EQUAL_UINT(sizeof(expected), size);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, buffer, size);
    lmcp::AppMessage read{};
    TEST_ASSERT_TRUE(lmcp::readAppMessage(buffer, size, read));
    TEST_ASSERT_TRUE(read.kind == lmcp::MessageKind::Publish);
    TEST_ASSERT_EQUAL_HEX16(0x6f50, read.topic);
    TEST_ASSERT_EQUAL_UINT8(7, read.token);
    TEST_ASSERT_EQUAL_UINT(3, read.size);
    TEST_ASSERT_EQUAL_PTR(buffer + 4, read.content);
}

void test_message_limits_and_invalid_input() {
    std::uint8_t content[lmcp::MAX_MESSAGE_CONTENT_SIZE + 1]{};
    std::uint8_t buffer[lmcp::MAX_APPLICATION_DATA_SIZE];
    std::size_t size = 0;
    TEST_ASSERT_EQUAL_UINT(219, lmcp::MAX_MESSAGE_CONTENT_SIZE);
    TEST_ASSERT_TRUE(lmcp::writeAppMessage({lmcp::MessageKind::Request, 1, 0, content, 219},
                                           buffer, sizeof(buffer), size));
    TEST_ASSERT_EQUAL_UINT(lmcp::MAX_APPLICATION_DATA_SIZE, size);
    TEST_ASSERT_FALSE(lmcp::writeAppMessage({lmcp::MessageKind::Request, 1, 0, content, 220},
                                            buffer, sizeof(buffer), size));
    TEST_ASSERT_FALSE(lmcp::writeAppMessage({lmcp::MessageKind::Request, 1, 0, content, 10},
                                            buffer, 13, size));
    TEST_ASSERT_FALSE(lmcp::writeAppMessage({static_cast<lmcp::MessageKind>(6), 1, 0, nullptr, 0},
                                            buffer, sizeof(buffer), size));

    lmcp::AppMessage read{};
    const std::uint8_t unknownKind[] = {0x06, 0, 1, 0};
    const std::uint8_t zeroKind[] = {0x00, 0, 1, 0};
    const std::uint8_t shortHeader[] = {0x01, 0, 1};
    const std::uint8_t emptyResponse[] = {0x02, 0, 1, 0};
    const std::uint8_t shortSubscribe[] = {0x03, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0};
    const std::uint8_t emptyRequest[] = {0x01, 0, 1, 9};
    TEST_ASSERT_FALSE(lmcp::readAppMessage(unknownKind, sizeof(unknownKind), read));
    TEST_ASSERT_FALSE(lmcp::readAppMessage(zeroKind, sizeof(zeroKind), read));
    TEST_ASSERT_FALSE(lmcp::readAppMessage(shortHeader, sizeof(shortHeader), read));
    TEST_ASSERT_FALSE(lmcp::readAppMessage(emptyResponse, sizeof(emptyResponse), read));
    TEST_ASSERT_FALSE(lmcp::readAppMessage(shortSubscribe, sizeof(shortSubscribe), read));
    TEST_ASSERT_FALSE(lmcp::readAppMessage(nullptr, 4, read));
    TEST_ASSERT_TRUE(lmcp::readAppMessage(emptyRequest, sizeof(emptyRequest), read));
    TEST_ASSERT_EQUAL_UINT(0, read.size);
}

void test_subscribe_terms_are_big_endian() {
    std::uint8_t bytes[8];
    TEST_ASSERT_TRUE(lmcp::writeSubscribeTerms({1000, 300000}, bytes, sizeof(bytes)));
    const std::uint8_t expected[] = {0, 0, 0x03, 0xe8, 0, 0x04, 0x93, 0xe0};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, bytes, sizeof(bytes));
    lmcp::SubscribeTerms terms{};
    TEST_ASSERT_TRUE(lmcp::readSubscribeTerms(bytes, sizeof(bytes), terms));
    TEST_ASSERT_EQUAL_UINT32(1000, terms.interval);
    TEST_ASSERT_EQUAL_UINT32(300000, terms.lease);
    TEST_ASSERT_FALSE(lmcp::readSubscribeTerms(bytes, 7, terms));
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_topic_value_matches_specification_example);
    RUN_TEST(test_message_header_round_trip);
    RUN_TEST(test_message_limits_and_invalid_input);
    RUN_TEST(test_subscribe_terms_are_big_endian);
    return UNITY_END();
}
