#include "internal/Security.h"
#include "unity.h"

#include <array>
#include <cstdint>

namespace {

// A byte-order example, not a real public key or root signature.
const std::array<std::uint8_t, 103> encoded = {{
    0x12, 0x34, 0x56, 0x78, 0x05, 0x9a, 0xbc,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
    0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
    0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf
}};

lmcp::IdentityRecord makeRecord() {
    lmcp::IdentityRecord record{};
    record.networkId = 0x1234;
    record.nodeId = 0x5678;
    record.roles = 0x05;
    record.recordVersion = 0x9abc;
    for (std::size_t i = 0; i < lmcp::SIGNING_PUBLIC_KEY_SIZE; ++i) {
        record.publicSigningKey[i] = static_cast<std::uint8_t>(i);
    }
    for (std::size_t i = 0; i < lmcp::ROOT_SIGNATURE_SIZE; ++i) {
        record.rootSignature[i] = static_cast<std::uint8_t>(0x80 + i);
    }
    return record;
}

void assertRecordsEqual(const lmcp::IdentityRecord& expected, const lmcp::IdentityRecord& actual) {
    TEST_ASSERT_EQUAL_HEX16(expected.networkId, actual.networkId);
    TEST_ASSERT_EQUAL_HEX16(expected.nodeId, actual.nodeId);
    TEST_ASSERT_EQUAL_HEX8(expected.roles, actual.roles);
    TEST_ASSERT_EQUAL_HEX16(expected.recordVersion, actual.recordVersion);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.publicSigningKey, actual.publicSigningKey,
                                 lmcp::SIGNING_PUBLIC_KEY_SIZE);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.rootSignature, actual.rootSignature,
                                 lmcp::ROOT_SIGNATURE_SIZE);
}

void test_writes_identity_record_in_wire_order() {
    const auto record = makeRecord();
    std::array<std::uint8_t, lmcp::IDENTITY_RECORD_SIZE + 1> bytes{};
    bytes.back() = 0x7e;
    TEST_ASSERT_TRUE(lmcp::writeIdentityRecord(record, bytes.data(), bytes.size()));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(encoded.data(), bytes.data(), encoded.size());
    TEST_ASSERT_EQUAL_HEX8(0x7e, bytes.back());
}

void test_reads_identity_record_fields() {
    const auto expected = makeRecord();
    lmcp::IdentityRecord actual{};
    TEST_ASSERT_TRUE(lmcp::readIdentityRecord(encoded.data(), encoded.size(), actual));
    assertRecordsEqual(expected, actual);
}

void test_short_or_missing_write_does_not_change_buffer() {
    const auto record = makeRecord();
    std::array<std::uint8_t, lmcp::IDENTITY_RECORD_SIZE> bytes;
    bytes.fill(0x7e);
    TEST_ASSERT_FALSE(lmcp::writeIdentityRecord(record, bytes.data(), bytes.size() - 1));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x7e, bytes.data(), bytes.size());
    TEST_ASSERT_FALSE(lmcp::writeIdentityRecord(record, nullptr, lmcp::IDENTITY_RECORD_SIZE));
}

void test_short_or_missing_read_does_not_change_record() {
    const auto expected = makeRecord();
    auto actual = expected;
    TEST_ASSERT_FALSE(lmcp::readIdentityRecord(encoded.data(), encoded.size() - 1, actual));
    assertRecordsEqual(expected, actual);
    TEST_ASSERT_FALSE(lmcp::readIdentityRecord(nullptr, lmcp::IDENTITY_RECORD_SIZE, actual));
    assertRecordsEqual(expected, actual);
}

} // namespace

void setUp() {}
void tearDown() {}

int main() {
    UNITY_BEGIN();
    RUN_TEST(test_writes_identity_record_in_wire_order);
    RUN_TEST(test_reads_identity_record_fields);
    RUN_TEST(test_short_or_missing_write_does_not_change_buffer);
    RUN_TEST(test_short_or_missing_read_does_not_change_record);
    return UNITY_END();
}
