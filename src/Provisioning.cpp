#include "Provisioning.h"
#include "internal/ByteOrder.h"
#include "internal/monocypher/monocypher.h"
#include "internal/monocypher/monocypher-ed25519.h"

#include <cstdio>
#include <cstring>

namespace LMCP {

namespace {
const char HEX_DIGITS[] = "0123456789abcdef";

int hexValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::size_t writeHex(const std::uint8_t* bytes, std::size_t size, char* out) {
    for (std::size_t i = 0; i < size; ++i) {
        out[2 * i] = HEX_DIGITS[bytes[i] >> 4];
        out[2 * i + 1] = HEX_DIGITS[bytes[i] & 0x0f];
    }
    return 2 * size;
}

// Finds "name=" in a line of space-separated arguments. Sets value and length.
bool argument(const char* arguments, const char* name, const char*& value, std::size_t& length) {
    const std::size_t nameLength = std::strlen(name);
    for (const char* at = arguments; *at != '\0';) {
        while (*at == ' ') ++at;
        const char* end = at;
        while (*end != '\0' && *end != ' ') ++end;
        if (static_cast<std::size_t>(end - at) > nameLength && std::strncmp(at, name, nameLength) == 0 &&
            at[nameLength] == '=') {
            value = at + nameLength + 1;
            length = static_cast<std::size_t>(end - value);
            return true;
        }
        at = end;
    }
    return false;
}

bool readHex(const char* text, std::size_t length, std::uint8_t* out, std::size_t capacity,
             std::size_t& size) {
    if (length % 2 != 0 || length / 2 > capacity) return false;
    for (std::size_t i = 0; i < length / 2; ++i) {
        const int high = hexValue(text[2 * i]), low = hexValue(text[2 * i + 1]);
        if (high < 0 || low < 0) return false;
        out[i] = static_cast<std::uint8_t>(high << 4 | low);
    }
    size = length / 2;
    return true;
}

bool readNumber(const char* text, std::size_t length, std::uint32_t& value) {
    if (length == 0 || length > 10) return false;
    std::uint64_t result = 0;
    for (std::size_t i = 0; i < length; ++i) {
        if (text[i] < '0' || text[i] > '9') return false;
        result = result * 10 + static_cast<std::uint64_t>(text[i] - '0');
    }
    if (result > 0xffffffffu) return false;
    value = static_cast<std::uint32_t>(result);
    return true;
}

std::size_t say(char* reply, std::size_t capacity, const char* text) {
    const std::size_t length = std::strlen(text);
    if (capacity <= length) return 0;
    std::memcpy(reply, text, length + 1);
    return length;
}
} // namespace

int checkNames(const std::uint8_t* names, std::size_t size) {
    int count = 0;
    for (std::size_t at = 0; at < size; ++count) {
        if (at + 3 > size) return -1;
        const std::uint16_t id = detail::readUint16(names + at);
        const std::size_t length = names[at + 2];
        if (id == 0 || id == 0xffff || length == 0 || length > 16 || at + 3 + length > size) return -1;
        for (std::size_t i = 0; i < length; ++i) {
            const char c = static_cast<char>(names[at + 3 + i]);
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return -1;
        }
        at += 3 + length;
        if (count + 1 > LMCP_MAX_NAMES) return -1;
    }
    return count;
}

Provisioner::Provisioner(Platform& platform)
    : platform_(platform), provisioned_(false), pendingKey_{}, publicKey_{}, record_{}, root_{},
      onRecord_(nullptr), recordContext_(nullptr) {}

void Provisioner::onRecord(RecordHandler handler, void* context) {
    onRecord_ = handler;
    recordContext_ = context;
}

Provisioner::~Provisioner() { crypto_wipe(pendingKey_, sizeof(pendingKey_)); }

bool Provisioner::start() {
    std::uint8_t bytes[IDENTITY_RECORD_SIZE];
    std::size_t size = 0;
    provisioned_ = platform_.load(storage::IDENTITY, bytes, sizeof(bytes), size) && size == sizeof(bytes) &&
                   readIdentityRecord(bytes, sizeof(bytes), record_) &&
                   platform_.load(storage::ROOT_KEY, root_, sizeof(root_), size) && size == sizeof(root_);
    if (provisioned_) {
        std::memcpy(publicKey_, record_.publicSigningKey, sizeof(publicKey_));
        return true;
    }
    std::uint8_t seed[32];
    if (!platform_.randomBytes(seed, sizeof(seed))) return false;
    crypto_ed25519_key_pair(pendingKey_, publicKey_, seed);  // wipes the seed
    return true;
}

bool Provisioner::provisioned() const { return provisioned_; }

std::size_t Provisioner::hello(char* out, std::size_t capacity) const {
    if (provisioned_ || capacity < 22 + 2 * SIGNING_PUBLIC_KEY_SIZE + 1) return 0;
    std::size_t length = say(out, capacity, "LMCP HELLO v1 pub=");
    length += writeHex(publicKey_, sizeof(publicKey_), out + length);
    out[length] = '\0';
    return length;
}

std::size_t Provisioner::info(char* reply, std::size_t capacity) const {
    char text[200];
    int length = provisioned_
        ? std::snprintf(text, sizeof(text), "LMCP INFO v1 state=provisioned node=%04x net=%04x version=%u pub=",
                        record_.nodeId, record_.networkId, static_cast<unsigned>(record_.recordVersion))
        : std::snprintf(text, sizeof(text), "LMCP INFO v1 state=waiting pub=");
    if (length < 0 || static_cast<std::size_t>(length) + 2 * sizeof(publicKey_) >= sizeof(text)) return 0;
    length += static_cast<int>(writeHex(publicKey_, sizeof(publicKey_), text + length));
    text[length] = '\0';
    return say(reply, capacity, text);
}

std::size_t Provisioner::handle(const char* line, char* reply, std::size_t capacity) {
    if (line == nullptr || reply == nullptr || std::strncmp(line, "LMCP ", 5) != 0) return 0;
    const char* command = line + 5;
    if (std::strcmp(command, "INFO") == 0) return info(reply, capacity);
    if (std::strncmp(command, "PROVISION ", 10) == 0) return provision(command + 10, reply, capacity);
    if (std::strncmp(command, "NAMES ", 6) == 0) return names(command + 6, reply, capacity);
    if (std::strncmp(command, "UPDATE ", 7) == 0) return update(command + 7, reply, capacity);
    if (std::strncmp(command, "HELLO", 5) == 0 || std::strncmp(command, "OK", 2) == 0 ||
        std::strncmp(command, "ERROR", 5) == 0 || std::strncmp(command, "INFO v1", 7) == 0) return 0;
    return say(reply, capacity, "LMCP ERROR unknown-command");
}

std::size_t Provisioner::provision(const char* arguments, char* reply, std::size_t capacity) {
    const char* value = nullptr;
    std::size_t length = 0, size = 0;
    std::uint8_t recordBytes[IDENTITY_RECORD_SIZE], root[SIGNING_PUBLIC_KEY_SIZE];
    if (!argument(arguments, "rec", value, length) ||
        !readHex(value, length, recordBytes, sizeof(recordBytes), size) || size != sizeof(recordBytes) ||
        !argument(arguments, "root", value, length) ||
        !readHex(value, length, root, sizeof(root), size) || size != sizeof(root))
        return say(reply, capacity, "LMCP ERROR format");
    IdentityRecord record{};
    if (!readIdentityRecord(recordBytes, sizeof(recordBytes), record) || record.nodeId == 0 ||
        record.nodeId == 0xffff || record.recordVersion == 0 ||
        (record.roles & ROLE_RESERVED_MASK) != 0)
        return say(reply, capacity, "LMCP ERROR record");
    if (!verifyIdentityRecord(record, root)) return say(reply, capacity, "LMCP ERROR signature");
    if (std::memcmp(record.publicSigningKey, publicKey_, sizeof(publicKey_)) != 0)
        return say(reply, capacity, "LMCP ERROR wrong-board");

    std::uint32_t lease = 0;
    const bool hasLease = argument(arguments, "lease", value, length);
    if (hasLease && (!readNumber(value, length, lease) || lease == 0))
        return say(reply, capacity, "LMCP ERROR lease");
    std::uint8_t nameBytes[LMCP_MAX_NAMES * 19];
    std::size_t nameSize = 0;
    const bool hasNames = argument(arguments, "names", value, length);
    if (hasNames && (!readHex(value, length, nameBytes, sizeof(nameBytes), nameSize) ||
                     checkNames(nameBytes, nameSize) < 0))
        return say(reply, capacity, "LMCP ERROR names");

    if (provisioned_) {
        // Only the same root, and only a newer record for this node. See §4.1.2.
        if (std::memcmp(root, root_, sizeof(root)) != 0) return say(reply, capacity, "LMCP ERROR root");
        if (record.nodeId != record_.nodeId || record.networkId != record_.networkId)
            return say(reply, capacity, "LMCP ERROR node");
        // The running node saves newer records it receives over the radio, so
        // the saved record, not the one read at start, is the one to beat.
        std::uint8_t savedBytes[IDENTITY_RECORD_SIZE];
        std::size_t savedSize = 0;
        IdentityRecord saved{};
        if (platform_.load(storage::IDENTITY, savedBytes, sizeof(savedBytes), savedSize) &&
            savedSize == sizeof(savedBytes) && readIdentityRecord(savedBytes, savedSize, saved) &&
            saved.nodeId == record_.nodeId && saved.recordVersion > record_.recordVersion)
            record_ = saved;
        if (record.recordVersion <= record_.recordVersion) return say(reply, capacity, "LMCP ERROR version");
        std::uint8_t bytes[4];
        detail::writeUint32(bytes, lease);
        if ((hasLease && !platform_.save(storage::DEFAULT_LEASE, bytes, sizeof(bytes))) ||
            (hasNames && !platform_.save(storage::NAMES, nameBytes, nameSize)) ||
            !platform_.save(storage::IDENTITY, recordBytes, sizeof(recordBytes)))
            return say(reply, capacity, "LMCP ERROR storage");
        record_ = record;
        // A running node applies its new roles at once and tells the others.
        // A node that is not running applies the saved record when it starts.
        const char* reason = onRecord_ != nullptr ? onRecord_(recordContext_, recordBytes, true) : nullptr;
        if (reason != nullptr && std::strcmp(reason, "not-started") != 0) {
            char text[48];
            std::snprintf(text, sizeof(text), "LMCP ERROR %s", reason);
            return say(reply, capacity, text);
        }
    } else {
        // The identity record goes last: a board without it is not provisioned,
        // so a failure part way leaves it waiting for another attempt.
        std::uint8_t zero[4]{};
        if (!platform_.save(storage::SIGNING_KEY, pendingKey_, sizeof(pendingKey_)) ||
            !platform_.save(storage::ROOT_KEY, root, sizeof(root)) ||
            !platform_.save(storage::SEQUENCE, zero, 4) ||
            !platform_.save(storage::PACKET_POSITION, zero, 2) ||
            !platform_.save(storage::KNOWN, nullptr, 0) ||
            !platform_.save(storage::STATIC, nullptr, 0))
            return say(reply, capacity, "LMCP ERROR storage");
        if (hasLease) {
            std::uint8_t bytes[4];
            detail::writeUint32(bytes, lease);
            if (!platform_.save(storage::DEFAULT_LEASE, bytes, sizeof(bytes)))
                return say(reply, capacity, "LMCP ERROR storage");
        }
        if (!platform_.save(storage::NAMES, nameBytes, hasNames ? nameSize : 0) ||
            !platform_.save(storage::IDENTITY, recordBytes, sizeof(recordBytes)))
            return say(reply, capacity, "LMCP ERROR storage");
        crypto_wipe(pendingKey_, sizeof(pendingKey_));
        std::memcpy(root_, root, sizeof(root_));
        record_ = record;
        provisioned_ = true;
    }
    char text[32];
    std::snprintf(text, sizeof(text), "LMCP OK node=%04x", record_.nodeId);
    return say(reply, capacity, text);
}

std::size_t Provisioner::names(const char* arguments, char* reply, std::size_t capacity) {
    if (!provisioned_) return say(reply, capacity, "LMCP ERROR not-provisioned");
    const char* value = nullptr;
    std::size_t length = 0, size = 0;
    std::uint8_t bytes[LMCP_MAX_NAMES * 19];
    int count = -1;
    if (!argument(arguments, "names", value, length) ||
        !readHex(value, length, bytes, sizeof(bytes), size) || (count = checkNames(bytes, size)) < 0)
        return say(reply, capacity, "LMCP ERROR names");
    if (!platform_.save(storage::NAMES, bytes, size)) return say(reply, capacity, "LMCP ERROR storage");
    char text[32];
    std::snprintf(text, sizeof(text), "LMCP OK names=%d", count);
    return say(reply, capacity, text);
}

std::size_t Provisioner::update(const char* arguments, char* reply, std::size_t capacity) {
    if (!provisioned_) return say(reply, capacity, "LMCP ERROR not-provisioned");
    const char* value = nullptr;
    std::size_t length = 0, size = 0;
    std::uint8_t bytes[IDENTITY_RECORD_SIZE];
    IdentityRecord record{};
    if (!argument(arguments, "rec", value, length) || !readHex(value, length, bytes, sizeof(bytes), size) ||
        size != sizeof(bytes) || !readIdentityRecord(bytes, sizeof(bytes), record))
        return say(reply, capacity, "LMCP ERROR format");
    if (record.networkId != record_.networkId || record.nodeId == 0 || record.nodeId == 0xffff ||
        record.recordVersion == 0 || (record.roles & ROLE_RESERVED_MASK) != 0)
        return say(reply, capacity, "LMCP ERROR record");
    if (!verifyIdentityRecord(record, root_)) return say(reply, capacity, "LMCP ERROR signature");
    if (onRecord_ == nullptr) return say(reply, capacity, "LMCP ERROR not-supported");
    const char* reason = onRecord_(recordContext_, bytes, false);
    if (reason == nullptr) return say(reply, capacity, "LMCP OK sent");
    char text[48];
    std::snprintf(text, sizeof(text), "LMCP ERROR %s", reason);
    return say(reply, capacity, text);
}

} // namespace LMCP
