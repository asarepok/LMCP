#include "AppLink.h"

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace LMCP {
namespace {

// Finds " key=value" and returns the value up to the next space.
bool field(const char* line, const char* key, const char*& value, std::size_t& length) {
    const std::size_t keyLength = std::strlen(key);
    for (const char* at = std::strchr(line, ' '); at != nullptr; at = std::strchr(at + 1, ' ')) {
        if (std::strncmp(at + 1, key, keyLength) != 0 || at[1 + keyLength] != '=') continue;
        value = at + 2 + keyLength;
        const char* end = std::strchr(value, ' ');
        length = end != nullptr ? static_cast<std::size_t>(end - value) : std::strlen(value);
        return true;
    }
    return false;
}

bool number(const char* line, const char* key, std::uint32_t& result) {
    const char* value = nullptr;
    std::size_t length = 0;
    if (!field(line, key, value, length) || length == 0 || length > 10) return false;
    std::uint64_t parsed = 0;
    for (std::size_t i = 0; i < length; ++i) {
        if (value[i] < '0' || value[i] > '9') return false;
        parsed = parsed * 10 + static_cast<std::uint64_t>(value[i] - '0');
    }
    if (parsed > 0xffffffffu) return false;
    result = static_cast<std::uint32_t>(parsed);
    return true;
}

bool nodeField(const char* line, std::uint16_t& id) {
    std::uint32_t value = 0;
    if (!number(line, "to", value) || value == 0 || value >= 0xffff) return false;
    id = static_cast<std::uint16_t>(value);
    return true;
}

int hexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool hexField(const char* line, const char* key, std::uint8_t* out, std::size_t capacity, std::size_t& size) {
    const char* value = nullptr;
    std::size_t length = 0;
    if (!field(line, key, value, length) || length % 2 != 0 || length / 2 > capacity) return false;
    for (std::size_t i = 0; i < length / 2; ++i) {
        const int high = hexDigit(value[2 * i]), low = hexDigit(value[2 * i + 1]);
        if (high < 0 || low < 0) return false;
        out[i] = static_cast<std::uint8_t>(high << 4 | low);
    }
    size = length / 2;
    return true;
}

bool command(const char* line, const char* name) {
    const std::size_t length = std::strlen(name);
    return std::strncmp(line, "LMCP ", 5) == 0 && std::strncmp(line + 5, name, length) == 0 &&
           (line[5 + length] == '\0' || line[5 + length] == ' ');
}

const char* errorName(SendError error) {
    switch (error) {
    case SendError::NoRoute: return "no-route";
    case SendError::NoSession: return "no-session";
    case SendError::TooLarge: return "too-large";
    case SendError::Busy: return "busy";
    case SendError::NotReady: return "not-ready";
    case SendError::AuthenticationFailed: return "authentication-failed";
    case SendError::StorageFailed: return "storage-failed";
    case SendError::None: break;
    }
    return "none";
}

const char* resultName(CheckResult result) {
    return result == CheckResult::Ok ? "ok" : result == CheckResult::NoAnswer ? "noanswer" : "failed";
}

} // namespace

AppLink::AppLink(Stack& stack, Writer write, void* context)
    : stack_(stack), write_(write), context_(context), attached_(false), topics_{} {}

void AppLink::line(const char* format, ...) {
    char text[MAX_LINE + 1];
    va_list arguments;
    va_start(arguments, format);
    const int length = std::vsnprintf(text, sizeof(text), format, arguments);
    va_end(arguments);
    if (length < 0 || write_ == nullptr) return;
    write_(context_, text, static_cast<std::size_t>(length) < sizeof(text) ? static_cast<std::size_t>(length)
                                                                           : sizeof(text) - 1);
}

void AppLink::lineWithData(const char* prefix, const std::uint8_t* data, std::size_t size) {
    static const char digits[] = "0123456789abcdef";
    char text[MAX_LINE + 1];
    std::size_t length = std::strlen(prefix);
    if (length + 6 + 2 * size > MAX_LINE || write_ == nullptr) return;
    std::memcpy(text, prefix, length);
    std::memcpy(text + length, " data=", 6);
    length += 6;
    for (std::size_t i = 0; i < size; ++i) {
        text[length++] = digits[data[i] >> 4];
        text[length++] = digits[data[i] & 0x0f];
    }
    text[length] = '\0';
    write_(context_, text, length);
}

void AppLink::answer(bool ok, const char* reason) {
    if (ok) line("LMCP OK");
    else line("LMCP ERROR %s", reason);
}

const char* AppLink::keepTopic(const char* name, std::size_t length) {
    if (length == 0 || length >= sizeof(topics_[0].text)) return nullptr;
    TopicName* free = nullptr;
    for (TopicName& entry : topics_) {
        if (entry.used && std::strlen(entry.text) == length && std::strncmp(entry.text, name, length) == 0)
            return entry.text;
        if (!entry.used && free == nullptr) free = &entry;
    }
    if (free == nullptr) return nullptr;
    std::memcpy(free->text, name, length);
    free->text[length] = '\0';
    free->used = true;
    return free->text;
}

bool AppLink::handle(const char* text) {
    if (text == nullptr) return false;
    const bool started = stack_.started();
    if (command(text, "ATTACH")) {
        if (!started) { answer(false, "not-started"); return true; }
        attached_ = true;
        line("LMCP ATTACHED v1 node=%u net=%04x", stack_.nodeId(), stack_.networkId());
        return true;
    }
    if (command(text, "NAMES?")) {
        for (std::size_t i = 0; i < stack_.nameCount(); ++i) {
            std::uint16_t id = 0;
            const char* name = stack_.nameAt(i, id);
            if (name != nullptr) line("LMCP NAME id=%u name=%s", id, name);
        }
        line("LMCP OK");
        return true;
    }
    if (command(text, "HEALTH")) {
        std::uint8_t report[MAX_MESSAGE_CONTENT_SIZE];
        std::size_t size = 0;
        if (!started || !stack_.healthReport(report, sizeof(report), size)) {
            answer(false, "not-started");
            return true;
        }
        char prefix[40];
        std::snprintf(prefix, sizeof(prefix), "LMCP HEALTH node=%u", stack_.nodeId());
        lineWithData(prefix, report, size);
        return true;
    }
    const bool send = command(text, "SEND"), ping = command(text, "PING");
    const bool subscribe = command(text, "SUBSCRIBE"), unsubscribe = command(text, "UNSUBSCRIBE");
    if (!send && !ping && !subscribe && !unsubscribe) return false;
    if (!started) { answer(false, "not-started"); return true; }
    std::uint16_t peer = 0;
    if (!nodeField(text, peer)) { answer(false, "format"); return true; }
    if (send) {
        std::uint8_t data[MAX_APPLICATION_DATA_SIZE];
        std::size_t size = 0;
        if (!hexField(text, "data", data, sizeof(data), size)) { answer(false, "format"); return true; }
        answer(stack_.sendConfirmed(peer, data, size), "busy");
        return true;
    }
    if (ping) {
        answer(stack_.ping(peer), "busy");
        return true;
    }
    const char* name = nullptr;
    std::size_t nameLength = 0;
    if (!field(text, "topic", name, nameLength)) { answer(false, "format"); return true; }
    const char* topic = keepTopic(name, nameLength);
    if (topic == nullptr) { answer(false, "busy"); return true; }
    if (unsubscribe) {
        answer(stack_.unsubscribe(peer, topic), "busy");
        return true;
    }
    std::uint32_t every = 0, lease = 0;
    if (!number(text, "every", every) || every == 0) { answer(false, "format"); return true; }
    const char* ignored = nullptr;
    std::size_t ignoredLength = 0;
    if (field(text, "lease", ignored, ignoredLength) && !number(text, "lease", lease)) {
        answer(false, "format");
        return true;
    }
    answer(stack_.subscribe(peer, topic, every, lease), "busy");
    return true;
}

void AppLink::event(const StackEvent& event) {
    if (!attached_) return;
    char prefix[96];
    switch (event.type) {
    case StackEventType::Data:
        std::snprintf(prefix, sizeof(prefix), "LMCP RECV from=%u", event.peer);
        lineWithData(prefix, event.data, event.size);
        return;
    case StackEventType::Connected:
        line("LMCP CONNECTED peer=%u", event.peer);
        return;
    case StackEventType::SendFailed:
        line("LMCP SENDFAILED peer=%u reason=%s", event.peer, errorName(event.error));
        return;
    case StackEventType::Delivery:
        if (event.result == CheckResult::Failed)
            line("LMCP DELIVERY to=%u result=failed reason=%s", event.peer, errorName(event.error));
        else line("LMCP DELIVERY to=%u result=%s", event.peer, resultName(event.result));
        return;
    case StackEventType::Pong:
        if (event.result == CheckResult::Ok)
            line("LMCP PONG from=%u result=ok ms=%lu", event.peer, static_cast<unsigned long>(event.roundTrip));
        else if (event.result == CheckResult::Failed)
            line("LMCP PONG from=%u result=failed reason=%s", event.peer, errorName(event.error));
        else line("LMCP PONG from=%u result=noanswer", event.peer);
        return;
    case StackEventType::Message:
        break;
    }
    if (event.message == nullptr) return;
    const MessageEvent& m = *event.message;
    switch (m.type) {
    case MessageEventType::Update:
        std::snprintf(prefix, sizeof(prefix), "LMCP PUBLISH from=%u topic=%04x seq=%u lost=%lu",
                      m.peer, m.topic, m.sequence, static_cast<unsigned long>(m.lost));
        lineWithData(prefix, m.content, m.size);
        return;
    case MessageEventType::Response:
        std::snprintf(prefix, sizeof(prefix), "LMCP RESPONSE from=%u topic=%04x status=%u",
                      m.peer, m.topic, static_cast<unsigned>(m.status));
        lineWithData(prefix, m.content, m.content != nullptr ? m.size : 0);
        return;
    case MessageEventType::RequestTimedOut:
        line("LMCP RESPONSE from=%u topic=%04x status=timeout", m.peer, m.topic);
        return;
    case MessageEventType::SubscriptionStarted:
        line("LMCP SUBSCRIBED from=%u topic=%04x every=%lu lease=%lu", m.peer, m.topic,
             static_cast<unsigned long>(m.interval), static_cast<unsigned long>(m.lease));
        return;
    case MessageEventType::SubscriptionRefused:
        line("LMCP REFUSED from=%u topic=%04x status=%u", m.peer, m.topic, static_cast<unsigned>(m.status));
        return;
    case MessageEventType::SubscriptionTimedOut:
    case MessageEventType::SubscriptionEnded:
        line("LMCP ENDED from=%u topic=%04x", m.peer, m.topic);
        return;
    }
}

} // namespace LMCP
