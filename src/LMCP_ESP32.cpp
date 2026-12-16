#if defined(ARDUINO_ARCH_ESP32)

#include "LMCP_ESP32.h"

#include <bootloader_random.h>
#include <esp_mac.h>
#include <esp_random.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace {
// Set by the radio's interrupt: a packet arrived, or a transmission or
// channel scan finished. Read and cleared only in loop().
volatile bool radioEvent = false;
LMCP_ESP32* instance = nullptr;
constexpr std::uint32_t HELLO_EVERY_MS = 3000;
}

void LMCP_Request::reply(const void* content, std::size_t contentSize) {
    status_ = LMCP::ResponseStatus::Ok;
    length_ = contentSize <= capacity_ ? contentSize : capacity_;
    if (length_ != 0 && content != nullptr) std::memcpy(out_, content, length_);
}
void LMCP_Request::busy() { status_ = LMCP::ResponseStatus::Busy; length_ = 0; }
void LMCP_Request::refuse() { status_ = LMCP::ResponseStatus::Refused; length_ = 0; }

void LMCP_Publish::send(const void* content, std::size_t contentSize) {
    length_ = contentSize <= capacity_ ? contentSize : capacity_;
    if (length_ != 0 && content != nullptr) std::memcpy(out_, content, length_);
    sent_ = true;
}

LMCP_ESP32::LMCP_ESP32(PhysicalLayer& radio, Stream& console)
    : radio_(radio), console_(console), board_(), preferences_(), random_(), provisioner_(board_),
      stack_(board_), appLink_(stack_, &LMCP_ESP32::appLineThunk, this), storageOpen_(false), started_(false), failed_(false),
      ledPin_(LMCP_NO_LED), ledDriven_(false), ledLit_(false), line_{}, lineLength_(0), lineTooLong_(false),
      debug_(false), onData_(), topics_{}, requests_{}, subscriptions_{} {
    board_.owner = this;
    provisioner_.onRecord(&LMCP_ESP32::recordThunk, this);
}

// A record from the provisioning tool (LMCP UPDATE), or this board's own newer
// record. Broadcasting it also applies this board's own new roles at once.
const char* LMCP_ESP32::recordThunk(void* context, const std::uint8_t* record, bool own) {
    auto* self = static_cast<LMCP_ESP32*>(context);
    if (!self->started_) return "not-started";  // an own record still applies at the next begin()
    if (!self->stack_.broadcastIdentity(record, LMCP::IDENTITY_RECORD_SIZE)) return "refused";
    self->report(own ? "new roles applied and broadcast" : "identity update broadcast");
    return nullptr;
}

// Board services.
std::uint32_t LMCP_ESP32::Board::now() { return millis(); }

bool LMCP_ESP32::Board::randomBytes(std::uint8_t* buffer, std::size_t size) {
    // Mix in the hardware generator too: truly random while the radio
    // subsystem is on, and harmless otherwise.
    std::uint32_t extra = esp_random();
    owner->random_.mix(reinterpret_cast<std::uint8_t*>(&extra), sizeof(extra));
    return owner->random_.fill(buffer, size);
}

bool LMCP_ESP32::Board::load(const char* key, std::uint8_t* buffer, std::size_t capacity,
                             std::size_t& size) {
    if (!owner->storageOpen_ || !owner->preferences_.isKey(key)) return false;
    const std::size_t stored = owner->preferences_.getBytesLength(key);
    if (stored > capacity) return false;
    size = stored == 0 ? 0 : owner->preferences_.getBytes(key, buffer, capacity);
    return size == stored;
}

bool LMCP_ESP32::Board::save(const char* key, const std::uint8_t* data, std::size_t size) {
    if (!owner->storageOpen_) return false;
    if (size == 0) {
        if (owner->preferences_.isKey(key)) owner->preferences_.remove(key);
        return !owner->preferences_.isKey(key);
    }
    return owner->preferences_.putBytes(key, data, size) == size;
}

bool LMCP_ESP32::Board::transmit(const std::uint8_t* packet, std::size_t size) {
    if (owner->debug_) owner->tracePacket(nullptr, packet, size, false, 0, 0);
    const int16_t state = owner->radio_.transmit(packet, size);
    owner->startListening();
    return state == RADIOLIB_ERR_NONE;
}

// Checks the channel before sending. See architecture.md §3.5. The radio is
// always receiving, and once it has a packet's header it flags that until the
// packet ends. Reading the flag does not disturb reception. A channel scan
// would: it stops the packet being received, and sees only the preamble, so
// a packet already past its preamble looks like a free channel.
bool LMCP_ESP32::Board::channelBusy() {
    if (radioEvent) return true;  // a packet arrived; handle it first
    if (owner->radio_.checkIrq(RADIOLIB_IRQ_HEADER_VALID) != 1) {
        receiving = false;
        return false;
    }
    const std::uint32_t at = millis();
    if (!receiving) {
        receiving = true;
        receivingSince = at;
        return true;
    }
    // No packet lasts this long: the flag is stale, so start receiving afresh.
    if (at - receivingSince > 2 * timeOnAir(LMCP::MAX_PACKET_SIZE)) {
        owner->startListening();
        receiving = false;
        return false;
    }
    return true;
}

std::uint32_t LMCP_ESP32::Board::timeOnAir(std::size_t size) {
    return static_cast<std::uint32_t>(owner->radio_.getTimeOnAir(size) / 1000) + 1;
}

void IRAM_ATTR LMCP_ESP32::radioInterrupt() { radioEvent = true; }

void LMCP_ESP32::startListening() {
    radioEvent = false;
    radio_.startReceive();
}

// The ESP32's hardware generator is only truly random while Wi-Fi, Bluetooth
// or the bootloader entropy source is on. Seed from the entropy source once.
bool LMCP_ESP32::seedRandom() {
    std::uint8_t seed[64];
    bootloader_random_enable();
    esp_fill_random(seed, sizeof(seed));
    bootloader_random_disable();
    std::uint8_t mac[6]{};
    esp_efuse_mac_get_default(mac);
    random_.mix(mac, sizeof(mac));
    random_.mix(seed, sizeof(seed));
    std::memset(seed, 0, sizeof(seed));
    return random_.ready();
}

// One line to the console. On a USB port that no program reads, a plain write
// waits up to seconds, which would stop the node. So this writes only what the
// console has room for, and drops the rest of the line once nothing drains for
// a while: briefly for messages, longer for replies to the provisioning tool,
// which is reading. A UART console drains steadily, so its lines go out whole.
void LMCP_ESP32::say(bool reply, const char* format, ...) {
    char text[200];
    va_list arguments;
    va_start(arguments, format);
    int length = std::vsnprintf(text, sizeof(text), format, arguments);
    va_end(arguments);
    if (length < 0) return;
    if (static_cast<std::size_t>(length) >= sizeof(text)) length = sizeof(text) - 1;
    writeLine(text, static_cast<std::size_t>(length), reply ? REPLY_WAIT_MS : MESSAGE_WAIT_MS);
}

// Writes what fits and gives up after patience ms without progress, so a
// board with no program reading its port keeps running.
void LMCP_ESP32::writeLine(const char* text, std::size_t length, std::uint32_t patience) {
    static const char ending[] = "\r\n";
    const char* parts[2] = {text, ending};
    const std::size_t sizes[2] = {length, 2};
    std::uint32_t progress = millis();
    for (int part = 0; part < 2; ++part) {
        for (std::size_t sent = 0; sent < sizes[part];) {
            const int room = console_.availableForWrite();
            if (room > 0) {
                const std::size_t left = sizes[part] - sent;
                const std::size_t chunk = static_cast<std::size_t>(room) < left ? static_cast<std::size_t>(room) : left;
                sent += console_.write(reinterpret_cast<const std::uint8_t*>(parts[part] + sent), chunk);
                progress = millis();
            } else if (millis() - progress >= patience) {
                return;
            } else {
                delay(1);
            }
        }
    }
}

void LMCP_ESP32::appLineThunk(void* context, const char* line, std::size_t length) {
    static_cast<LMCP_ESP32*>(context)->writeLine(line, length, REPLY_WAIT_MS);
}

void LMCP_ESP32::report(const char* text, std::uint16_t peer) {
    if (peer == 0) return say(false, "LMCP: %s", text);
    const char* peerName = stack_.nameOf(peer);
    if (peerName != nullptr) say(false, "LMCP: %s %s", text, peerName);
    else say(false, "LMCP: %s 0x%04x", text, peer);
}

// Provisioning lines from the computer. See Provisioning.h.
void LMCP_ESP32::readConsole() {
    while (console_.available() > 0) {
        const int c = console_.read();
        if (c < 0) return;
        // A line ends with \n, \r or both, so every Serial Monitor setting works.
        if (c != '\n' && c != '\r') {
            if (lineLength_ + 1 < sizeof(line_)) line_[lineLength_++] = static_cast<char>(c);
            else lineTooLong_ = true;
            continue;
        }
        line_[lineLength_] = '\0';
        const bool tooLong = lineTooLong_;
        const bool empty = lineLength_ == 0;
        lineLength_ = 0;
        lineTooLong_ = false;
        if (tooLong) {
            if (std::strncmp(line_, "LMCP ", 5) == 0) say(true, "LMCP ERROR format");
            else say(true, "LMCP: line too long, ignored (at most %u characters)",
                     static_cast<unsigned>(sizeof(line_) - 1));
            continue;
        }
        if (empty) continue;
        char reply[160];
        if (std::strcmp(line_, "LMCP DEBUG ON") == 0 || std::strcmp(line_, "LMCP DEBUG OFF") == 0) {
            debug_ = line_[12] == 'N';
            say(true, "LMCP: debug mode %s", debug_ ? "on" : "off");
            continue;
        }
        if (appLink_.handle(line_)) continue;
        if (provisioner_.handle(line_, reply, sizeof(reply)) != 0) say(true, "%s", reply);
    }
}

void LMCP_ESP32::statusLed(std::uint8_t pin) { ledPin_ = pin; }

void LMCP_ESP32::minimumRouteSnr(float dB) {
    const float quarters = dB * 4;
    stack_.setMinimumRouteSnr(static_cast<std::int16_t>(quarters < -32767 ? -32767 : quarters > 32767 ? 32767 : quarters));
}

// Blinks are half on, half off, so they look the same whichever level lights
// the LED. Off means not driven: an LED lit by HIGH or by LOW stays dark.
void LMCP_ESP32::updateLed() {
    if (ledPin_ == LMCP_NO_LED) return;
    const std::uint32_t half = failed_ ? 100 : provisioner_.provisioned() ? 0 : 500;  // ms
    if (half == 0) {
        if (!ledDriven_) return;
        // A pin above the GPIO range is the core's addressable RGB_BUILTIN LED,
        // which is switched off by writing LOW.
        if (ledPin_ >= SOC_GPIO_PIN_COUNT) digitalWrite(ledPin_, LOW);
        else pinMode(ledPin_, INPUT);
        ledDriven_ = false;
        return;
    }
    const bool lit = (millis() / half) % 2 == 0;
    if (ledDriven_ && lit == ledLit_) return;
    if (!ledDriven_) pinMode(ledPin_, OUTPUT);
    digitalWrite(ledPin_, lit ? HIGH : LOW);
    ledDriven_ = true;
    ledLit_ = lit;
}

bool LMCP_ESP32::fail() {
    failed_ = true;
    updateLed();
    return false;
}

bool LMCP_ESP32::begin(bool waitForProvisioning) {
    if (started_) return true;
    instance = this;
    failed_ = false;
    if (!storageOpen_) storageOpen_ = preferences_.begin("lmcp", false);
    if (!storageOpen_) {
        report("cannot open flash storage");
        return fail();
    }
    if (!seedRandom() || !provisioner_.start()) {
        report("no random numbers available");
        return fail();
    }
    std::uint32_t lastHello = 0;
    bool first = true;
    while (!provisioner_.provisioned()) {
        if (first || millis() - lastHello >= HELLO_EVERY_MS) {
            char hello[100];
            if (provisioner_.hello(hello, sizeof(hello)) != 0) say(false, "%s", hello);
            report("this board is not provisioned yet. Connect it to your computer and run: lmcp add");
            lastHello = millis();
            first = false;
        }
        readConsole();
        updateLed();
        if (!waitForProvisioning) return false;
        delay(10);  // lets other tasks and the watchdog run
    }

    // RadioLib reports a write it cannot read back, which is what a missing or
    // miswired radio looks like. Checked first: the stack asks the radio for
    // airtimes, which a radio that never started cannot answer.
    const int16_t ready = radio_.standby();
    if (ready != RADIOLIB_ERR_NONE) {
        say(false, "LMCP: the radio is not responding (RadioLib error %d). Check the wiring, "
                        "and that radio.begin() succeeded before lmcp.begin().", ready);
        return fail();
    }

    switch (stack_.begin()) {
    case LMCP::BeginResult::Ok:
        break;
    case LMCP::BeginResult::InvalidCredentials:
        report("the stored identity is invalid. Provision this board again (lmcp wipe, then lmcp add)");
        return fail();
    case LMCP::BeginResult::StorageFailed:
        report("stored state is missing. Provision this board again (lmcp wipe, then lmcp add)");
        return fail();
    default:
        report("cannot start");
        return fail();
    }
    stack_.onEvent(&LMCP_ESP32::eventThunk, this);
    for (Topic& topic : topics_)
        if (topic.name != nullptr && !topic.offered) offerTopic(topic);

    radio_.setIrqAction(&LMCP_ESP32::radioInterrupt);
    radioEvent = false;
    const int16_t state = radio_.startReceive();
    if (state != RADIOLIB_ERR_NONE) {
        say(false, "LMCP: the radio is not responding (RadioLib error %d). Check the wiring, "
                        "and that radio.begin() succeeded before lmcp.begin().", state);
        return fail();
    }
    started_ = true;
    updateLed();
    const char* own = name();
    say(false, "LMCP: ready as %s (node 0x%04x, network 0x%04x)",
                    own != nullptr ? own : "unnamed node", nodeId(), stack_.networkId());
    return true;
}

bool LMCP_ESP32::isProvisioned() const { return provisioner_.provisioned(); }
std::uint16_t LMCP_ESP32::nodeId() const { return stack_.nodeId(); }
const char* LMCP_ESP32::name() const { return stack_.nameOf(stack_.nodeId()); }
std::uint16_t LMCP_ESP32::idOf(const char* nodeName) const { return stack_.idOf(nodeName); }
const char* LMCP_ESP32::nameOf(std::uint16_t id) const { return stack_.nameOf(id); }
LMCP::Stack& LMCP_ESP32::stack() { return stack_; }

void LMCP_ESP32::debug(bool on) { debug_ = on; }

const char* LMCP_ESP32::label(std::uint16_t id, char (&buffer)[8]) const {
    if (id == 0xffff) return "everyone";
    const char* known = stack_.nameOf(id);
    if (known != nullptr) return known;
    std::snprintf(buffer, sizeof(buffer), "0x%04x", id);
    return buffer;
}

// One line per packet in debug mode. The common header is readable by every
// node (architecture.md §5); the body is not printed.
void LMCP_ESP32::tracePacket(const char* verb, const std::uint8_t* packet, std::size_t size,
                             bool heard, float rssi, float snr) {
    static const char* const TYPES[] = {"?", "DATA", "DATAI", "AUTHA", "AUTHREP", "AUTHO", "RREQ", "RREP",
                                        "?", "ACK", "HACK", "MODI", "SRC", "PING", "PONG"};
    if (size < 15) return;
    const auto field = [packet](std::size_t at) {
        return static_cast<std::uint16_t>((packet[at] << 8) | packet[at + 1]);
    };
    const std::uint16_t source = field(4), destination = field(6), nextHop = field(8), sender = field(10);
    const std::uint16_t own = stack_.nodeId();
    const char* type = packet[1] < sizeof(TYPES) / sizeof(TYPES[0]) ? TYPES[packet[1]] : "?";
    char a[8], b[8], c[8];
    if (heard) {
        // Packets meant for another neighbour are only overheard: not shown.
        if (nextHop != own && nextHop != 0xffff) return;
        say(false, "LMCP: heard   %-7s %s -> %s  from %s  %.0f dBm  %+.1f dB", type, label(source, a),
            label(destination, b), label(sender, c), rssi, snr);
    } else {
        say(false, "LMCP: %s %-7s %s -> %s  to %s", verb != nullptr ? verb : source == own ? "sent   " : "forward",
            type, label(source, a), label(destination, b), label(nextHop, c));
    }
}

void LMCP_ESP32::handleRadio() {
    if (!radioEvent) return;
    radioEvent = false;
    std::uint8_t packet[LMCP::MAX_PACKET_SIZE];
    const std::size_t length = radio_.getPacketLength();
    if (length == 0 || length > sizeof(packet)) {
        startListening();
        return;
    }
    // A packet that fails the radio's CRC check is dropped (architecture.md §2.1).
    const int16_t state = radio_.readData(packet, length);
    // Link measurements for network monitoring (architecture.md §9.1), read
    // while they still describe this packet.
    const float rssi = radio_.getRSSI();
    const float snr = radio_.getSNR() * 4;
    // The radio keeps receiving after a packet. Starting reception again would
    // pass through standby and lose a packet that follows straight after, such
    // as the ACK a destination sends right after its HACK.
    if (state != RADIOLIB_ERR_NONE) return;
    if (debug_) tracePacket("heard", packet, length, true, rssi, snr / 4);
    stack_.receive(packet, length, static_cast<std::int16_t>(rssi < -32768 ? -32768 : rssi > 32767 ? 32767 : rssi),
                   static_cast<std::int8_t>(snr < -127 ? -127 : snr > 127 ? 127 : snr));
}

void LMCP_ESP32::loop() {
    readConsole();
    updateLed();
    if (!started_) return;
    handleRadio();
    stack_.poll();
}

bool LMCP_ESP32::ignore(std::uint16_t id) {
    if (!stack_.ignore(id)) {
        report("cannot ignore node", id);
        return false;
    }
    report("TEST MODE: ignoring packets sent directly by", id);
    return true;
}

bool LMCP_ESP32::ignore(const char* nodeName) {
    const std::uint16_t id = idOf(nodeName);
    if (id == 0) {
        say(false, "LMCP: unknown node name \"%s\"", nodeName != nullptr ? nodeName : "");
        return false;
    }
    return ignore(id);
}

bool LMCP_ESP32::send(std::uint16_t to, const void* data, std::size_t size, bool reliable) {
    return stack_.send(to, static_cast<const std::uint8_t*>(data), size, reliable);
}

bool LMCP_ESP32::send(const char* to, const void* data, std::size_t size, bool reliable) {
    const std::uint16_t id = idOf(to);
    if (id == 0) {
        say(false, "LMCP: unknown node name \"%s\"", to != nullptr ? to : "");
        return false;
    }
    return send(id, data, size, reliable);
}

void LMCP_ESP32::onData(LMCP_DataHandler handler) { onData_ = handler; }

bool LMCP_ESP32::sendConfirmed(std::uint16_t to, const void* data, std::size_t size,
                               LMCP_DeliveryHandler handler, bool reliable) {
    if (!handler) return false;
    if (!stack_.sendConfirmed(to, static_cast<const std::uint8_t*>(data), size, reliable)) return false;
    onDelivery_ = handler;
    return true;
}

bool LMCP_ESP32::sendConfirmed(const char* to, const void* data, std::size_t size,
                               LMCP_DeliveryHandler handler, bool reliable) {
    const std::uint16_t id = idOf(to);
    if (id == 0) {
        say(false, "LMCP: unknown node name \"%s\"", to != nullptr ? to : "");
        return false;
    }
    return sendConfirmed(id, data, size, handler, reliable);
}

bool LMCP_ESP32::ping(std::uint16_t node, LMCP_PongHandler handler) {
    if (!handler || !stack_.ping(node)) return false;
    onPong_ = handler;
    return true;
}

bool LMCP_ESP32::ping(const char* node, LMCP_PongHandler handler) {
    const std::uint16_t id = idOf(node);
    if (id == 0) {
        say(false, "LMCP: unknown node name \"%s\"", node != nullptr ? node : "");
        return false;
    }
    return ping(id, handler);
}

// Messaging.
bool LMCP_ESP32::offerTopic(Topic& topic) {
    topic.offered = stack_.offer(topic.name, topic.onRequest ? &LMCP_ESP32::requestThunk : nullptr,
                                 topic.onPublish ? &LMCP_ESP32::publishThunk : nullptr, &topic);
    if (!topic.offered) say(false, "LMCP: cannot offer topic \"%s\"", topic.name);
    return topic.offered;
}

bool LMCP_ESP32::onRequest(const char* topic, LMCP_RequestHandler handler) {
    if (topic == nullptr || !handler) return false;
    const std::uint16_t id = LMCP::topicId(topic);
    for (Topic& entry : topics_) {
        if (entry.name != nullptr && LMCP::topicId(entry.name) == id && !entry.onRequest && !entry.offered) {
            entry.onRequest = handler;  // the same topic also publishes
            return !started_ || offerTopic(entry);
        }
    }
    for (Topic& entry : topics_) {
        if (entry.name != nullptr) continue;
        entry = {topic, handler, nullptr, this, false};
        return !started_ || offerTopic(entry);
    }
    return false;
}

bool LMCP_ESP32::onSubscribe(const char* topic, LMCP_PublishHandler handler) {
    if (topic == nullptr || !handler) return false;
    const std::uint16_t id = LMCP::topicId(topic);
    for (Topic& entry : topics_) {
        if (entry.name != nullptr && LMCP::topicId(entry.name) == id && !entry.onPublish && !entry.offered) {
            entry.onPublish = handler;
            return !started_ || offerTopic(entry);
        }
    }
    for (Topic& entry : topics_) {
        if (entry.name != nullptr) continue;
        entry = {topic, nullptr, handler, this, false};
        return !started_ || offerTopic(entry);
    }
    return false;
}

LMCP::ResponseStatus LMCP_ESP32::requestThunk(void* context, std::uint16_t peer,
                                              const std::uint8_t* request, std::size_t requestSize,
                                              std::uint8_t* reply, std::size_t replyCapacity,
                                              std::size_t& replySize) {
    Topic& topic = *static_cast<Topic*>(context);
    LMCP_Request incoming{};
    incoming.from = peer;
    incoming.data = request;
    incoming.size = requestSize;
    incoming.out_ = reply;
    incoming.capacity_ = replyCapacity;
    incoming.length_ = 0;
    incoming.status_ = LMCP::ResponseStatus::Ok;
    topic.onRequest(incoming);
    replySize = incoming.status_ == LMCP::ResponseStatus::Ok ? incoming.length_ : 0;
    return incoming.status_;
}

bool LMCP_ESP32::publishThunk(void* context, std::uint16_t subscriber, std::uint8_t* update,
                              std::size_t capacity, std::size_t& size) {
    Topic& topic = *static_cast<Topic*>(context);
    LMCP_Publish outgoing{};
    outgoing.subscriber = subscriber;
    outgoing.out_ = update;
    outgoing.capacity_ = capacity;
    outgoing.length_ = 0;
    outgoing.sent_ = false;
    topic.onPublish(outgoing);
    size = outgoing.length_;
    return outgoing.sent_;
}

bool LMCP_ESP32::request(std::uint16_t node, const char* topic, LMCP_ResponseHandler handler,
                         const void* content, std::size_t size) {
    if (topic == nullptr) return false;
    PendingRequest* slot = nullptr;
    for (PendingRequest& entry : requests_)
        if (!entry.active) { slot = &entry; break; }
    if (slot == nullptr) {
        report("too many requests waiting for an answer");
        return false;
    }
    if (!stack_.request(node, topic, static_cast<const std::uint8_t*>(content), size)) return false;
    *slot = {node, LMCP::topicId(topic), handler, true};
    return true;
}

bool LMCP_ESP32::request(const char* node, const char* topic, LMCP_ResponseHandler handler,
                         const void* content, std::size_t size) {
    const std::uint16_t id = idOf(node);
    if (id == 0) {
        say(false, "LMCP: unknown node name \"%s\"", node != nullptr ? node : "");
        return false;
    }
    return request(id, topic, handler, content, size);
}

bool LMCP_ESP32::subscribe(std::uint16_t node, const char* topic, std::uint32_t interval,
                           LMCP_UpdateHandler handler, std::uint32_t lease) {
    if (topic == nullptr) return false;
    const std::uint16_t id = LMCP::topicId(topic);
    Subscription* slot = nullptr;
    for (Subscription& entry : subscriptions_) {
        if (entry.active && entry.peer == node && entry.topic == id) { slot = &entry; break; }
        if (!entry.active && slot == nullptr) slot = &entry;
    }
    if (slot == nullptr) {
        report("too many subscriptions");
        return false;
    }
    if (!stack_.subscribe(node, topic, interval, lease)) return false;
    *slot = {node, id, handler, true};
    return true;
}

bool LMCP_ESP32::subscribe(const char* node, const char* topic, std::uint32_t interval,
                           LMCP_UpdateHandler handler, std::uint32_t lease) {
    const std::uint16_t id = idOf(node);
    if (id == 0) {
        say(false, "LMCP: unknown node name \"%s\"", node != nullptr ? node : "");
        return false;
    }
    return subscribe(id, topic, interval, handler, lease);
}

bool LMCP_ESP32::unsubscribe(std::uint16_t node, const char* topic) {
    if (topic == nullptr) return false;
    const std::uint16_t id = LMCP::topicId(topic);
    for (Subscription& entry : subscriptions_)
        if (entry.active && entry.peer == node && entry.topic == id) entry.active = false;
    return stack_.unsubscribe(node, topic);
}

bool LMCP_ESP32::unsubscribe(const char* node, const char* topic) {
    const std::uint16_t id = idOf(node);
    return id != 0 && unsubscribe(id, topic);
}

// Events from the Stack.
void LMCP_ESP32::eventThunk(void* context, const LMCP::StackEvent& event) {
    static_cast<LMCP_ESP32*>(context)->handleEvent(event);
}

void LMCP_ESP32::handleEvent(const LMCP::StackEvent& event) {
    appLink_.event(event);  // for an application attached to the USB port
    switch (event.type) {
    case LMCP::StackEventType::Data:
        if (onData_) onData_(event.peer, event.data, event.size);
        break;
    case LMCP::StackEventType::Connected:
        report("connected to", event.peer);
        break;
    case LMCP::StackEventType::SendFailed: {
        report(event.error == LMCP::SendError::NoRoute ? "no route to"
               : event.error == LMCP::SendError::AuthenticationFailed ? "could not authenticate with"
               : event.error == LMCP::SendError::StorageFailed ? "flash storage failed; could not send to"
               : "could not send to", event.peer);
        // Requests that were waiting for this peer will not be answered.
        for (PendingRequest& entry : requests_) {
            if (!entry.active || entry.peer != event.peer) continue;
            entry.active = false;
            LMCP_Response response{event.peer, false, true, LMCP::ResponseStatus::Ok, nullptr, 0};
            if (entry.handler) entry.handler(response);
        }
        break;
    }
    case LMCP::StackEventType::Message:
        if (event.message != nullptr) handleMessage(*event.message);
        break;
    case LMCP::StackEventType::Delivery: {
        // Clear first so the handler can start the next confirmed send.
        LMCP_DeliveryHandler handler = std::move(onDelivery_);
        onDelivery_ = nullptr;
        const LMCP_Delivery delivery{event.peer, event.result == LMCP::CheckResult::Ok,
                                     event.result == LMCP::CheckResult::NoAnswer, event.error};
        if (handler) handler(delivery);
        break;
    }
    case LMCP::StackEventType::Pong: {
        LMCP_PongHandler handler = std::move(onPong_);
        onPong_ = nullptr;
        const LMCP_Pong pong{event.peer, event.result == LMCP::CheckResult::Ok,
                             event.result == LMCP::CheckResult::NoAnswer, event.roundTrip, event.error};
        if (handler) handler(pong);
        break;
    }
    }
}

void LMCP_ESP32::handleMessage(const LMCP::MessageEvent& message) {
    using LMCP::MessageEventType;
    if (message.type == MessageEventType::Response || message.type == MessageEventType::RequestTimedOut) {
        for (PendingRequest& entry : requests_) {
            if (!entry.active || entry.peer != message.peer || entry.topic != message.topic) continue;
            entry.active = false;
            const bool answered = message.type == MessageEventType::Response;
            LMCP_Response response{message.peer, answered && message.status == LMCP::ResponseStatus::Ok,
                                   !answered, message.status, message.content, message.size};
            if (entry.handler) entry.handler(response);
            return;
        }
        return;
    }
    Subscription* subscription = nullptr;
    for (Subscription& entry : subscriptions_)
        if (entry.active && entry.peer == message.peer && entry.topic == message.topic) subscription = &entry;
    switch (message.type) {
    case MessageEventType::Update:
        if (subscription != nullptr && subscription->handler) {
            LMCP_Update update{message.peer, message.content, message.size, message.sequence, message.lost};
            subscription->handler(update);
        }
        break;
    case MessageEventType::SubscriptionStarted:
        say(false, "LMCP: subscribed, updates every %lu ms", static_cast<unsigned long>(message.interval));
        break;
    case MessageEventType::SubscriptionRefused:
        report("subscription refused by", message.peer);
        if (subscription != nullptr) subscription->active = false;
        break;
    case MessageEventType::SubscriptionTimedOut:
    case MessageEventType::SubscriptionEnded:
        report("subscription ended with", message.peer);
        if (subscription != nullptr) subscription->active = false;
        break;
    default:
        break;
    }
}

#endif
