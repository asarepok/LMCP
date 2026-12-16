#pragma once

// LMCP for ESP32 boards with a LoRa radio driven by RadioLib.
//
//   #include <RadioLib.h>
//   #include <LMCP_ESP32.h>
//
//   SX1278 radio = new Module(7, 3, 10, RADIOLIB_NC);
//   LMCP_ESP32 lmcp(radio);
//
//   void setup() {
//     Serial.begin(115200);
//     SPI.begin(4, 5, 6, 7);
//     ConfigLoRa_t config;          // your radio settings; every node must match
//     config.spreadingFactor = 7;
//     radio.begin(config);
//     lmcp.begin();                 // waits for provisioning the first time only
//   }
//   void loop() { lmcp.loop(); }
//
// The library's own types are in namespace LMCP, for example LMCP::Stack.
//
// The sketch configures the radio. LMCP uses it as configured and never
// changes its frequency, spreading factor, bandwidth, sync word or power.

#if defined(ARDUINO_ARCH_ESP32)

#include <Arduino.h>
#include <Preferences.h>
#include <RadioLib.h>

#include <functional>

#include "AppLink.h"
#include "Provisioning.h"
#include "Stack.h"
#include "internal/KeystreamRandom.h"

// begin(LMCP_DONT_WAIT) returns at once on a board that is not provisioned.
constexpr bool LMCP_DONT_WAIT = false;
// No status LED. Also what statusLed() uses on a board without LED_BUILTIN.
constexpr std::uint8_t LMCP_NO_LED = 0xff;
#ifdef LED_BUILTIN
constexpr std::uint8_t LMCP_BUILTIN_LED = LED_BUILTIN;
#else
constexpr std::uint8_t LMCP_BUILTIN_LED = LMCP_NO_LED;
#endif

// A request this node answers. Call reply(), busy() or refuse() once; with
// none of them the requester gets an empty OK answer.
class LMCP_Request {
public:
    std::uint16_t from;
    const std::uint8_t* data;
    std::size_t size;
    void reply(const void* content, std::size_t contentSize);
    void busy();
    void refuse();

private:
    friend class LMCP_ESP32;
    std::uint8_t* out_;
    std::size_t capacity_;
    std::size_t length_;
    LMCP::ResponseStatus status_;
};

// One update for one subscriber. Call send() to publish; skip it to send
// nothing this interval.
class LMCP_Publish {
public:
    std::uint16_t subscriber;
    void send(const void* content, std::size_t contentSize);

private:
    friend class LMCP_ESP32;
    std::uint8_t* out_;
    std::size_t capacity_;
    std::size_t length_;
    bool sent_;
};

// The answer to request(). ok is false when the peer refused, did not know
// the topic, was busy, or did not answer in time (timedOut).
struct LMCP_Response {
    std::uint16_t from;
    bool ok;
    bool timedOut;
    LMCP::ResponseStatus status;
    const std::uint8_t* data;
    std::size_t size;
};

struct LMCP_Update {
    std::uint16_t from;
    const std::uint8_t* data;
    std::size_t size;
    std::uint8_t sequence;
    // Updates missed so far on this subscription.
    std::uint32_t lost;
};

// The outcome of sendConfirmed(). ok means the destination confirmed receipt.
// noAnswer means no confirmation arrived in time; the data may still have
// arrived and only the confirmation was lost.
struct LMCP_Delivery {
    std::uint16_t to;
    bool ok;
    bool noAnswer;
    LMCP::SendError error;
};

// The outcome of ping(). roundTrip is in ms when ok.
struct LMCP_Pong {
    std::uint16_t from;
    bool ok;
    bool noAnswer;
    std::uint32_t roundTrip;
    LMCP::SendError error;
};

using LMCP_RequestHandler = std::function<void(LMCP_Request&)>;
using LMCP_PublishHandler = std::function<void(LMCP_Publish&)>;
using LMCP_ResponseHandler = std::function<void(const LMCP_Response&)>;
using LMCP_UpdateHandler = std::function<void(const LMCP_Update&)>;
using LMCP_DataHandler = std::function<void(std::uint16_t from, const std::uint8_t* data, std::size_t size)>;
using LMCP_DeliveryHandler = std::function<void(const LMCP_Delivery&)>;
using LMCP_PongHandler = std::function<void(const LMCP_Pong&)>;

class LMCP_ESP32 {
public:
    // console carries provisioning and the messages LMCP prints.
    explicit LMCP_ESP32(PhysicalLayer& radio, Stream& console = Serial);
    LMCP_ESP32(const LMCP_ESP32&) = delete;
    LMCP_ESP32& operator=(const LMCP_ESP32&) = delete;

    // Loads the stored identity, waiting for provisioning on first use, then
    // starts listening. Returns false if the node cannot start; the reason is
    // printed to the console.
    bool begin(bool waitForProvisioning = true);
    // An LED that shows LMCP's state: a slow blink while waiting for lmcp add,
    // a fast blink when the node cannot start (the reason is on the console),
    // off when running. Without a pin it uses the board's LED_BUILTIN, which
    // depends on the board chosen in Tools > Board. LMCP releases the pin while
    // the LED is off, so LEDs lit by HIGH or by LOW both work. Call before begin().
    void statusLed(std::uint8_t pin = LMCP_BUILTIN_LED);
    // Routes use only links with at least this SNR, in dB; every node must use
    // the same value. The default, -5 dB, suits SF7. Use -7.5 at SF8, -10 at
    // SF9, -12.5 at SF10, -15 at SF11 and -17.5 at SF12. Call before begin().
    void minimumRouteSnr(float dB);
    bool isProvisioned() const;
    // Call from loop() as often as possible.
    void loop();

    std::uint16_t nodeId() const;
    // This node's name, or nullptr when it has none.
    const char* name() const;
    // A node's ID from its name, ignoring case; 0 when unknown.
    std::uint16_t idOf(const char* nodeName) const;
    // A node's name from its ID, or nullptr when this board does not know it.
    const char* nameOf(std::uint16_t id) const;

    // Debug mode: print a line on the console for every packet this node
    // hears, sends or forwards: its type, who sent it and who it is for, the
    // neighbour it came from or goes to, and the signal it arrived with. Only
    // header fields are printed, never message contents or keys. Typing
    // "LMCP DEBUG ON" or "LMCP DEBUG OFF" in the Serial Monitor does the same.
    void debug(bool on = true);

    // Bench tests with every node in one room: never hear this node directly.
    bool ignore(const char* nodeName);
    bool ignore(std::uint16_t id);

    // Application data. reliable waits for each hop to confirm (DATA);
    // otherwise it is sent once (DATAI).
    bool send(const char* to, const void* data, std::size_t size, bool reliable = true);
    bool send(std::uint16_t to, const void* data, std::size_t size, bool reliable = true);
    void onData(LMCP_DataHandler handler);
    // Like send(), and the destination confirms receipt. handler runs once
    // with the outcome. One at a time: returns false while one is waiting.
    bool sendConfirmed(const char* to, const void* data, std::size_t size,
                       LMCP_DeliveryHandler handler, bool reliable = true);
    bool sendConfirmed(std::uint16_t to, const void* data, std::size_t size,
                       LMCP_DeliveryHandler handler, bool reliable = true);
    // Checks that a node answers. handler runs once with the outcome. One at
    // a time: returns false while a ping is waiting.
    bool ping(const char* node, LMCP_PongHandler handler);
    bool ping(std::uint16_t node, LMCP_PongHandler handler);

    // Application messaging (architecture.md §8). Topic names must stay valid,
    // for example string literals. Offer topics before or after begin().
    bool onRequest(const char* topic, LMCP_RequestHandler handler);
    bool onSubscribe(const char* topic, LMCP_PublishHandler handler);
    bool request(const char* node, const char* topic, LMCP_ResponseHandler handler,
                 const void* content = nullptr, std::size_t size = 0);
    bool request(std::uint16_t node, const char* topic, LMCP_ResponseHandler handler,
                 const void* content = nullptr, std::size_t size = 0);
    // interval in ms; lease 0 uses the network's default lease.
    bool subscribe(const char* node, const char* topic, std::uint32_t interval,
                   LMCP_UpdateHandler handler, std::uint32_t lease = 0);
    bool subscribe(std::uint16_t node, const char* topic, std::uint32_t interval,
                   LMCP_UpdateHandler handler, std::uint32_t lease = 0);
    bool unsubscribe(const char* node, const char* topic);
    bool unsubscribe(std::uint16_t node, const char* topic);

    // The engine underneath, for advanced use.
    LMCP::Stack& stack();

private:
    struct Board : LMCP::Platform {
        LMCP_ESP32* owner = nullptr;
        bool receiving = false;           // a packet was arriving at the last check
        std::uint32_t receivingSince = 0;
        std::uint32_t now() override;
        bool randomBytes(std::uint8_t* buffer, std::size_t size) override;
        bool load(const char* key, std::uint8_t* buffer, std::size_t capacity, std::size_t& size) override;
        bool save(const char* key, const std::uint8_t* data, std::size_t size) override;
        bool transmit(const std::uint8_t* packet, std::size_t size) override;
        bool channelBusy() override;
        std::uint32_t timeOnAir(std::size_t size) override;
    };
    struct Topic {
        const char* name;
        LMCP_RequestHandler onRequest;
        LMCP_PublishHandler onPublish;
        LMCP_ESP32* owner;
        bool offered;
    };
    struct PendingRequest {
        std::uint16_t peer;
        std::uint16_t topic;
        LMCP_ResponseHandler handler;
        bool active;
    };
    struct Subscription {
        std::uint16_t peer;
        std::uint16_t topic;
        LMCP_UpdateHandler handler;
        bool active;
    };

    PhysicalLayer& radio_;
    Stream& console_;
    Board board_;
    Preferences preferences_;
    LMCP::KeystreamRandom random_;
    LMCP::Provisioner provisioner_;
    LMCP::Stack stack_;
    LMCP::AppLink appLink_;
    bool storageOpen_;
    bool started_;
    bool failed_;
    std::uint8_t ledPin_;
    bool ledDriven_;
    bool ledLit_;
    char line_[LMCP::Provisioner::MAX_LINE];
    std::size_t lineLength_;
    bool lineTooLong_;
    bool debug_;
    LMCP_DataHandler onData_;
    LMCP_DeliveryHandler onDelivery_;
    LMCP_PongHandler onPong_;
    Topic topics_[LMCP_MAX_TOPICS];
    PendingRequest requests_[LMCP_MAX_REQUESTS];
    Subscription subscriptions_[LMCP_MAX_SUBSCRIPTIONS];

    bool seedRandom();
    void readConsole();
    bool fail();
    void updateLed();
    bool offerTopic(Topic& topic);
    static constexpr std::uint32_t MESSAGE_WAIT_MS = 20;  // ms without room before a line is dropped
    static constexpr std::uint32_t REPLY_WAIT_MS = 200;
    void say(bool reply, const char* format, ...) __attribute__((format(printf, 3, 4)));
    void writeLine(const char* text, std::size_t length, std::uint32_t patience);
    static void appLineThunk(void* context, const char* line, std::size_t length);
    void report(const char* text, std::uint16_t peer = 0);
    void startListening();
    void handleRadio();
    void tracePacket(const char* verb, const std::uint8_t* packet, std::size_t size,
                     bool heard, float rssi, float snr);
    const char* label(std::uint16_t id, char (&buffer)[8]) const;
    void handleEvent(const LMCP::StackEvent& event);
    void handleMessage(const LMCP::MessageEvent& message);
    static void radioInterrupt();
    static const char* recordThunk(void* context, const std::uint8_t* record, bool own);
    static void eventThunk(void* context, const LMCP::StackEvent& event);
    static LMCP::ResponseStatus requestThunk(void* context, std::uint16_t peer,
                                             const std::uint8_t* request, std::size_t requestSize,
                                             std::uint8_t* reply, std::size_t replyCapacity,
                                             std::size_t& replySize);
    static bool publishThunk(void* context, std::uint16_t subscriber, std::uint8_t* update,
                             std::size_t capacity, std::size_t& size);
};

#else
#error "LMCP_ESP32.h is for ESP32 boards. Select an ESP32 board in the Arduino IDE."
#endif
