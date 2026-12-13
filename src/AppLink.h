#pragma once

#include <cstddef>
#include <cstdint>

#include "Stack.h"

// Lines between a computer application (for example a network monitor or a
// chat) and the node it is plugged into, next to the provisioning lines.
// The node acts as the application's radio. Data is hexadecimal.
//
//   LMCP ATTACH                                      LMCP ATTACHED v1 node=<id> net=<hex>
//   LMCP HEALTH                                      LMCP HEALTH node=<id> data=<hex>
//   LMCP NAMES?                                      LMCP NAME id=<id> name=<name> for each, then LMCP OK
//   LMCP SEND to=<id> data=<hex>                     LMCP OK, later LMCP DELIVERY ...
//   LMCP PING to=<id>                                LMCP OK, later LMCP PONG ...
//   LMCP SUBSCRIBE to=<id> topic=<name> every=<ms> [lease=<ms>]     LMCP OK
//   LMCP UNSUBSCRIBE to=<id> topic=<name>            LMCP OK
// A refused command answers LMCP ERROR <reason>: not-started, format, busy.
//
// After ATTACH the node also reports, as they happen:
//   LMCP RECV from=<id> data=<hex>
//   LMCP DELIVERY to=<id> result=ok|noanswer|failed [reason=<error>]
//   LMCP PONG from=<id> result=ok ms=<ms>      or result=noanswer|failed [reason=<error>]
//   LMCP PUBLISH from=<id> topic=<hex> seq=<n> lost=<n> data=<hex>
//   LMCP SUBSCRIBED from=<id> topic=<hex> every=<ms> lease=<ms>
//   LMCP REFUSED from=<id> topic=<hex> status=<n>
//   LMCP ENDED from=<id> topic=<hex>
//   LMCP RESPONSE from=<id> topic=<hex> status=<n> data=<hex>
//   LMCP CONNECTED peer=<id>
//   LMCP SENDFAILED peer=<id> reason=<error>
// Topic values are the 16-bit values of architecture.md §8.2.
namespace LMCP {

class AppLink {
public:
    // Longest line written, without its line ending.
    static constexpr std::size_t MAX_LINE = 2 * MAX_APPLICATION_DATA_SIZE + 96;
    // Writes one line; the writer adds the line ending.
    using Writer = void (*)(void* context, const char* line, std::size_t length);

    AppLink(Stack& stack, Writer write, void* context);
    AppLink(const AppLink&) = delete;
    AppLink& operator=(const AppLink&) = delete;

    // Returns true when line is one of the commands above; it has then been answered.
    bool handle(const char* line);
    // Pass every Stack event; it is reported once an application has attached.
    void event(const StackEvent& event);
    bool attached() const { return attached_; }

private:
    struct TopicName {
        char text[33];
        bool used;
    };
    Stack& stack_;
    Writer write_;
    void* context_;
    bool attached_;
    // Stack keeps topic names by pointer until the work is done.
    TopicName topics_[LMCP_MAX_SUBSCRIPTIONS + 2];

    const char* keepTopic(const char* name, std::size_t length);
    void line(const char* format, ...) __attribute__((format(printf, 2, 3)));
    void lineWithData(const char* prefix, const std::uint8_t* data, std::size_t size);
    void answer(bool ok, const char* reason);
};

} // namespace LMCP
