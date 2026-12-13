// A board's provisioning side on standard input and output, for testing the
// lmcp tool without hardware. It runs the same Provisioner as the boards,
// with storage in memory. The first argument seeds the board's key. With a
// second argument "stopped", its node is not running and cannot broadcast.
#include "Provisioning.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <string>
#include <vector>

namespace {

struct MemoryBoard : LMCP::Platform {
    std::map<std::string, std::vector<std::uint8_t>> values;
    std::uint8_t next;
    explicit MemoryBoard(std::uint8_t seed) : next(seed) {}
    std::uint32_t now() override { return 0; }
    bool randomBytes(std::uint8_t* buffer, std::size_t size) override {
        for (std::size_t i = 0; i < size; ++i) buffer[i] = next++;
        return true;
    }
    bool load(const char* key, std::uint8_t* buffer, std::size_t capacity, std::size_t& size) override {
        auto found = values.find(key);
        if (found == values.end() || found->second.size() > capacity) return false;
        size = found->second.size();
        if (size != 0) std::memcpy(buffer, found->second.data(), size);
        return true;
    }
    bool save(const char* key, const std::uint8_t* data, std::size_t size) override {
        values[key].assign(data, data + size);
        return true;
    }
    bool transmit(const std::uint8_t*, std::size_t) override { return true; }
    std::uint32_t timeOnAir(std::size_t size) override { return static_cast<std::uint32_t>(size); }
};

// Stands in for the node: keeps the records it would broadcast.
struct Node {
    bool running = true;
    std::vector<std::string> broadcasts;
    static const char* handle(void* context, const std::uint8_t* record, bool own) {
        auto* node = static_cast<Node*>(context);
        if (!node->running) return "not-started";
        char text[2 * LMCP::IDENTITY_RECORD_SIZE + 8];
        int at = std::snprintf(text, sizeof(text), "%s:", own ? "own" : "any");
        for (std::size_t i = 0; i < LMCP::IDENTITY_RECORD_SIZE; ++i)
            at += std::snprintf(text + at, sizeof(text) - static_cast<std::size_t>(at), "%02x", record[i]);
        node->broadcasts.emplace_back(text);
        return nullptr;
    }
};

} // namespace

int main(int argc, char** argv) {
    MemoryBoard board(static_cast<std::uint8_t>(argc > 1 ? std::atoi(argv[1]) : 1));
    LMCP::Provisioner provisioner(board);
    Node node;
    node.running = !(argc > 2 && std::strcmp(argv[2], "stopped") == 0);
    provisioner.onRecord(&Node::handle, &node);
    if (!provisioner.start()) return 1;
    char text[LMCP::Provisioner::MAX_LINE];
    // Sketch output that is not for the tool, then the HELLO line.
    std::printf("LMCP: not provisioned yet\n");
    if (provisioner.hello(text, sizeof(text)) != 0) std::printf("%s\n", text);
    std::fflush(stdout);
    std::string line;
    while (std::getline(std::cin, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.size() >= LMCP::Provisioner::MAX_LINE) continue;
        if (provisioner.handle(line.c_str(), text, sizeof(text)) != 0) std::printf("%s\n", text);
        // What the stored values look like, for the tests.
        if (line == "TEST DUMP") {
            for (const auto& value : board.values) {
                std::printf("TEST %s=", value.first.c_str());
                for (std::uint8_t b : value.second) std::printf("%02x", b);
                std::printf("\n");
            }
            for (const std::string& sent : node.broadcasts) std::printf("TEST broadcast=%s\n", sent.c_str());
            std::printf("TEST END\n");
        }
        std::fflush(stdout);
    }
    return 0;
}
