// A simulated four-node LMCP mesh in real time, for developing and showing
// the lmcp app without hardware: drone (1), relay1 (2), relay2 (3) and
// ground (4), the ground station being an administrator. The ground node's
// USB lines (AppLink) are on a pseudo-terminal whose path is printed:
//
//   lmcp_mesh_fixture [--fail-relay2 START,END] [--seed N] [--trace]
//   lmcp app --port /dev/ttys012
//
// Each link has its own signal and packet loss. --fail-relay2 switches relay2
// off from START to END seconds, so the network must recover. --trace prints
// every transmission and which nodes received it on standard error.
#include "AppLink.h"
#include "Stack.h"
#include "internal/monocypher/monocypher-ed25519.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <random>
#include <string>
#include <sys/select.h>
#include <termios.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

constexpr unsigned NODES = 4;
const char* const NAMES[NODES] = {"drone", "relay1", "relay2", "ground"};

// Time on air for SF7, 125 kHz, coding rate 4/5, 8-symbol preamble, CRC on.
std::uint32_t loraTimeOnAir(std::size_t size) {
    const double symbol = 1.024;  // ms
    const double payload = 8 + std::max(std::ceil((8.0 * size - 28 + 28 + 16) / 28.0) * 5, 0.0);
    return static_cast<std::uint32_t>((12.25 + payload) * symbol + 0.5);
}

struct Link {
    double rssi;     // dBm
    double snr;      // dB
    double loss;     // probability a packet is lost
};

struct Mesh;

struct Board : LMCP::Platform {
    Mesh* mesh = nullptr;
    unsigned index = 0;
    std::map<std::string, std::vector<std::uint8_t>> flash;
    std::uint32_t now() override;
    bool randomBytes(std::uint8_t* buffer, std::size_t size) override;
    bool load(const char* key, std::uint8_t* buffer, std::size_t capacity, std::size_t& size) override {
        auto found = flash.find(key);
        if (found == flash.end() || found->second.size() > capacity) return false;
        size = found->second.size();
        if (size != 0) std::memcpy(buffer, found->second.data(), size);
        return true;
    }
    bool save(const char* key, const std::uint8_t* data, std::size_t size) override {
        flash[key].assign(data, data + size);
        return true;
    }
    bool transmit(const std::uint8_t* packet, std::size_t size) override;
    bool channelBusy() override;
    std::uint32_t timeOnAir(std::size_t size) override { return loraTimeOnAir(size); }
};

bool trace = false;

const char* typeName(std::uint8_t type) {
    static const char* const names[] = {"?", "DATA", "DATAI", "AUTHA", "AUTHREP", "AUTHO", "RREQ", "RREP",
                                        "?", "ACK", "HACK", "MODI", "SRC", "PING", "PONG"};
    return type < sizeof(names) / sizeof(names[0]) ? names[type] : "?";
}

unsigned field(const std::vector<std::uint8_t>& p, std::size_t at) {
    return p.size() >= at + 2 ? (p[at] << 8) | p[at + 1] : 0;
}

struct InFlight {
    unsigned from;
    std::uint32_t arrives;
    std::vector<std::uint8_t> bytes;
};

struct Mesh {
    std::chrono::steady_clock::time_point started = std::chrono::steady_clock::now();
    std::mt19937 random;
    Board boards[NODES];
    std::vector<InFlight> flying;
    // links[from][to]; a zero loss of 1.0 means out of range.
    Link links[NODES][NODES];
    bool off[NODES] = {};

    std::uint32_t clock() const {
        return static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started).count());
    }
    bool inRange(unsigned from, unsigned to) const { return from != to && links[from][to].loss < 1.0; }
    void link(unsigned a, unsigned b, double rssi, double snr, double loss) {
        links[a][b] = {rssi, snr, loss};
        links[b][a] = {rssi - 1.5, snr - 0.5, loss};  // slightly asymmetric, as real links are
    }
};

std::uint32_t Board::now() { return mesh->clock(); }
bool Board::randomBytes(std::uint8_t* buffer, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i) buffer[i] = static_cast<std::uint8_t>(mesh->random());
    return true;
}
bool Board::transmit(const std::uint8_t* packet, std::size_t size) {
    if (mesh->off[index]) return true;
    mesh->flying.push_back({index, mesh->clock() + timeOnAir(size), std::vector<std::uint8_t>(packet, packet + size)});
    return true;
}
bool Board::channelBusy() {
    for (const InFlight& packet : mesh->flying)
        if (packet.from == index || mesh->inRange(packet.from, index)) return true;
    return false;
}

// The ground node's USB port.
int master = -1;
void writeLine(void*, const char* line, std::size_t length) {
    std::string text(line, length);
    text += "\r\n";
    // A full buffer means no program is reading: drop the line, as a board does.
    if (write(master, text.data(), text.size()) < 0 && errno != EAGAIN) std::perror("write");
}

LMCP::AppLink* appLink = nullptr;
void groundEvent(void*, const LMCP::StackEvent& event) { appLink->event(event); }

} // namespace

int main(int argc, char** argv) {
    unsigned seed = 7;
    double failStart = -1, failEnd = -1;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--trace") == 0) trace = true;
        else if (std::strcmp(argv[i], "--seed") == 0 && i + 1 < argc) seed = static_cast<unsigned>(std::atoi(argv[++i]));
        else if (std::strcmp(argv[i], "--fail-relay2") == 0 && i + 1 < argc &&
                 std::sscanf(argv[++i], "%lf,%lf", &failStart, &failEnd) == 2) {}
        else {
            std::fprintf(stderr, "usage: %s [--fail-relay2 START,END] [--seed N] [--trace]\n", argv[0]);
            return 2;
        }
    }

    static Mesh mesh;
    mesh.random.seed(seed);
    for (auto& row : mesh.links)
        for (Link& cell : row) cell = {0, 0, 1.0};
    mesh.link(0, 1, -86, 7.5, 0.02);     // drone - relay1: good
    mesh.link(1, 2, -112, -1.0, 0.08);   // relay1 - relay2: the long hop
    mesh.link(2, 3, -91, 6.0, 0.03);     // relay2 - ground: good
    mesh.link(1, 3, -124, -8.0, 0.70);   // relay1 - ground: barely, a poor backup

    // Identities signed by a test root, and every node's name.
    std::uint8_t rootPrivate[64], rootPublic[32], keySeed[32] = {0x51};
    crypto_ed25519_key_pair(rootPrivate, rootPublic, keySeed);
    std::vector<std::uint8_t> names;
    for (unsigned i = 0; i < NODES; ++i) {
        names.push_back(0);
        names.push_back(static_cast<std::uint8_t>(i + 1));
        names.push_back(static_cast<std::uint8_t>(std::strlen(NAMES[i])));
        names.insert(names.end(), NAMES[i], NAMES[i] + std::strlen(NAMES[i]));
    }
    const std::uint8_t roles[NODES] = {LMCP::ROLE_ENDPOINT, LMCP::ROLE_RELAY, LMCP::ROLE_RELAY,
                                       LMCP::ROLE_ENDPOINT | LMCP::ROLE_ADMINISTRATOR};
    for (unsigned i = 0; i < NODES; ++i) {
        Board& board = mesh.boards[i];
        board.mesh = &mesh;
        board.index = i;
        std::uint8_t key[64];
        LMCP::IdentityRecord record{};
        keySeed[0] = static_cast<std::uint8_t>(i + 1);
        crypto_ed25519_key_pair(key, record.publicSigningKey, keySeed);
        record.networkId = 0x0d0e;
        record.nodeId = static_cast<std::uint16_t>(i + 1);
        record.roles = roles[i];
        record.recordVersion = 1;
        std::uint8_t bytes[LMCP::IDENTITY_RECORD_SIZE];
        LMCP::writeIdentityRecord(record, bytes, sizeof(bytes));
        crypto_ed25519_sign(record.rootSignature, rootPrivate, bytes,
                            LMCP::IDENTITY_RECORD_SIZE - LMCP::ROOT_SIGNATURE_SIZE);
        LMCP::writeIdentityRecord(record, bytes, sizeof(bytes));
        board.flash[LMCP::storage::IDENTITY].assign(bytes, bytes + sizeof(bytes));
        board.flash[LMCP::storage::SIGNING_KEY].assign(key, key + sizeof(key));
        board.flash[LMCP::storage::ROOT_KEY].assign(rootPublic, rootPublic + sizeof(rootPublic));
        board.flash[LMCP::storage::SEQUENCE].assign(4, 0);
        board.flash[LMCP::storage::PACKET_POSITION].assign(2, 0);
        board.flash[LMCP::storage::NAMES] = names;
    }
    static LMCP::Stack drone(mesh.boards[0]), relay1(mesh.boards[1]), relay2(mesh.boards[2]), ground(mesh.boards[3]);
    LMCP::Stack* stacks[NODES] = {&drone, &relay1, &relay2, &ground};
    for (LMCP::Stack* stack : stacks)
        if (stack->begin() != LMCP::BeginResult::Ok) {
            std::fprintf(stderr, "a simulated node did not start\n");
            return 1;
        }

    // The pseudo-terminal the app opens as the ground node's port.
    master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0 || grantpt(master) != 0 || unlockpt(master) != 0) {
        std::perror("pseudo-terminal");
        return 1;
    }
    const char* port = ptsname(master);
    const int keepOpen = open(port, O_RDWR | O_NOCTTY);  // so reads work before the app connects
    termios mode{};
    tcgetattr(keepOpen, &mode);
    cfmakeraw(&mode);
    tcsetattr(keepOpen, TCSANOW, &mode);
    fcntl(master, F_SETFL, fcntl(master, F_GETFL) | O_NONBLOCK);
    static LMCP::AppLink link(ground, writeLine, nullptr);
    appLink = &link;
    ground.onEvent(groundEvent, nullptr);
    std::printf("Simulated mesh running: drone - relay1 - relay2 - ground\n");
    if (failStart >= 0) std::printf("relay2 switches off from %.0f s to %.0f s\n", failStart, failEnd);
    std::printf("Ground node's port: %s\n", port);
    std::printf("Run: lmcp app --port %s\n", port);
    std::fflush(stdout);

    std::normal_distribution<double> fading(0.0, 1.5);
    std::uniform_real_distribution<double> chance(0.0, 1.0);
    std::string input;
    for (;;) {
        // Lines from the app.
        char buffer[512];
        const ssize_t got = read(master, buffer, sizeof(buffer));
        for (ssize_t i = 0; i < got; ++i) {
            const char c = buffer[i];
            if (c == '\n' || c == '\r') {
                if (!input.empty() && !link.handle(input.c_str())) {
                    if (input.compare(0, 5, "LMCP ") == 0) writeLine(nullptr, "LMCP ERROR unknown-command", 26);
                }
                input.clear();
            } else if (input.size() < 1024) {
                input += c;
            }
        }

        const double seconds = mesh.clock() / 1000.0;
        mesh.off[2] = failStart >= 0 && seconds >= failStart && seconds < failEnd;

        // Deliver packets whose airtime has ended, with each link's loss and fading.
        const std::uint32_t now = mesh.clock();
        std::vector<InFlight> arrived;
        for (auto it = mesh.flying.begin(); it != mesh.flying.end();) {
            if (static_cast<std::int32_t>(now - it->arrives) >= 0) {
                arrived.push_back(*it);
                it = mesh.flying.erase(it);
            } else {
                ++it;
            }
        }
        for (const InFlight& packet : arrived) {
            std::string heard;
            for (unsigned to = 0; to < NODES; ++to) {
                if (!mesh.inRange(packet.from, to) || mesh.off[to]) continue;
                const Link& l = mesh.links[packet.from][to];
                if (chance(mesh.random) < l.loss) {
                    heard += std::string(" -") + NAMES[to];
                    continue;
                }
                heard += std::string(" +") + NAMES[to];
                const double rssi = l.rssi + fading(mesh.random);
                const double snr = l.snr + fading(mesh.random);
                stacks[to]->receive(packet.bytes.data(), packet.bytes.size(),
                                    static_cast<std::int16_t>(std::lround(rssi)),
                                    static_cast<std::int8_t>(std::lround(snr * 4)));
            }
            if (trace && packet.bytes.size() >= 15) {
                const auto& b = packet.bytes;
                std::fprintf(stderr, "%8.3f %-6s %-7s src=%u dst=%u next=%u id=%u len=%zu%s\n",
                             now / 1000.0, NAMES[packet.from], typeName(b[1]), field(b, 4), field(b, 6),
                             field(b, 8), field(b, 13), b.size(), heard.c_str());
            }
        }
        for (unsigned i = 0; i < NODES; ++i)
            if (!mesh.off[i]) stacks[i]->poll();
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
}
