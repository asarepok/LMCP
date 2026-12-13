#pragma once

#include "Stack.h"

namespace LMCP {

// The board side of provisioning: text lines between the provisioning tool
// and a board, for example over USB serial. Independent of the connection.
//
// Board, while not provisioned, every few seconds:
//   LMCP HELLO v1 pub=<64 hex>
// Tool -> board, and the board's reply:
//   LMCP INFO
//     LMCP INFO v1 state=waiting pub=<hex>
//     LMCP INFO v1 state=provisioned node=<hex> net=<hex> version=<n> pub=<hex>
//   LMCP PROVISION rec=<206 hex> root=<64 hex> [lease=<ms>] [names=<hex>]
//     LMCP OK node=<hex>            or   LMCP ERROR <reason>
//   LMCP NAMES names=<hex>            (provisioned boards only)
//     LMCP OK names=<count>         or   LMCP ERROR <reason>
//
// A first PROVISION must carry a record signed by the root for this board's
// public key. A provisioned board accepts only the same root, and then only a
// newer record for the same node and key (for example new roles). Changing
// the root needs a wipe. names uses the layout read by Stack::begin().
class Provisioner {
public:
    static constexpr std::size_t MAX_LINE = 1024;

    explicit Provisioner(Platform& platform);
    ~Provisioner();
    Provisioner(const Provisioner&) = delete;
    Provisioner& operator=(const Provisioner&) = delete;

    // Reads storage. A board that is not provisioned gets a new key pair,
    // kept in memory until it is provisioned. Returns false if no random
    // bytes were available.
    bool start();
    bool provisioned() const;
    // The HELLO line, without a line ending. Empty once provisioned.
    std::size_t hello(char* out, std::size_t capacity) const;
    // Handles one received line (without its line ending). Writes the reply
    // and returns its length, or 0 when the line is not for LMCP.
    std::size_t handle(const char* line, char* reply, std::size_t capacity);

private:
    Platform& platform_;
    bool provisioned_;
    std::uint8_t pendingKey_[SIGNING_PRIVATE_KEY_SIZE];
    std::uint8_t publicKey_[SIGNING_PUBLIC_KEY_SIZE];
    IdentityRecord record_;
    std::uint8_t root_[SIGNING_PUBLIC_KEY_SIZE];

    std::size_t provision(const char* arguments, char* reply, std::size_t capacity);
    std::size_t names(const char* arguments, char* reply, std::size_t capacity);
    std::size_t info(char* reply, std::size_t capacity) const;
};

// Checks the stored node-name layout: Node ID (uint16), length 1 to 16,
// then lowercase letters, digits, '-' or '_'. Returns the entry count, or -1.
int checkNames(const std::uint8_t* names, std::size_t size);

} // namespace LMCP
