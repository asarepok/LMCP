#include "KeystreamRandom.h"
#include "monocypher/monocypher.h"

#include <cstring>

namespace LMCP {

KeystreamRandom::KeystreamRandom() : key_{}, ready_(false) {}

KeystreamRandom::~KeystreamRandom() { crypto_wipe(key_, sizeof(key_)); }

void KeystreamRandom::mix(const std::uint8_t* bytes, std::size_t size) {
    if (bytes == nullptr || size == 0) return;
    // New key = BLAKE2b-256(old key || input).
    crypto_blake2b_ctx context;
    crypto_blake2b_init(&context, sizeof(key_));
    crypto_blake2b_update(&context, key_, sizeof(key_));
    crypto_blake2b_update(&context, bytes, size);
    crypto_blake2b_final(&context, key_);
    if (size >= 32) ready_ = true;
}

bool KeystreamRandom::ready() const { return ready_; }

bool KeystreamRandom::fill(std::uint8_t* out, std::size_t size) {
    if (!ready_ || (out == nullptr && size != 0)) return false;
    static const std::uint8_t nonce[8] = {0};
    std::uint8_t block[64];
    while (size != 0) {
        // The key changes every block, so the nonce can stay fixed.
        crypto_chacha20_djb(block, nullptr, sizeof(block), key_, nonce, 0);
        std::memcpy(key_, block, sizeof(key_));
        const std::size_t take = size < 32 ? size : 32;
        std::memcpy(out, block + 32, take);
        out += take;
        size -= take;
    }
    crypto_wipe(block, sizeof(block));
    return true;
}

} // namespace LMCP
