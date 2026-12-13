#pragma once

#include <cstddef>
#include <cstdint>

namespace LMCP {

// A random generator for boards whose hardware source is only truly random
// at certain times. Seed it once from true entropy; it then expands the seed
// with ChaCha20 and replaces its key after every output, so earlier output
// cannot be recovered from a later state ("fast key erasure").
class KeystreamRandom {
public:
    KeystreamRandom();
    ~KeystreamRandom();
    KeystreamRandom(const KeystreamRandom&) = delete;
    KeystreamRandom& operator=(const KeystreamRandom&) = delete;

    // Mixes in entropy. The first call with at least 32 bytes makes it ready.
    void mix(const std::uint8_t* bytes, std::size_t size);
    bool ready() const;
    // Returns false until seeded.
    bool fill(std::uint8_t* out, std::size_t size);

private:
    std::uint8_t key_[32];
    bool ready_;
};

} // namespace LMCP
