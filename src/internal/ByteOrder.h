#pragma once

#include <cstdint>

namespace lmcp {
namespace detail {

// LMCP sends the most significant byte first. See architecture.md §3.2.
inline void writeUint16(std::uint8_t* buffer, std::uint16_t value) {
    buffer[0] = static_cast<std::uint8_t>(value >> 8);
    buffer[1] = static_cast<std::uint8_t>(value);
}

inline std::uint16_t readUint16(const std::uint8_t* buffer) {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(buffer[0]) << 8) | buffer[1]);
}

inline void writeUint32(std::uint8_t* buffer, std::uint32_t value) {
    buffer[0] = static_cast<std::uint8_t>(value >> 24);
    buffer[1] = static_cast<std::uint8_t>(value >> 16);
    buffer[2] = static_cast<std::uint8_t>(value >> 8);
    buffer[3] = static_cast<std::uint8_t>(value);
}

inline std::uint32_t readUint32(const std::uint8_t* buffer) {
    return (static_cast<std::uint32_t>(buffer[0]) << 24) |
           (static_cast<std::uint32_t>(buffer[1]) << 16) |
           (static_cast<std::uint32_t>(buffer[2]) << 8) |
           static_cast<std::uint32_t>(buffer[3]);
}

} // namespace detail
} // namespace lmcp
