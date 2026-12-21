#pragma once
#include "packet_parser.hpp"


inline uint16_t read16_big_endian(
    std::span<const uint8_t> packet,
    std::size_t offset
) {
    return (static_cast<uint16_t>(packet[offset]) << 8) |
           static_cast<uint16_t>(packet[offset + 1]);
}

inline void write16_big_endian(
    std::span<uint8_t> packet,
    std::size_t offset,
    uint16_t value
) {
    packet[offset] = static_cast<uint8_t>(value >> 8);
    packet[offset + 1] = static_cast<uint8_t>(value);
}

inline uint32_t read32_big_endian(
    std::span<const uint8_t> packet,
    std::size_t offset
) {
    return (static_cast<uint32_t>(packet[offset]) << 24) |
           (static_cast<uint32_t>(packet[offset + 1]) << 16) |
           (static_cast<uint32_t>(packet[offset + 2]) << 8) |
            static_cast<uint32_t>(packet[offset + 3]);
}

inline void write32_big_endian(
    std::span<uint8_t> packet,
    std::size_t offset,
    uint32_t value
) {
    packet[offset] = static_cast<uint8_t>(value >> 24);
    packet[offset + 1] = static_cast<uint8_t>(value >> 16);
    packet[offset + 2] = static_cast<uint8_t>(value >> 8);
    packet[offset + 3] = static_cast<uint8_t>(value);
}

inline ipv4_addr_t read_ipv4_address(
    std::span<const uint8_t> packet, std::size_t offset
) {
    return {
        packet[offset],
        packet[offset + 1],
        packet[offset + 2],
        packet[offset + 3]
    };
}

inline uint16_t calculate_ipv4_checksum(
    std::span<const uint8_t> header
) {
    uint32_t sum = 0;

    for (std::size_t i = 0; i < header.size(); i += 2) {
        const uint16_t word =
            (static_cast<uint16_t>(header[i]) << 8) |
            (i + 1 < header.size() ? header[i + 1] : 0);

        sum += word;
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return static_cast<uint16_t>(~sum);
}
