#pragma once

#include <cstdint>
#include <cstddef>
#include <span>

#include "types.hpp"

enum class packet_modifier_error_e {
    INVALID_PACKET_RANGE,
    PACKET_TOO_LARGE,
    INVALID_QFI
};

class PacketModifier {
public:
    void set_ipv4_tos(
        std::span<uint8_t> packet,
        std::size_t header_length,
        uint8_t tos
    ) const;

    std::expected<packet_t, packet_modifier_error_e>
    decapsulate_ul(
        std::span<const uint8_t> packet,
        std::size_t inner_packet_offset,
        std::size_t inner_packet_length
    ) const;

    std::expected<packet_t, packet_modifier_error_e>
    encapsulate_dl(
    std::span<const uint8_t> inner_packet,
    const ipv4_addr_t& upf_ip,
    const ipv4_addr_t& gnb_ip,
    teid_t remote_teid,
    uint8_t qfi,
    uint16_t source_port
    ) const;
};
