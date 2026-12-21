#pragma once

#include <cstdint>
#include <cstddef>
#include <span>
#include <optional>
#include <expected>

#include "types.hpp"

enum class packet_parse_error_e {
    TRUNCATED_PACKET,
    INVALID_VERSION,
    INVALID_IHL,
    INVALID_IPV4_LENGTH,
    INVALID_UDP_LENGTH,
    INVALID_GTPU_LENGTH,
    INVALID_GTPU_VERSION,
    INVALID_GTPU_PROTOCOL_TYPE,
    INVALID_EXTENSION_LENGTH,
    INVALID_PDU_TYPE,
    INVALID_IP_PROTOCOL,
    INVALID_UDP_PORT,
    INVALID_GTPU_MESSAGE_TYPE,
    MISSING_QFI
};

struct ipv4_packet_info {
    ipv4_addr_t src_ip;
    ipv4_addr_t dst_ip;

    uint8_t tos;
    uint8_t protocol;

    uint16_t total_length;
    std::size_t header_length;
};

struct udp_packet_info {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
};

struct gtpu_packet_info {
    uint8_t flags;
    uint8_t message_type;
    uint16_t length;
    teid_t teid;
    std::optional<uint8_t> next_extension_header_type;
    std::size_t extension_headers_offset{};
};

struct gtpu_extension_info {
    std::optional<uint8_t> qfi;
    std::size_t payload_offset;
};

struct ul_packet_info {
    teid_t teid;
    std::optional<uint8_t> qfi;
    ipv4_packet_info inner_ip;
    std::size_t inner_packet_offset;
};

class PacketParser {
public:
    static std::expected<ul_packet_info, packet_parse_error_e>
    parse_ul(std::span<const uint8_t> packet);

    std::expected<ipv4_packet_info, packet_parse_error_e>
    parse_dl(std::span<const uint8_t> packet) const;

private:
    static std::expected<ipv4_packet_info, packet_parse_error_e>
    parse_ipv4_packet(std::span<const uint8_t> packet);

    static std::expected<udp_packet_info, packet_parse_error_e>
    parse_udp_packet(std::span<const uint8_t> packet);

    static std::expected<gtpu_packet_info, packet_parse_error_e>
    parse_gtpu(std::span<const uint8_t> packet);

    static std::expected<gtpu_extension_info, packet_parse_error_e>
    parse_gtpu_extensions(
        std::span<const uint8_t> packet,const gtpu_packet_info& gtpu);
};
