#include "packet_parser.hpp"
#include "utils.hpp"

// ----------------- ipv4 -----------------
constexpr std::size_t kIpv4MinHeaderSize = 20;

constexpr std::size_t kIpv4TotalLengthOffset = 2;
constexpr std::size_t kIpv4SrcAddrOffset = 12;
constexpr std::size_t kIpv4DstAddrOffset = 16;

constexpr uint8_t kIpv4Version = 4;
constexpr uint8_t kIpv4VersionShift = 4;
constexpr uint8_t kIpv4IhlMask = 0x0F;

// ----------------- udp -----------------
constexpr std::size_t kUdpMinHeaderSize = 8;

constexpr std::size_t kUdpSrcPortOffset = 0;
constexpr std::size_t kUdpDstPortOffset = 2;
constexpr std::size_t kUdpTotalLengthOffset = 4;
constexpr std::size_t kUdpChecksumOffset = 6;

constexpr uint8_t kUdpProtocolNum = 17;
constexpr uint16_t kUdpUlPort = 2152;

// ----------------- GTP-U -----------------
constexpr std::size_t kGtpuMinHeaderSize = 8;
constexpr std::size_t kGtpuMinExtHeaderSize = 4;
constexpr std::size_t kGtpuOptionalFieldsSize = 4;

constexpr std::size_t kGtpuFlagsOffset = 0;
constexpr std::size_t kGtpuMessageTypeOffset = 1;
constexpr std::size_t kGtpuLengthOffset = 2;
constexpr std::size_t kGtpuTeidOffset = 4;
constexpr std::size_t kGtpuExtensionHeaderOffset = 12;
constexpr std::size_t kGtpuNextExtTypeOffset = 11;
constexpr std::size_t kGtpuContentFirstByteOffset = 1;
constexpr std::size_t kGtpuContentSecondByteOffset = 2;

constexpr uint8_t kGtpuVersionShift = 5;
constexpr uint8_t kGtpuVersionMask = 0x07;
constexpr uint8_t kGtpuVersion = 1;

constexpr uint8_t kGtpuPtMask = 0x10;
constexpr uint8_t kGtpuEFlag = 0x04;
constexpr uint8_t kGtpuSFlag = 0x02;
constexpr uint8_t kGtpuPnFlag = 0x01;

constexpr uint8_t kGtpuExtTypePduSessionContainer = 0x85;
constexpr uint8_t kGtpuMessageTypeGPdu = 255;


std::expected<ipv4_packet_info, packet_parse_error_e>
PacketParser::parse_ipv4_packet(std::span<const uint8_t> packet) {

    if (packet.size() < kIpv4MinHeaderSize) {
        return std::unexpected(
            packet_parse_error_e::TRUNCATED_PACKET
        );
    }

    const uint8_t version = packet[0] >> kIpv4VersionShift;
    const uint8_t ihl = packet[0] & kIpv4IhlMask;

    if (version != kIpv4Version) {
        return std::unexpected(
            packet_parse_error_e::INVALID_VERSION
        );
    }

    if (ihl < 5) {
        return std::unexpected(
            packet_parse_error_e::INVALID_IHL
        );
    }

    const std::size_t header_length = ihl * 4;

    if (header_length > packet.size()) {
        return std::unexpected(
            packet_parse_error_e::TRUNCATED_PACKET
        );
    }

    const uint16_t total_length =
        read16_big_endian(packet, kIpv4TotalLengthOffset);

    if (total_length < header_length ||
        total_length > packet.size()) {
        return std::unexpected(
            packet_parse_error_e::INVALID_IPV4_LENGTH
        );
    }

    const ipv4_addr_t src_ip =
        read_ipv4_address(packet, kIpv4SrcAddrOffset);

    const ipv4_addr_t dst_ip =
        read_ipv4_address(packet, kIpv4DstAddrOffset);

    return ipv4_packet_info{
        src_ip,
        dst_ip,
        packet[1],
        packet[9],
        total_length,
        header_length
    };
}

std::expected<udp_packet_info, packet_parse_error_e>
PacketParser::parse_udp_packet(std::span<const uint8_t> packet) {

    if (packet.size() < kUdpMinHeaderSize) {
        return std::unexpected(packet_parse_error_e::TRUNCATED_PACKET);
    }

    uint16_t length = read16_big_endian(packet, kUdpTotalLengthOffset);
    if (length < kUdpMinHeaderSize) {
        return std::unexpected(packet_parse_error_e::INVALID_UDP_LENGTH);
    }

    if (length > packet.size()) {
        return std::unexpected(packet_parse_error_e::TRUNCATED_PACKET);
    }

    return udp_packet_info {
        read16_big_endian(packet, kUdpSrcPortOffset),
        read16_big_endian(packet, kUdpDstPortOffset),
        length,
        read16_big_endian(packet, kUdpChecksumOffset)
    };
}

std::expected<gtpu_packet_info, packet_parse_error_e>
PacketParser::parse_gtpu(std::span<const uint8_t> packet) {

    if (packet.size() < kGtpuMinHeaderSize) {
        return std::unexpected(
            packet_parse_error_e::TRUNCATED_PACKET
        );
    }

    const uint8_t flags = packet[kGtpuFlagsOffset];

    const uint8_t version =
        (flags >> kGtpuVersionShift) & kGtpuVersionMask;

    if (version != kGtpuVersion) {
        return std::unexpected(
            packet_parse_error_e::INVALID_GTPU_VERSION
        );
    }

    if ((flags & kGtpuPtMask) == 0) {
        return std::unexpected(
            packet_parse_error_e::INVALID_GTPU_PROTOCOL_TYPE
        );
    }

    const uint16_t length =
        read16_big_endian(packet, kGtpuLengthOffset);

    if (length > packet.size() - kGtpuMinHeaderSize) {
        return std::unexpected(
            packet_parse_error_e::TRUNCATED_PACKET
        );
    }

    if (length < packet.size() - kGtpuMinHeaderSize) {
        return std::unexpected(
            packet_parse_error_e::INVALID_GTPU_LENGTH
        );
    }

    const bool e_flag = flags & kGtpuEFlag;   // presence of extention
    const bool s_flag = flags & kGtpuSFlag;   // presence of sequence num
    const bool pn_flag = flags & kGtpuPnFlag; // presence of N-PDU - numeration fot 2G and 3G

    const bool has_optional_fields = e_flag || s_flag || pn_flag;

    if (has_optional_fields &&
        length < kGtpuOptionalFieldsSize) {
        return std::unexpected(
            packet_parse_error_e::INVALID_GTPU_LENGTH
        );
    }

    std::optional<uint8_t> next_extension_type;
    std::size_t extension_offset = 0;

    if (e_flag) {
        if (length < kGtpuOptionalFieldsSize + kGtpuMinExtHeaderSize) {
            return std::unexpected(
                packet_parse_error_e::INVALID_GTPU_LENGTH
            );
        }

        next_extension_type = packet[kGtpuNextExtTypeOffset];
        extension_offset = kGtpuExtensionHeaderOffset;
    }

    return gtpu_packet_info{
        flags,
        packet[kGtpuMessageTypeOffset],
        length,
        read32_big_endian(packet, kGtpuTeidOffset),
        next_extension_type,
        extension_offset
    };
}

std::expected<gtpu_extension_info, packet_parse_error_e>
PacketParser::parse_gtpu_extensions(
    std::span<const uint8_t> packet, const gtpu_packet_info& gtpu) {

    const bool has_optional_fields =
    gtpu.flags & (kGtpuEFlag | kGtpuSFlag | kGtpuPnFlag);

    const std::size_t payload_offset =
        kGtpuMinHeaderSize +
        (has_optional_fields ? kGtpuOptionalFieldsSize : 0);

    if (!gtpu.next_extension_header_type.has_value()) {
        return gtpu_extension_info{
            std::nullopt,
            payload_offset};
    }

    uint8_t extension_header_type =
        gtpu.next_extension_header_type.value();

    std::size_t extension_offset =
        gtpu.extension_headers_offset;

    const std::size_t gtpu_end =
        kGtpuMinHeaderSize + gtpu.length;

    std::optional<uint8_t> qfi = std::nullopt;

    while (extension_header_type != 0) {

        if (extension_offset > gtpu_end ||
            gtpu_end - extension_offset < kGtpuMinExtHeaderSize) {
            return std::unexpected(
                packet_parse_error_e::INVALID_EXTENSION_LENGTH
            );
        }

        const uint8_t len_field = packet[extension_offset];
        const std::size_t extension_length = len_field * 4;

        if (len_field == 0 ||
            extension_length > gtpu_end - extension_offset) {
            return std::unexpected(
                packet_parse_error_e::INVALID_EXTENSION_LENGTH
            );
        }

        if (extension_header_type == kGtpuExtTypePduSessionContainer) {

            const uint8_t pdu_type =
                (packet[extension_offset +
                    kGtpuContentFirstByteOffset] >> 4) & 0x0F;

            if (pdu_type != 1) {
                return std::unexpected(
                    packet_parse_error_e::INVALID_PDU_TYPE
                );
            }

            qfi = packet[extension_offset +
                     kGtpuContentSecondByteOffset] & 0x3F;
        }

        const uint8_t next_type =
            packet[extension_offset + extension_length - 1];

        extension_offset += extension_length;
        extension_header_type = next_type;
    }

    return gtpu_extension_info{
        qfi,
        extension_offset
    };
}

std::expected<ul_packet_info, packet_parse_error_e>
    PacketParser::parse_ul(std::span<const uint8_t> packet) {

    auto outer_ip = parse_ipv4_packet(packet);

    if (!outer_ip.has_value()) {
        return std::unexpected(outer_ip.error());
    }

    if (outer_ip->protocol != kUdpProtocolNum) {
        return std::unexpected(
            packet_parse_error_e::INVALID_IP_PROTOCOL);
    }

    auto outer_ip_payload = packet.subspan(
        outer_ip->header_length,
        outer_ip->total_length - outer_ip->header_length
    );

    auto udp = parse_udp_packet(outer_ip_payload);

    if (!udp.has_value()) {
        return std::unexpected(udp.error());
    }

    if (udp->dst_port != kUdpUlPort) {
        return std::unexpected(packet_parse_error_e::INVALID_UDP_PORT);
    }

    auto udp_payload = outer_ip_payload.subspan(
        kUdpMinHeaderSize,
        udp->length - kUdpMinHeaderSize
    );

    auto gtpu = parse_gtpu(udp_payload);

    if (!gtpu.has_value()) {
        return std::unexpected(gtpu.error());
    }

    if (gtpu->message_type != kGtpuMessageTypeGPdu) {
        return std::unexpected(packet_parse_error_e::INVALID_GTPU_MESSAGE_TYPE);
    }

    auto gtpu_extension = parse_gtpu_extensions(udp_payload, gtpu.value());

    if (!gtpu_extension.has_value()) {
        return std::unexpected(gtpu_extension.error());
    }

    if (!gtpu_extension->qfi.has_value()) {
        return std::unexpected(packet_parse_error_e::MISSING_QFI);
    }

    auto gtpu_payload = udp_payload.subspan(
        gtpu_extension->payload_offset
    );

    auto inner_ip = parse_ipv4_packet(gtpu_payload);

    if (!inner_ip.has_value()) {
        return std::unexpected(inner_ip.error());
    }

    return ul_packet_info {
        gtpu->teid,
        gtpu_extension->qfi,
        inner_ip.value(),
        outer_ip->header_length +
            kUdpMinHeaderSize +
                gtpu_extension->payload_offset
    };
}

std::expected<ipv4_packet_info, packet_parse_error_e>
PacketParser::parse_dl(std::span<const uint8_t> packet) const {
    return parse_ipv4_packet(packet);
}
