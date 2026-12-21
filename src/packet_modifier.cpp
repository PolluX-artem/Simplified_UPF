#include <algorithm>
#include <limits>

#include "packet_modifier.hpp"
#include "utils.hpp"

namespace {

// ----------------- IPv4 -----------------
constexpr std::size_t kIpv4HeaderSize = 20;
constexpr std::size_t kIpv4VersionIhlOffset = 0;
constexpr std::size_t kIpv4TosOffset = 1;
constexpr std::size_t kIpv4TotalLengthOffset = 2;
constexpr std::size_t kIpv4TtlOffset = 8;
constexpr std::size_t kIpv4ProtocolOffset = 9;
constexpr std::size_t kIpv4ChecksumOffset = 10;
constexpr std::size_t kIpv4SrcIpOffset = 12;
constexpr std::size_t kIpv4DstIpOffset = 16;

constexpr uint8_t kIpv4VersionIhl = 0x45;
constexpr uint8_t kIpv4DefaultTtl = 64;
constexpr uint8_t kIpv4UdpProtocol = 17;

// ----------------- UDP -----------------
constexpr std::size_t kUdpHeaderSize = 8;
constexpr std::size_t kUdpSrcPortOffset = 0;
constexpr std::size_t kUdpDstPortOffset = 2;
constexpr std::size_t kUdpLengthOffset = 4;

constexpr uint16_t kGtpuUdpPort = 2152;

// ----------------- GTP-U -----------------
constexpr std::size_t kGtpuHeaderSize = 8;
constexpr std::size_t kGtpuFlagsOffset = 0;
constexpr std::size_t kGtpuMessageTypeOffset = 1;
constexpr std::size_t kGtpuLengthOffset = 2;
constexpr std::size_t kGtpuTeidOffset = 4;

constexpr uint8_t kGtpuFlags = 0x34;
constexpr uint8_t kGtpuMessageTypeGPdu = 0xFF;

// ----------------- GTP-U Optional Fields -----------------
constexpr std::size_t kGtpuOptionalFieldsSize = 4;
constexpr std::size_t kGtpuNextExtTypeOffset = 3;

// ----------------- PDU Session Container -----------------
constexpr std::size_t kPduSessionContainerSize = 4;
constexpr std::size_t kPduSessionContainerLengthOffset = 0;
constexpr std::size_t kPduSessionContainerPduTypeOffset = 1;
constexpr std::size_t kPduSessionContainerQfiOffset = 2;
constexpr std::size_t kPduSessionContainerNextTypeOffset = 3;

constexpr uint8_t kPduSessionContainerType = 0x85;
constexpr uint8_t kPduSessionContainerLength = 1; // in 4B words
constexpr uint8_t kDownlinkPduType = 0;
constexpr uint8_t kPduTypeShift = 4;
constexpr uint8_t kNoNextExtensionHeader = 0;
constexpr uint8_t kQfiMask = 0x3F;

// ----------------- Combined offsets -----------------
constexpr std::size_t kUdpOffset = kIpv4HeaderSize;
constexpr std::size_t kGtpuOffset = kUdpOffset + kUdpHeaderSize;
constexpr std::size_t kGtpuOptionalOffset = kGtpuOffset + kGtpuHeaderSize;
constexpr std::size_t kPduSessionContainerOffset =
    kGtpuOptionalOffset + kGtpuOptionalFieldsSize;

constexpr std::size_t kInnerPacketOffset =
    kPduSessionContainerOffset + kPduSessionContainerSize;

constexpr std::size_t kTotalEncapsulationOverhead =
    kInnerPacketOffset;

constexpr std::size_t kMaxIpv4PacketSize =
    std::numeric_limits<uint16_t>::max();

} // namespace


void PacketModifier::set_ipv4_tos(
    std::span<uint8_t> packet,
    std::size_t header_length,
    uint8_t tos
) const {
    if (header_length < kIpv4HeaderSize ||
        header_length > packet.size()) {
        return;
        }

    packet[kIpv4TosOffset] = tos;

    packet[kIpv4ChecksumOffset] = 0;
    packet[kIpv4ChecksumOffset + 1] = 0;

    const uint16_t checksum = calculate_ipv4_checksum(
        std::span<const uint8_t>(packet.data(), header_length)
    );

    write16_big_endian(packet, kIpv4ChecksumOffset, checksum);
}

std::expected<packet_t, packet_modifier_error_e>
PacketModifier::decapsulate_ul(
    std::span<const uint8_t> packet,
    std::size_t inner_packet_offset,
    std::size_t inner_packet_length
) const {

    if (inner_packet_offset > packet.size() ||
        inner_packet_length > packet.size() - inner_packet_offset) {

        return std::unexpected(
            packet_modifier_error_e::INVALID_PACKET_RANGE
        );
    }

    auto inner_packet = packet.subspan(
        inner_packet_offset,
        inner_packet_length
    );

    return packet_t(inner_packet.begin(), inner_packet.end());
}

std::expected<packet_t, packet_modifier_error_e>
PacketModifier::encapsulate_dl(
    std::span<const uint8_t> inner_packet,
    const ipv4_addr_t& upf_ip,
    const ipv4_addr_t& gnb_ip,
    teid_t remote_teid,
    uint8_t qfi,
    uint16_t source_port
) const {

    if (qfi > kQfiMask) {
        return std::unexpected(
            packet_modifier_error_e::INVALID_QFI
        );
    }

    if (inner_packet.size() >
        kMaxIpv4PacketSize - kTotalEncapsulationOverhead) {

        return std::unexpected(
            packet_modifier_error_e::PACKET_TOO_LARGE
        );
    }

    const std::size_t total_length =
        kTotalEncapsulationOverhead + inner_packet.size();

    const std::size_t udp_length =
        total_length - kIpv4HeaderSize;

    const std::size_t gtpu_length =
        total_length - kGtpuOffset - kGtpuHeaderSize;

    packet_t packet(total_length, 0);

    // ----------------- IPv4 Header -----------------

    packet[kIpv4VersionIhlOffset] = kIpv4VersionIhl;
    packet[kIpv4TosOffset] = 0;

    write16_big_endian(
        packet, kIpv4TotalLengthOffset, total_length
    );

    packet[kIpv4TtlOffset] = kIpv4DefaultTtl;
    packet[kIpv4ProtocolOffset] = kIpv4UdpProtocol;

    std::copy(
        upf_ip.begin(),
        upf_ip.end(),
        packet.begin() + kIpv4SrcIpOffset
    );

    std::copy(
        gnb_ip.begin(),
        gnb_ip.end(),
        packet.begin() + kIpv4DstIpOffset
    );

    // ----------------- UDP Header -----------------

    write16_big_endian(
        packet, kUdpOffset + kUdpSrcPortOffset, source_port
    );

    write16_big_endian(
        packet, kUdpOffset + kUdpDstPortOffset, kGtpuUdpPort
    );

    write16_big_endian(
        packet, kUdpOffset + kUdpLengthOffset, udp_length
    );

    // ----------------- GTP-U Header -----------------

    packet[kGtpuOffset + kGtpuFlagsOffset] = kGtpuFlags;

    packet[kGtpuOffset + kGtpuMessageTypeOffset] =
        kGtpuMessageTypeGPdu;

    write16_big_endian(
        packet, kGtpuOffset + kGtpuLengthOffset, gtpu_length
    );

    write32_big_endian(
        packet, kGtpuOffset + kGtpuTeidOffset, remote_teid
    );

    // ----------------- Optional Fields -----------------

    packet[kGtpuOptionalOffset + kGtpuNextExtTypeOffset] =
        kPduSessionContainerType;

    // ----------------- PDU Session Container -----------------

    packet[kPduSessionContainerOffset +
           kPduSessionContainerLengthOffset] =
        kPduSessionContainerLength;

    packet[kPduSessionContainerOffset +
           kPduSessionContainerPduTypeOffset] =
        kDownlinkPduType << kPduTypeShift;

    packet[kPduSessionContainerOffset +
           kPduSessionContainerQfiOffset] = qfi;

    packet[kPduSessionContainerOffset +
           kPduSessionContainerNextTypeOffset] =
        kNoNextExtensionHeader;

    // ----------------- Inner IPv4 Packet -----------------

    std::copy(
        inner_packet.begin(),
        inner_packet.end(),
        packet.begin() + kInnerPacketOffset
    );

    // ----------------- IPv4 Checksum -----------------

    const uint16_t checksum = calculate_ipv4_checksum(
        std::span<const uint8_t>(packet.data(), kIpv4HeaderSize)
    );

    write16_big_endian(
        packet, kIpv4ChecksumOffset, checksum
    );

    return packet;
}
