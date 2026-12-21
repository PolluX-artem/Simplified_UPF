#include "test_utils.hpp"
#include "packet_modifier.hpp"
#include "utils.hpp"

namespace {

void test_parse_packets() {
    PacketParser parser;
    const auto dl = load_packet("examples/dl.bin", 32);
    auto ip = parser.parse_dl(dl);
    assert(ip && ip->total_length == 32 && ip->header_length == 20);
    assert(ip->dst_ip == ipv4_addr_t({10, 0, 0, 1}));

    const auto ul = load_packet("examples/ul.bin", 76);
    auto info = PacketParser::parse_ul(ul);
    assert(info && info->teid == 100 && info->qfi == 9);
    assert(info->inner_packet_offset == 44);
    assert(info->inner_ip.total_length == 32);
    assert(info->inner_ip.src_ip == ip->dst_ip);

    for (std::size_t n = 0; n < ul.size(); ++n) {
        assert(!PacketParser::parse_ul(std::span(ul).first(n)));
    }

    for (std::size_t n = 0; n < dl.size(); ++n) {
        assert(!parser.parse_dl(std::span(dl).first(n)));
    }
}

void test_invalid_headers() {
    const auto original = load_packet("examples/ul.bin", 76);

    auto check = [&](std::size_t offset, uint8_t value, packet_parse_error_e error) {
        auto packet = original;
        packet[offset] = value;
        assert(PacketParser::parse_ul(packet) == std::unexpected(error));
    };

    using enum packet_parse_error_e;

    check(0, 0x65, INVALID_VERSION);
    check(0, 0x44, INVALID_IHL);
    check(3, 10, INVALID_IPV4_LENGTH);
    check(3, 24, TRUNCATED_PACKET);
    check(9, 6, INVALID_IP_PROTOCOL);
    check(23, 0, INVALID_UDP_PORT);
    check(25, 4, INVALID_UDP_LENGTH);
    check(25, 12, TRUNCATED_PACKET);
    check(25, 57, TRUNCATED_PACKET);
    check(28, 0x54, INVALID_GTPU_VERSION);
    check(28, 0x24, INVALID_GTPU_PROTOCOL_TYPE);
    check(28, 0x30, MISSING_QFI);
    check(29, 1, INVALID_GTPU_MESSAGE_TYPE);
    check(31, 39, INVALID_GTPU_LENGTH);
    check(31, 41, TRUNCATED_PACKET);
    check(39, 0, MISSING_QFI);
    check(40, 0, INVALID_EXTENSION_LENGTH);
    check(40, 255, INVALID_EXTENSION_LENGTH);
    check(41, 0, INVALID_PDU_TYPE);
    check(44, 0x65, INVALID_VERSION);
    check(44, 0x4f, TRUNCATED_PACKET);

    for (uint16_t size : {2, 6, 8}) {
        auto packet = original;
        assert(packet.size() == 76);
        write16_big_endian(packet, 24, 16 + size);
        write16_big_endian(packet, 30, size);
        packet[43] = 0x85;
        const auto error = size < 8 ? INVALID_GTPU_LENGTH : INVALID_EXTENSION_LENGTH;
        assert(PacketParser::parse_ul(packet) == std::unexpected(error));
    }
}

void test_extension_chain() {
    auto packet = load_packet("examples/ul.bin", 76);
    packet[39] = 0x40;
    packet.insert(packet.begin() + 40, {1, 0, 0, 0x85});
    write16_big_endian(packet, 2, 80);
    write16_big_endian(packet, 24, 60);
    write16_big_endian(packet, 30, 44);
    packet[46] |= 0x80;

    auto info = PacketParser::parse_ul(packet);
    assert(info && info->qfi == 9 && info->inner_packet_offset == 48);
}

void test_modifier_errors() {
    PacketModifier modifier;
    auto packet = load_packet("examples/dl.bin", 32);
    assert(modifier.decapsulate_ul(packet, 30, 4) ==
           std::unexpected(packet_modifier_error_e::INVALID_PACKET_RANGE));
    assert(modifier.encapsulate_dl(packet, {}, {}, 1, 64, 2152) ==
           std::unexpected(packet_modifier_error_e::INVALID_QFI));

    packet.resize(65535);
    assert(modifier.encapsulate_dl(packet, {}, {}, 1, 1, 2152) ==
           std::unexpected(packet_modifier_error_e::PACKET_TOO_LARGE));
}

} // namespace

int main() {
    test_parse_packets();
    test_invalid_headers();
    test_extension_chain();
    test_modifier_errors();
}
