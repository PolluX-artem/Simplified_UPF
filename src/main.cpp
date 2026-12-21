#include <fstream>
#include <iostream>
#include <limits>
#include <string_view>

#include "upf.hpp"

namespace {

constexpr ipv4_addr_t kUpfIp{192, 0, 2, 1};
constexpr ipv4_addr_t kGnbIp{192, 0, 2, 2};
constexpr ipv4_addr_t kUeIp{10, 0, 0, 1};
constexpr uint8_t kQfi = 9;

class ConsoleSmf : public ISmf {
public:
    void on_usage_report(seid_t seid, const UrrReport& report) override {
        std::cout << "  Usage Report  SEID=" << seid
                  << " URR=" << report.urr_id
                  << " packets=" << report.total_packets
                  << " total=" << report.total_octets
                  << " UL=" << report.uplink_octets
                  << " DL=" << report.downlink_octets;

        if (report.volume_threshold_reached) {
            std::cout << " VOLTH";
        }

        if (report.volume_quota_reached) {
            std::cout << " VOLQU";
        }

        std::cout << '\n';
    }

    void on_dl_data_report(seid_t seid, uint32_t pdr_id) override {
        std::cout << "  DL Data Report  SEID=" << seid
                  << " PDR=" << pdr_id << '\n';
    }
};

SessionParams create_session_params() {
    SessionParams params{};
    params.local_teid = 100;
    params.remote_teid = 200;
    params.ue_ip = kUeIp;

    params.pdrs = {
        {1, {interface_e::ACCESS, std::nullopt, kQfi}, 1, std::nullopt, 1},
        {2, {interface_e::CORE, kUeIp, std::nullopt}, 2, 1, 1}
    };

    const OuterHeaderCreation outer_header{0x01, kGnbIp, params.remote_teid};

    params.fars = {
        {1, action_e::FORW, std::nullopt, false,
            ForwardingParams{interface_e::CORE, 0x20, std::nullopt}},
        {2, action_e::FORW, std::nullopt, false,
            ForwardingParams{interface_e::ACCESS, 0x28, outer_header}},
        {3, action_e::BUFF, 1, true, std::nullopt}
    };

    params.qers = {{1, kQfi}};
    params.bars = {{1, 1}};
    params.urrs = {{
        .id = 1,
        .volume_threshold_enabled = true,
        .volume_quota_enabled = true,
        .volume_quota = 96,
        .volume_threshold = 64,
        .far_id_for_quota_action = 3
    }};

    return params;
}

std::optional<packet_t> read_packet(const char* path) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    const auto size = input.tellg();

    if (size <= 0 || size > std::numeric_limits<uint16_t>::max()) {
        return std::nullopt;
    }

    packet_t packet(static_cast<std::size_t>(size));
    input.seekg(0);

    if (!input.read(reinterpret_cast<char*>(packet.data()), size)) {
        return std::nullopt;
    }

    return packet;
}

bool process_packet(UPF& upf, std::string_view direction, const char* path) {
    std::cout << direction << " " << path << '\n';
    auto packet = read_packet(path);

    if (!packet) {
        std::cerr << "  Cannot read IPv4 packet (1..65535 bytes)\n";
        return false;
    }

    interface_e destination{};
    auto result = direction == "ul"
        ? upf.handle_ul_packet(*packet, &destination)
        : upf.handle_dl_packet(*packet, &destination);

    if (!result) {
        std::cerr << "  Handling error " << static_cast<int>(result.error());

        switch (result.error()) {
            case handling_error_e::PACKET_PARSE_FAILED:
                std::cerr << " (invalid packet)";
                break;
            case handling_error_e::SESSION_NOT_FOUND:
                std::cerr << " (unknown TEID or UE IP)";
                break;
            case handling_error_e::PDR_NOT_FOUND:
                std::cerr << " (no matching PDR)";
                break;
            default:
                break;
        }

        std::cerr << '\n';
        return false;
    }

    switch (*result) {
        case action_e::FORW:
            std::cout << "  FORW -> "
                      << (destination == interface_e::CORE ? "CORE" : "ACCESS")
                      << " (" << packet->size() << " bytes)\n";
            break;
        case action_e::BUFF:
            std::cout << "  BUFFER\n";
            break;
        case action_e::DROP:
            std::cout << "  DROP\n";
            break;
    }

    return true;
}

} // namespace

int main(int argc, char* argv[]) {
    if (argc % 2 == 0) {
        std::cerr << "Usage: upf_packet_handler [ul|dl file.bin] ...\n";
        return 1;
    }

    SessionManager manager;
    ConsoleSmf smf;
    UPF upf(manager, kUpfIp, &smf);

    auto seid = manager.create_session(create_session_params());

    if (!seid) {
        std::cerr << "Cannot create session\n";
        return 1;
    }

    std::cout << "Session created  SEID=" << *seid << '\n';

    if (argc == 1) {
        for (const std::string_view direction : {"ul", "dl", "ul", "dl", "dl"}) {
            const char* path = direction == "ul"
                ? "examples/ul.bin" : "examples/dl.bin";

            if (!process_packet(upf, direction, path)) {
                return 1;
            }
        }
    }

    for (int i = 1; i < argc; i += 2) {
        const std::string_view direction = argv[i];

        if (direction != "ul" && direction != "dl") {
            std::cerr << "Expected ul or dl, got " << direction << '\n';
            return 1;
        }

        if (!process_packet(upf, direction, argv[i + 1])) {
            return 1;
        }
    }

    return manager.release_session(*seid) ? 0 : 1;
}
