#include "test_utils.hpp"
#include <algorithm>
#include "upf.hpp"
#include "utils.hpp"

namespace {

constexpr ipv4_addr_t kUpfIp{192, 0, 2, 1};
constexpr ipv4_addr_t kGnbIp{192, 0, 2, 2};

struct TestSmf : ISmf {
    std::vector<UrrReport> reports;
    std::vector<uint32_t> dl_pdr_ids;

    void on_usage_report(seid_t seid, const UrrReport& report) override {
        assert(seid == 1 && report.urr_id == 7);
        reports.push_back(report);
    }

    void on_dl_data_report(seid_t seid, uint32_t pdr_id) override {
        assert(seid == 1);
        dl_pdr_ids.push_back(pdr_id);
    }
};

struct Fixture {
    SessionManager manager;
    TestSmf smf;
    UPF upf{manager, kUpfIp, &smf};
    Session* session;
    const packet_t ul = load_packet("examples/ul.bin", 76);
    const packet_t dl = load_packet("examples/dl.bin", 32);

    Fixture() {
        SessionParams params{};
        params.local_teid = 100;
        params.remote_teid = 200;
        params.ue_ip = {10, 0, 0, 1};
        params.pdrs = {
            {1, {interface_e::ACCESS, std::nullopt, 9}, 1, std::nullopt, 7},
            {2, {interface_e::CORE, params.ue_ip, std::nullopt}, 2, 5, 7}
        };

        const OuterHeaderCreation outer{1, kGnbIp, params.remote_teid};
        params.fars = {
            {1, action_e::FORW, std::nullopt, false,
                ForwardingParams{interface_e::CORE, 0x20, std::nullopt}},
            {2, action_e::FORW, std::nullopt, false,
                ForwardingParams{interface_e::ACCESS, 0x28, outer}},
            {3, action_e::BUFF, 6, true, std::nullopt},
            {4, action_e::DROP, std::nullopt, false, std::nullopt}
        };
        params.qers = {{5, 17}};
        params.bars = {{6, 1}};
        params.urrs = {{7, true, true, 96, 64, std::nullopt}};

        auto seid = manager.create_session(params);
        assert(seid);
        session = manager.find_by_seid(*seid);
        assert(session);
    }

    const UrrState& usage() const {
        return session->urr_states.at(7);
    }
};

void test_forward_ul() {
    Fixture f;
    auto packet = f.ul;
    interface_e destination = interface_e::ACCESS;
    assert(f.upf.handle_ul_packet(packet, &destination) == action_e::FORW);
    assert(destination == interface_e::CORE);
    assert(packet.size() == 32 && packet[1] == 0x20);
    assert(calculate_ipv4_checksum(std::span(packet).first(20)) == 0);
    assert(std::equal(packet.begin() + 12, packet.end(), f.ul.begin() + 56));
    assert(f.usage().uplink_octets == 32 && f.usage().downlink_octets == 0);
    assert(f.smf.reports.empty());
}

void test_forward_dl() {
    Fixture f;
    auto packet = f.dl;
    interface_e destination = interface_e::CORE;
    assert(f.upf.handle_dl_packet(packet, &destination) == action_e::FORW);
    assert(destination == interface_e::ACCESS);
    assert(packet.size() == 76 && read16_big_endian(packet, 2) == 76);
    assert(read_ipv4_address(packet, 12) == kUpfIp);
    assert(read_ipv4_address(packet, 16) == kGnbIp);
    assert(read16_big_endian(packet, 22) == 2152);
    assert(read16_big_endian(packet, 24) == 56);
    assert(packet[28] == 0x34 && packet[29] == 0xff);
    assert(read16_big_endian(packet, 30) == 40);
    assert(read32_big_endian(packet, 32) == 200);
    assert(packet[39] == 0x85 && packet[40] == 1 && packet[41] == 0);
    assert(packet[42] == 17 && packet[43] == 0);
    assert(packet[45] == 0x28);
    assert(calculate_ipv4_checksum(std::span(packet).first(20)) == 0);
    assert(calculate_ipv4_checksum(std::span(packet).subspan(44, 20)) == 0);
    assert(std::equal(packet.begin() + 56, packet.end(), f.dl.begin() + 12));
    assert(f.usage().downlink_octets == 32 && f.usage().uplink_octets == 0);
}

void test_shared_urr_and_drop() {
    Fixture f;
    auto packet = f.ul;
    assert(f.upf.handle_ul_packet(packet) == action_e::FORW);
    packet = f.dl;
    assert(f.upf.handle_dl_packet(packet) == action_e::FORW);
    assert(f.smf.reports.size() == 1);
    const auto& first = f.smf.reports.front();
    assert(first.volume_threshold_reached && !first.volume_quota_reached);
    assert(first.total_octets == 64);
    assert(first.uplink_octets == 32 && first.downlink_octets == 32);

    packet = f.ul;
    assert(f.upf.handle_ul_packet(packet) == action_e::FORW);
    assert(f.smf.reports.size() == 2);
    const auto& second = f.smf.reports.back();
    assert(second.volume_quota_reached && !second.volume_threshold_reached);
    assert(second.total_octets == 32);
    assert(second.uplink_octets == 32 && second.downlink_octets == 0);

    packet = f.dl;
    assert(f.upf.handle_dl_packet(packet) == action_e::DROP);
    assert(packet.empty());
    packet = f.ul;
    assert(f.upf.handle_ul_packet(packet) == action_e::DROP);
    assert(packet.empty());
    assert(f.smf.reports.size() == 2 && f.usage().total_octets == 96);
}

void test_quota_forward_and_combined_triggers() {
    Fixture f;
    f.session->urrs.at(7) = {7, true, true, 32, 32, 1};
    auto packet = f.dl;
    assert(f.upf.handle_dl_packet(packet) == action_e::FORW);
    assert(f.smf.reports.size() == 1);
    assert(f.smf.reports[0].volume_quota_reached);
    assert(f.smf.reports[0].volume_threshold_reached);
    assert(f.smf.reports[0].downlink_octets == 32);

    packet = f.dl;
    interface_e destination = interface_e::ACCESS;
    assert(f.upf.handle_dl_packet(packet, &destination) == action_e::FORW);
    assert(destination == interface_e::CORE && packet.size() == 32);
    assert(packet[1] == 0x20);
    assert(f.smf.reports.size() == 2);
    assert(!f.smf.reports[1].volume_quota_reached);
    assert(f.smf.reports[1].volume_threshold_reached);
    assert(f.smf.reports[1].downlink_octets == 32);
    assert(f.usage().downlink_octets == 64);
}

void test_quota_buffer_and_nocp() {
    Fixture f;
    f.session->urrs.at(7) = {7, false, true, 30, 0, 3};
    auto packet = f.ul;
    assert(f.upf.handle_ul_packet(packet) == action_e::FORW);
    assert(f.smf.reports.size() == 1 && f.smf.reports[0].volume_quota_reached);

    packet = f.dl;
    assert(f.upf.handle_dl_packet(packet) == action_e::BUFF);
    assert(packet.empty());
    assert(f.session->buffers.at(6).front() == f.dl);
    assert(f.smf.dl_pdr_ids == std::vector<uint32_t>{2});

    packet = f.dl;
    assert(f.upf.handle_dl_packet(packet) == action_e::DROP);
    assert(f.session->buffers.at(6).size() == 1);
    assert(f.smf.dl_pdr_ids.size() == 1 && f.smf.reports.size() == 1);
    assert(f.usage().total_octets == 32);
}

void test_drop_and_buffer_without_usage() {
    Fixture f;
    f.session->pdrs.at(1).far_id = 4;
    auto packet = f.ul;
    assert(f.upf.handle_ul_packet(packet) == action_e::DROP);

    f.session->pdrs.at(1).far_id = 3;
    packet = f.ul;
    assert(f.upf.handle_ul_packet(packet) == action_e::BUFF);
    assert(f.session->buffers.at(6).front() == f.ul);

    f.session->buffers.at(6).clear();
    f.session->pdrs.at(2).far_id = 3;
    f.session->fars.at(3).notify_cp_on_buffer = false;
    packet = f.dl;
    assert(f.upf.handle_dl_packet(packet) == action_e::BUFF);
    assert(f.smf.dl_pdr_ids.empty() && f.smf.reports.empty());
    assert(f.usage().total_octets == 0);
}

void test_optional_urr_and_smf() {
    Fixture f;
    UPF upf(f.manager, kUpfIp);
    f.session->pdrs.at(1).urr_id.reset();
    auto packet = f.ul;
    assert(upf.handle_ul_packet(packet) == action_e::FORW);
    assert(f.usage().total_octets == 0);

    f.session->urrs.at(7) = {7, false, true, 32, 0, std::nullopt};
    packet = f.dl;
    assert(upf.handle_dl_packet(packet) == action_e::FORW);
    packet = f.dl;
    assert(upf.handle_dl_packet(packet) == action_e::DROP);
    assert(f.usage().total_octets == 32);
}

void test_lookup_errors() {
    Fixture f;
    using enum handling_error_e;

    packet_t packet;
    assert(f.upf.handle_ul_packet(packet) == std::unexpected(PACKET_PARSE_FAILED));
    assert(f.upf.handle_dl_packet(packet) == std::unexpected(PACKET_PARSE_FAILED));
    packet = f.ul;
    packet[35] = 77;
    assert(f.upf.handle_ul_packet(packet) == std::unexpected(SESSION_NOT_FOUND));
    packet = f.ul;
    packet[42] = 3;
    assert(f.upf.handle_ul_packet(packet) == std::unexpected(PDR_NOT_FOUND));
    packet = f.dl;
    packet[19] = 77;
    assert(f.upf.handle_dl_packet(packet) == std::unexpected(SESSION_NOT_FOUND));
    packet = f.dl;
    f.session->pdrs.at(2).pdi.ue_ip.reset();
    assert(f.upf.handle_dl_packet(packet) == std::unexpected(PDR_NOT_FOUND));
    assert(f.usage().total_octets == 0);
}

void test_rule_errors() {
    Fixture f;
    using enum handling_error_e;

    auto check = [&](handling_error_e error) {
        auto packet = f.dl;
        assert(f.upf.handle_dl_packet(packet) == std::unexpected(error));
        assert(packet == f.dl);
        assert(f.smf.reports.empty());
    };

    auto& pdr_rule = f.session->pdrs.at(2);
    pdr_rule.far_id = 99;
    check(FAR_NOT_FOUND);
    pdr_rule.far_id = 2;
    pdr_rule.qer_id = 99;
    check(QER_NOT_FOUND);
    pdr_rule.qer_id.reset();
    check(QFI_NOT_FOUND);
    pdr_rule.qer_id = 5;
    f.session->qers.at(5).qfi = 64;
    check(ENCAPSULATION_FAILED);
    f.session->fars.at(2).forwarding_params->outer_header_creation->desc = 2;
    check(UNSUPPORTED_OUTER_HEADER);
    f.session->fars.at(2).forwarding_params->dst_interface = static_cast<interface_e>(9);
    check(INVALID_FORWARDING_DESTINATION);
    f.session->fars.at(2).forwarding_params.reset();
    check(FORWARDING_PARAMS_MISSING);

    pdr_rule.far_id = 3;
    f.session->buffers.clear();
    check(BUFFER_NOT_FOUND);
    f.session->fars.at(3).bar_id = 99;
    check(BAR_NOT_FOUND);
    f.session->fars.at(3).bar_id.reset();
    check(BAR_ID_MISSING);
    assert(f.usage().total_octets == 0);

    pdr_rule.urr_id = 99;
    check(URR_NOT_FOUND);
    pdr_rule.urr_id = 7;
    f.session->urrs.at(7) = {7, false, true, 0, 0, 99};
    check(QUOTA_ACTION_FAR_NOT_FOUND);
    f.session->urr_states.clear();
    check(URR_STATE_NOT_FOUND);
}

} // namespace

int main() {
    test_forward_ul();
    test_forward_dl();
    test_shared_urr_and_drop();
    test_quota_forward_and_combined_triggers();
    test_quota_buffer_and_nocp();
    test_drop_and_buffer_without_usage();
    test_optional_urr_and_smf();
    test_lookup_errors();
    test_rule_errors();
}
