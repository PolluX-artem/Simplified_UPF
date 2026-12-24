#include "test_utils.hpp"
#include "session_manager.hpp"

namespace {

void test_session_lifetime() {
    SessionManager manager;
    SessionParams params{};
    params.local_teid = 100;
    params.ue_ip = {10, 0, 0, 1};

    auto seid = manager.create_session(params);
    assert(seid);

    auto* session = manager.find_by_seid(*seid);
    assert(session);
    assert(manager.find_by_local_teid(100) == session);
    assert(manager.find_by_ue_ip(params.ue_ip) == session);

    auto duplicate = params;
    duplicate.ue_ip[3] = 2;
    assert(manager.create_session(duplicate) ==
           std::unexpected(session_err_e::ALREADY_EXISTS));

    duplicate = params;
    duplicate.local_teid = 200;
    assert(manager.create_session(duplicate) ==
           std::unexpected(session_err_e::ALREADY_EXISTS));

    assert(manager.release_session(*seid));
    assert(!manager.find_by_seid(*seid));
    assert(!manager.find_by_local_teid(100));
    assert(!manager.find_by_ue_ip(params.ue_ip));
    assert(manager.release_session(*seid) ==
           std::unexpected(session_err_e::SESSION_NOT_FOUND));

    auto next = manager.create_session(params);
    assert(next && *next != *seid);
}

void test_pdr_matching() {
    Session session{};
    session.ue_ip_ = {10, 0, 0, 1};
    session.pdrs[1] = {1, {interface_e::ACCESS, std::nullopt, 9},
                       1, std::nullopt, std::nullopt};
    session.pdrs[2] = {2, {interface_e::CORE, session.ue_ip_, 5},
                       2, std::nullopt, std::nullopt};

    assert(session.find_pdr(interface_e::ACCESS, 9) == &session.pdrs.at(1));
    assert(!session.find_pdr(interface_e::ACCESS, 5));
    assert(!session.find_pdr(interface_e::ACCESS, std::nullopt));
    assert(session.find_pdr(interface_e::CORE, std::nullopt) ==
           &session.pdrs.at(2));

    session.pdrs.at(2).pdi.ue_ip = ipv4_addr_t{10, 0, 0, 2};
    assert(!session.find_pdr(interface_e::CORE, std::nullopt));
}

void test_urr_reports() {
    Session session{};
    session.urrs[1] = {1, true, true, 150, 100, std::nullopt};
    session.urr_states[1] = {};
    assert(!session.add_urr_usage(2, 1, true));
    assert(!session.check_urr_limits(2));
    assert(!session.create_urr_report(2));

    assert(session.add_urr_usage(1, 60, true));
    assert(!session.create_urr_report(1));
    assert(session.add_urr_usage(1, 40, false));

    auto report = session.create_urr_report(1);
    assert(report && report->volume_threshold_reached);
    assert(!report->volume_quota_reached);
    assert(report->total_octets == 100);
    assert(report->uplink_octets == 60 && report->downlink_octets == 40);
    assert(!session.create_urr_report(1));

    assert(session.add_urr_usage(1, 50, true));
    report = session.create_urr_report(1);
    assert(report && !report->volume_threshold_reached);
    assert(report->volume_quota_reached);
    assert(report->total_octets == 50);
    assert(report->uplink_octets == 50 && report->downlink_octets == 0);
    assert(!session.create_urr_report(1));

    assert(session.add_urr_usage(1, 55, false));
    report = session.create_urr_report(1);
    assert(report && report->volume_threshold_reached);
    assert(!report->volume_quota_reached);
    assert(report->total_octets == 55);
    assert(report->uplink_octets == 0 && report->downlink_octets == 55);
    assert(session.check_urr_limits(1)->volume_quota_reached);
}

void test_urr_threshold_crossing() {
    Session session{};
    session.urrs[1] = {1, true, false, 0, 3, std::nullopt};
    session.urr_states[1] = {};

    assert(session.add_urr_usage(1, 2, true));
    assert(!session.create_urr_report(1));

    assert(session.add_urr_usage(1, 2, false));
    auto first = session.create_urr_report(1);
    assert(first && first->volume_threshold_reached);
    assert(first->total_octets == 4);
    assert(first->uplink_octets == 2 && first->downlink_octets == 2);

    assert(session.add_urr_usage(1, 2, true));
    auto second = session.create_urr_report(1);
    assert(second && second->volume_threshold_reached);
    assert(second->total_octets == 2);
    assert(second->uplink_octets == 2 && second->downlink_octets == 0);
    assert(!session.create_urr_report(1));
}

} // namespace

int main() {
    test_session_lifetime();
    test_pdr_matching();
    test_urr_reports();
    test_urr_threshold_crossing();
}
