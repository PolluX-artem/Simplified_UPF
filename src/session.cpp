#include "session.hpp"

const pdr* Session::find_pdr(
    interface_e interface, std::optional<uint8_t> qfi) const {

    for (const auto& it : pdrs) {
        const pdr& rule = it.second;

        if (rule.pdi.src_interface != interface) {
            continue;
        }

        if (interface == interface_e::CORE && rule.pdi.ue_ip != ue_ip_) {
            continue;
        }

        if (interface == interface_e::ACCESS &&
            (!qfi || rule.pdi.qfi != qfi)) {
            continue;
        }

        return &rule;
    }

    return nullptr;
}

bool Session::add_urr_usage(
    uint32_t urr_id, uint64_t octets, bool uplink) {

    auto it = urr_states.find(urr_id);

    if (it == urr_states.end()) {
        return false;
    }

    auto& state = it->second;

    ++state.total_packets;
    state.total_octets += octets;

    if (uplink) {
        state.uplink_octets += octets;
    } else {
        state.downlink_octets += octets;
    }

    return true;
}

std::optional<UrrCheckResult>
Session::check_urr_limits(uint32_t urr_id) {

    auto urr_it = urrs.find(urr_id);
    auto state_it = urr_states.find(urr_id);

    if (urr_it == urrs.end() || state_it == urr_states.end()) {
        return std::nullopt;
    }

    const urr& rule = urr_it->second;
    const auto& state = state_it->second;

    const bool threshold_reached =
        rule.volume_threshold_enabled &&
        state.total_octets >= state.last_reported_octets &&
        state.total_octets - state.last_reported_octets >=
            rule.volume_threshold;

    const bool quota_reached =
        rule.volume_quota_enabled &&
        state.total_octets >= rule.volume_quota;

    return UrrCheckResult{
        threshold_reached,
        quota_reached,
        rule.far_id_for_quota_action
    };
}

std::optional<UrrReport>
Session::create_urr_report(uint32_t urr_id) {

    auto check = check_urr_limits(urr_id);

    if (!check) {
        return std::nullopt;
    }

    auto state_it = urr_states.find(urr_id);

    if (state_it == urr_states.end()) {
        return std::nullopt;
    }

    auto& state = state_it->second;

    const bool report_quota =
        check->volume_quota_reached && !state.quota_reported;

    if (!check->volume_threshold_reached && !report_quota) {
        return std::nullopt;
    }

    UrrReport report{
        urr_id,
        state.total_octets,
        state.uplink_octets,
        state.downlink_octets,
        state.total_packets,
        check->volume_threshold_reached,
        report_quota
    };

    if (check->volume_threshold_reached) {
        state.last_reported_octets = state.total_octets;
    }

    if (report_quota) {
        state.quota_reported = true;
    }

    return report;
}
