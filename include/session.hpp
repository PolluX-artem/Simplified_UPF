#pragma once

#include <cstdint>
#include <unordered_map>
#include <deque>

#include "types.hpp"
#include "rules.hpp"

struct UrrState {
    uint64_t total_octets{};
    uint64_t uplink_octets{};
    uint64_t downlink_octets{};
    uint64_t last_reported_octets{};
    uint64_t total_packets{};
    bool quota_reported{};
};

struct UrrCheckResult {
    bool volume_threshold_reached{};
    bool volume_quota_reached{};
    std::optional<uint32_t> quota_action_far_id;
};

struct UrrReport {
    uint32_t urr_id;
    uint64_t total_octets;
    uint64_t uplink_octets;
    uint64_t downlink_octets;
    uint64_t total_packets{};
    bool volume_threshold_reached{};
    bool volume_quota_reached{};
};

struct Session {
    seid_t seid_;
    teid_t local_teid_;
    teid_t remote_teid_;
    ipv4_addr_t ue_ip_;

    std::unordered_map<uint32_t, pdr> pdrs;
    std::unordered_map<uint32_t, far> fars;
    std::unordered_map<uint32_t, qer> qers;
    std::unordered_map<uint32_t, urr> urrs;
    std::unordered_map<uint32_t, bar> bars;

	std::unordered_map<uint32_t, UrrState> urr_states;
	std::unordered_map<uint32_t, std::deque<packet_t>> buffers;

    const pdr* find_pdr(
        interface_e interface, std::optional<uint8_t> qfi) const;

    bool add_urr_usage(
        uint32_t urr_id, uint64_t octets, bool uplink);

    std::optional<UrrCheckResult>
    check_urr_limits(uint32_t urr_id);

    std::optional<UrrReport>
    create_urr_report(uint32_t urr_id);
};

struct SessionParams {
    teid_t local_teid;
    teid_t remote_teid;
    ipv4_addr_t ue_ip;

    std::vector<pdr> pdrs;
    std::vector<far> fars;
    std::vector<qer> qers;
    std::vector<urr> urrs;
    std::vector<bar> bars;
};
