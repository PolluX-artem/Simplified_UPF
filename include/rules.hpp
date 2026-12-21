#pragma once

#include <cstdint>

#include "types.hpp"


struct pdr {
    uint32_t id;

    struct {
        interface_e src_interface;
        std::optional<ipv4_addr_t> ue_ip;
        std::optional<uint8_t> qfi;
    } pdi;

    uint32_t far_id;
    std::optional<uint32_t> qer_id;
    std::optional<uint32_t> urr_id;
};

// ---------- far internals -----------

struct OuterHeaderCreation {
    uint8_t desc;
    ipv4_addr_t dst_ip;
    teid_t teid;
};

struct ForwardingParams {
    interface_e dst_interface;
    uint8_t tos;

    std::optional<OuterHeaderCreation> outer_header_creation;
};

// -----------------------------------

struct far {
    uint32_t id;
    action_e action;
    std::optional<uint32_t> bar_id;
    bool notify_cp_on_buffer{false};

    std::optional<ForwardingParams> forwarding_params;
};

struct qer {
    uint32_t id;
    uint8_t qfi;
};

struct urr {
    uint32_t id;

    bool volume_threshold_enabled;
    bool volume_quota_enabled;

    uint64_t volume_quota;
    uint64_t volume_threshold;

    std::optional<uint32_t> far_id_for_quota_action;
};

struct bar {
    uint32_t id;
    uint32_t buffer_size;
};


