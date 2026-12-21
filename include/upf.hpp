#pragma once
#include "packet_parser.hpp"
#include "session_manager.hpp"
#include "types.hpp"

enum class handling_error_e {
    PACKET_PARSE_FAILED,
    SESSION_NOT_FOUND,
    PDR_NOT_FOUND,
    FAR_NOT_FOUND,
    FORWARDING_PARAMS_MISSING,
    INVALID_FORWARDING_DESTINATION,
    DECAPSULATION_FAILED,
    BAR_ID_MISSING,
    BAR_NOT_FOUND,
    BUFFER_NOT_FOUND,
    UNSUPPORTED_FAR_ACTION,
    QER_NOT_FOUND,
    QFI_NOT_FOUND,
    OUTER_HEADER_CREATION_MISSING,
    ENCAPSULATION_FAILED,
    URR_STATE_NOT_FOUND,
    URR_NOT_FOUND,
    QUOTA_ACTION_FAR_NOT_FOUND,
    UNSUPPORTED_OUTER_HEADER
};

class ISmf {
public:
    virtual ~ISmf() = default;

    virtual void on_usage_report(seid_t seid, const UrrReport& report) = 0;
    virtual void on_dl_data_report(seid_t seid, uint32_t pdr_id) = 0;
};

class UPF {
public:
    explicit UPF(
        SessionManager& session_manager, ipv4_addr_t upf_ip,
        ISmf* smf = nullptr);

    std::expected<action_e, handling_error_e>
    handle_ul_packet(packet_t& packet, interface_e* dst_interface = nullptr);

    std::expected<action_e, handling_error_e>
    handle_dl_packet(packet_t& packet, interface_e* dst_interface = nullptr);

private:
    std::expected<const far*, handling_error_e>
    resolve_far(Session& session, const pdr& pdr_rule) const;

    std::expected<void, handling_error_e>
    process_urr(Session& session, const pdr& pdr_rule, uint64_t octets);

    std::expected<action_e, handling_error_e>
    apply_far(
        Session& session, const pdr& pdr_rule, packet_t& packet,
        const ipv4_packet_info& ip, std::size_t inner_packet_offset,
        interface_e* dst_interface
    );

    SessionManager& session_manager_;
    ipv4_addr_t upf_ip_;
    ISmf* smf_;
};
