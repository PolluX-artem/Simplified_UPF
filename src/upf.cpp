#include <utility>

#include "upf.hpp"
#include "packet_parser.hpp"
#include "packet_modifier.hpp"


namespace {
constexpr uint16_t kGtpuUdpSourcePort = 2152;
constexpr uint8_t kGtpuUdpIpv4 = 0x01;
constexpr far kDropFar{0, action_e::DROP, std::nullopt, false, std::nullopt};
}

UPF::UPF(
    SessionManager& session_manager, ipv4_addr_t upf_ip, ISmf* smf
) : session_manager_(session_manager), upf_ip_(upf_ip), smf_(smf) {}


std::expected<action_e, handling_error_e>
UPF::handle_ul_packet(packet_t& packet, interface_e* dst_interface) {

    auto info = PacketParser::parse_ul(packet);

    if (!info) {
        return std::unexpected(
            handling_error_e::PACKET_PARSE_FAILED
        );
    }

    Session* session =
        session_manager_.find_by_local_teid(info->teid);

    if (session == nullptr) {
        return std::unexpected(
            handling_error_e::SESSION_NOT_FOUND
        );
    }

    const pdr* pdr_rule =
        session->find_pdr(interface_e::ACCESS, info->qfi);

    if (pdr_rule == nullptr) {
        return std::unexpected(
            handling_error_e::PDR_NOT_FOUND
        );
    }

    return apply_far(
        *session, *pdr_rule, packet, info->inner_ip,
        info->inner_packet_offset, dst_interface
    );
}

std::expected<action_e, handling_error_e>
UPF::handle_dl_packet(packet_t& packet, interface_e* dst_interface) {

    PacketParser parser;

    auto info = parser.parse_dl(packet);

    if (!info) {
        return std::unexpected(
            handling_error_e::PACKET_PARSE_FAILED
        );
    }

    Session* session =
        session_manager_.find_by_ue_ip(info->dst_ip);

    if (session == nullptr) {
        return std::unexpected(
            handling_error_e::SESSION_NOT_FOUND
        );
    }

    const pdr* pdr_rule =
        session->find_pdr(interface_e::CORE, std::nullopt);

    if (pdr_rule == nullptr) {
        return std::unexpected(
            handling_error_e::PDR_NOT_FOUND
        );
    }

    return apply_far(
        *session, *pdr_rule, packet, *info, 0, dst_interface
    );
}

std::expected<const far*, handling_error_e>
UPF::resolve_far(Session& session, const pdr& pdr_rule) const {

    uint32_t far_id = pdr_rule.far_id;
    auto error = handling_error_e::FAR_NOT_FOUND;

    if (pdr_rule.urr_id) {
        const uint32_t urr_id = *pdr_rule.urr_id;
        auto limits = session.check_urr_limits(urr_id);

        if (!limits) {
            return std::unexpected(
                session.urrs.contains(urr_id)
                    ? handling_error_e::URR_STATE_NOT_FOUND
                    : handling_error_e::URR_NOT_FOUND
            );
        }

        if (limits->volume_quota_reached) {
            if (!limits->quota_action_far_id) {
                return &kDropFar;
            }

            far_id = *limits->quota_action_far_id;
            error = handling_error_e::QUOTA_ACTION_FAR_NOT_FOUND;
        }
    }

    auto far_it = session.fars.find(far_id);

    if (far_it == session.fars.end()) {
        return std::unexpected(error);
    }

    return &far_it->second;
}

std::expected<void, handling_error_e>
UPF::process_urr(Session& session, const pdr& pdr_rule, uint64_t octets) {

    if (!pdr_rule.urr_id) {
        return {};
    }

    const uint32_t urr_id = *pdr_rule.urr_id;
    const bool uplink = pdr_rule.pdi.src_interface == interface_e::ACCESS;

    if (!session.add_urr_usage(urr_id, octets, uplink)) {
        return std::unexpected(
            handling_error_e::URR_STATE_NOT_FOUND
        );
    }

    if (smf_) {
        auto report = session.create_urr_report(urr_id);

        if (report) {
            smf_->on_usage_report(session.seid_, *report);
        }
    }

    return {};
}

std::expected<action_e, handling_error_e>
UPF::apply_far(
    Session& session, const pdr& pdr_rule, packet_t& packet,
    const ipv4_packet_info& ip, std::size_t inner_packet_offset,
    interface_e* dst_interface
) {
    auto result = resolve_far(session, pdr_rule);

    if (!result) {
        return std::unexpected(result.error());
    }

    const far* far_rule = *result;
    const bool uplink = pdr_rule.pdi.src_interface == interface_e::ACCESS;

    switch (far_rule->action) {

        case action_e::DROP: {
            packet.clear();
            return action_e::DROP;
        }

        case action_e::FORW: {

            if (!far_rule->forwarding_params) {
                return std::unexpected(
                    handling_error_e::FORWARDING_PARAMS_MISSING
                );
            }

            const auto& forwarding_params =
                *far_rule->forwarding_params;

            PacketModifier modifier;

            if (forwarding_params.dst_interface != interface_e::CORE &&
                forwarding_params.dst_interface != interface_e::ACCESS) {
                return std::unexpected(
                    handling_error_e::INVALID_FORWARDING_DESTINATION
                );
            }

            if (forwarding_params.outer_header_creation) {
                const auto& outer_header =
                    *forwarding_params.outer_header_creation;

                if (outer_header.desc != kGtpuUdpIpv4) {
                    return std::unexpected(
                        handling_error_e::UNSUPPORTED_OUTER_HEADER
                    );
                }

                std::optional<uint8_t> qfi = pdr_rule.pdi.qfi;

                if (pdr_rule.qer_id) {
                    auto qer_it = session.qers.find(*pdr_rule.qer_id);

                    if (qer_it == session.qers.end()) {
                        return std::unexpected(
                            handling_error_e::QER_NOT_FOUND
                        );
                    }

                    qfi = qer_it->second.qfi;
                }

                if (!qfi) {
                    return std::unexpected(
                        handling_error_e::QFI_NOT_FOUND
                    );
                }

                auto encapsulated_packet = modifier.encapsulate_dl(
                    std::span(packet).subspan(inner_packet_offset, ip.total_length),
                    upf_ip_,
                    outer_header.dst_ip,
                    outer_header.teid,
                    *qfi,
                    kGtpuUdpSourcePort
                );

                if (!encapsulated_packet) {
                    return std::unexpected(
                        handling_error_e::ENCAPSULATION_FAILED
                    );
                }

                packet = std::move(*encapsulated_packet);
            } else if (uplink) {
                auto inner_packet = modifier.decapsulate_ul(
                    packet, inner_packet_offset, ip.total_length
                );

                if (!inner_packet) {
                    return std::unexpected(
                        handling_error_e::DECAPSULATION_FAILED
                    );
                }

                packet = std::move(*inner_packet);
            } else {
                packet.resize(ip.total_length);
            }

            modifier.set_ipv4_tos(
                std::span(packet).last(ip.total_length),
                ip.header_length,
                forwarding_params.tos
            );

            if (dst_interface) {
                *dst_interface = forwarding_params.dst_interface;
            }

            auto usage = process_urr(session, pdr_rule, ip.total_length);

            if (!usage) {
                return std::unexpected(usage.error());
            }

            return action_e::FORW;
        }

        case action_e::BUFF: {

            if (!far_rule->bar_id) {
                return std::unexpected(
                    handling_error_e::BAR_ID_MISSING
                );
            }

            const uint32_t bar_id = *far_rule->bar_id;

            auto bar_it = session.bars.find(bar_id);

            if (bar_it == session.bars.end()) {
                return std::unexpected(
                    handling_error_e::BAR_NOT_FOUND
                );
            }

            auto buffer_it = session.buffers.find(bar_id);

            if (buffer_it == session.buffers.end()) {
                return std::unexpected(
                    handling_error_e::BUFFER_NOT_FOUND
                );
            }

            if (buffer_it->second.size() >= bar_it->second.buffer_size) {
                packet.clear();
                return action_e::DROP;
            }

            buffer_it->second.push_back(std::move(packet));

            if (!uplink && far_rule->notify_cp_on_buffer && smf_) {
                smf_->on_dl_data_report(session.seid_, pdr_rule.id);
            }

            return action_e::BUFF;
        }
    }

    return std::unexpected(
        handling_error_e::UNSUPPORTED_FAR_ACTION
    );
}
