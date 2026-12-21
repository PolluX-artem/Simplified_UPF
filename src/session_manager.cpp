#include "session_manager.hpp"

Session* SessionManager::find_by_seid(seid_t seid) {
    auto it = sessions_.find(seid);
    if (it == sessions_.end()) {
        return nullptr;
    }
    return &it->second;
}

Session* SessionManager::find_by_local_teid(teid_t teid) {
    auto it = sessions_by_teid_.find(teid);
    if (it == sessions_by_teid_.end()) {
        return nullptr;
    }
    return find_by_seid(it->second);
}

Session* SessionManager::find_by_ue_ip(const ipv4_addr_t& ip) {
    auto it = sessions_by_ip_.find(ip);
    if (it == sessions_by_ip_.end()) {
        return nullptr;
    }
    return find_by_seid(it->second);
}

void SessionManager::fill_out(
    Session& session,
    const SessionParams& params
) {
    session.local_teid_ = params.local_teid;
    session.remote_teid_ = params.remote_teid;
    session.ue_ip_ = params.ue_ip;

    for (const auto& rule : params.pdrs)
        session.pdrs.emplace(rule.id, rule);

    for (const auto& rule : params.fars)
        session.fars.emplace(rule.id, rule);

    for (const auto& rule : params.qers)
        session.qers.emplace(rule.id, rule);

    for (const auto& rule : params.urrs)
        session.urrs.emplace(rule.id, rule);

    for (const auto& rule : params.bars)
        session.bars.emplace(rule.id, rule);

    for (const auto& [id, rule] : session.urrs)
        session.urr_states.emplace(id, UrrState{});

    for (const auto& [id, rule] : session.bars)
        session.buffers.emplace(id, std::deque<packet_t>{});
}

std::expected<seid_t, session_err_e>
SessionManager::create_session(const SessionParams& params) {

    if (sessions_by_teid_.contains(params.local_teid) ||
        sessions_by_ip_.contains(params.ue_ip)) {
        return std::unexpected(session_err_e::ALREADY_EXISTS);
        }

    Session session{};

    session.seid_ = next_seid_++;
    fill_out(session, params);

    const seid_t seid = session.seid_;
    const teid_t local_teid = session.local_teid_;
    const ipv4_addr_t ue_ip = session.ue_ip_;

    sessions_.emplace(seid, std::move(session));
    sessions_by_teid_.emplace(local_teid, seid);
    sessions_by_ip_.emplace(ue_ip, seid);

    return seid;
}

std::expected<void, session_err_e>
SessionManager::release_session(seid_t seid) {

    auto it = sessions_.find(seid);
    if (it == sessions_.end()) {
        return std::unexpected(session_err_e::SESSION_NOT_FOUND);
    }

    Session& session = it->second;
    sessions_by_teid_.erase(session.local_teid_);
    sessions_by_ip_.erase(session.ue_ip_);
    sessions_.erase(it);

    return{};
}

