#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <unordered_map>

#include "types.hpp"
#include "session.hpp"


struct Ipv4Hash {
    size_t operator()(const ipv4_addr_t& ip) const {
        return (static_cast<uint32_t>(ip[0]) << 24) |
               (static_cast<uint32_t>(ip[1]) << 16) |
               (static_cast<uint32_t>(ip[2]) << 8)  |
                static_cast<uint32_t>(ip[3]);
    }
};

class SessionManager {
public:
    std::expected<seid_t, session_err_e>
    create_session(const SessionParams& params);

    std::expected<void, session_err_e>
    release_session(seid_t);

    static void fill_out(Session& session, const SessionParams& params);

    Session* find_by_seid(seid_t seid);
    Session* find_by_local_teid(teid_t teid);
    Session* find_by_ue_ip(const ipv4_addr_t& ip);

private:
    std::unordered_map<seid_t, Session> sessions_;
    std::unordered_map<teid_t, seid_t> sessions_by_teid_;
    std::unordered_map<ipv4_addr_t, seid_t, Ipv4Hash> sessions_by_ip_;

    seid_t next_seid_{1};
};
