#pragma once

#include <cstdint>
#include <vector>
#include <array>
#include <optional>
#include <expected>

using seid_t = uint32_t;
using teid_t = uint32_t;
using packet_t = std::vector<uint8_t>;
using ipv4_addr_t = std::array<uint8_t, 4>;

enum class interface_e {
    CORE,
    ACCESS
};

enum class dst_e {
    CORE,
    ACCESS,
    DROP,
    BUFFER
};

enum class session_err_e {
    ALREADY_EXISTS,
    SESSION_NOT_FOUND
};

struct PacketResult {
    dst_e destination;
    std::optional<packet_t> packet;
};

enum class action_e {
	DROP,
	BUFF,
	FORW
};

using packet_handler_result =
	std::expected<PacketResult, session_err_e>;

