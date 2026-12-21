#pragma once

#ifdef NDEBUG
#undef NDEBUG
#endif

#include <cassert>
#include <fstream>
#include <iterator>

#include "types.hpp"

inline packet_t load_packet(const char* path, std::size_t expected_size) {
    std::ifstream input(path, std::ios::binary);
    assert(input);

    packet_t packet(
        std::istreambuf_iterator<char>{input},
        std::istreambuf_iterator<char>{}
    );

    assert(packet.size() == expected_size);
    return packet;
}
