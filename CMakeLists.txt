cmake_minimum_required(VERSION 3.20)

project(upf_packet_handler LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(upf_core STATIC
        src/session_manager.cpp
        src/packet_parser.cpp
        include/packet_parser.hpp
        include/utils.hpp
        src/packet_modifier.cpp
        include/packet_modifier.hpp
        src/session.cpp
        src/upf.cpp
        include/upf.hpp
)

target_include_directories(upf_core PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

add_executable(upf_packet_handler src/main.cpp)
target_link_libraries(upf_packet_handler PRIVATE upf_core)

configure_file(examples/ul.bin examples/ul.bin COPYONLY)
configure_file(examples/dl.bin examples/dl.bin COPYONLY)

include(CTest)

if(BUILD_TESTING)
    foreach(name IN ITEMS session packets upf)
        add_executable(test_${name} tests/test_${name}.cpp)
        target_link_libraries(test_${name} PRIVATE upf_core)
        add_test(NAME ${name} COMMAND test_${name})
    endforeach()

    add_test(NAME demo COMMAND upf_packet_handler)
    set_tests_properties(demo PROPERTIES
        PASS_REGULAR_EXPRESSION "VOLTH.*VOLQU.*DL Data Report.*BUFFER.*DROP")

    add_test(NAME files COMMAND upf_packet_handler
        dl examples/dl.bin ul examples/ul.bin)
    set_tests_properties(files PROPERTIES
        PASS_REGULAR_EXPRESSION "FORW -> ACCESS.*total=64 UL=32 DL=32 VOLTH.*FORW -> CORE")
endif()
