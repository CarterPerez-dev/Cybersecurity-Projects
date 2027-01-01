cmake_minimum_required(VERSION 3.16...4.2)
project(simplePortScanner LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
find_package(Boost REQUIRED COMPONENTS program_options)
find_package(Threads REQUIRED)

add_library(portScanner STATIC
    src/PortScanner.hpp
    src/PortScanner.cpp
)
target_include_directories(portScanner PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(portScanner PUBLIC
    Boost::headers
    Threads::Threads
)

add_executable(simplePortScanner main.cpp)
target_link_libraries(simplePortScanner PRIVATE
    portScanner
    Boost::program_options
)

# The tests imitate a firewall with a full listen backlog and wrap connect() and getaddrinfo(), which relies on Linux.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    enable_testing()
    add_executable(portScannerTest tests/test_port_scanner.cpp)
    target_link_libraries(portScannerTest PRIVATE portScanner ${CMAKE_DL_LIBS})
    add_test(NAME port_scanner
        COMMAND portScannerTest -- $<TARGET_FILE:simplePortScanner>
            README.md
            learn/00-OVERVIEW.md
            learn/03-IMPLEMENTATION.md
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
    )
    set_tests_properties(port_scanner PROPERTIES TIMEOUT 120)
endif()
