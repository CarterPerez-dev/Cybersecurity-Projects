/*
PortScanner.hpp

Declares PortScanner, which scans the TCP ports of one host

Call set_options(), start() and run() in this order, and again for the
next scan with the same object. Each port being scanned has a Probe with
its own socket, timer and banner buffer, kept alive by the handlers that
use it. <utility> has to stay above boost/asio.hpp, because Boost 1.74
calls std::exchange without including that header.

Connects to:
  PortScanner.cpp - implements the methods
  main.cpp - runs one scan with the options of the command line
  test_port_scanner.cpp - calls the class directly in a few tests
*/

#ifndef PORTSCANNER_HPP
#define PORTSCANNER_HPP
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <queue>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>

#include <boost/asio.hpp>

using boost::asio::ip::tcp;
class PortScanner {
private:
    static const std::unordered_map<uint16_t, std::string> basicPorts;
    static const uint16_t MAX_PORT = 65535;
    static const int MAX_TIMEOUT = 255;
    static const std::size_t BANNER_SIZE = 128;
    static const int PORT_WIDTH = 5;
    static const int STATE_WIDTH = 8;
    static const int SERVICE_WIDTH = 11;
    static constexpr const char* RED = "\033[31m";
    static constexpr const char* GREEN = "\033[32m";
    static constexpr const char* RESET = "\033[0m";
    static constexpr const char* NO_VALUE = "---";

    struct State {
        const char* name;
        const char* color;
        int count = 0;
    };

    struct Probe {
        explicit Probe(boost::asio::io_context& io)
            : socket(io)
            , timer(io) {
        }

        std::uint16_t port = 0;
        tcp::socket socket;
        boost::asio::steady_timer timer;
        std::array<char, BANNER_SIZE> banner{};
    };

    boost::asio::io_context io;
    boost::asio::ip::tcp::resolver resolver{io};
    boost::asio::ip::tcp::endpoint endpoint;
    boost::asio::strand<boost::asio::io_context::executor_type> strand{io.get_executor()};
    std::queue<std::uint16_t> q;
    int cnt = 0;
    int max_connections = 0;
    State open_ports{"OPEN", GREEN};
    State closed_ports{"CLOSED", RED};
    State filtered_ports{"FILTERED", ""};

    std::string domainName;
    std::set<std::uint16_t> ports;

    int expiry_time = 0;

    static std::uint16_t parse_port(const std::string& text);
    static std::set<std::uint16_t> parse_ports(const std::string& list);
    static void print_row(const std::string& port, const State& state, const std::string& service,
                          const std::string& banner);

    void setup_queue();
    void scan();
    void grab_banner(const std::shared_ptr<Probe>& probe);
    void finish(Probe& probe, State& state, const std::string& detail = "");

public:
    void set_options(const std::string& domainName, const std::string& port_list,
                     int max_connections, int expiry_time);

    void start();
    void run();
};

#endif
