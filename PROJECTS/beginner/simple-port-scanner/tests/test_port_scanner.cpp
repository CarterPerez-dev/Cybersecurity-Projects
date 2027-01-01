/*
©AngelaMos | 2026
test_port_scanner.cpp

Tests the scanner against sockets on the loopback interface

Most tests start the built program and read the rows it prints. connect()
is replaced here, also for the linked PortScanner, to force two races and a
slow connection: a probe that connects to itself, and a reset that arrives
before the scanner looks. Without that, the tests for both can pass with a
broken scanner. getaddrinfo() is replaced as well, because the hosts file of
the machine decides in which order a name gives its addresses.

The commands in --help and in the documents are run as they stand there, but
against an address that no packet can be sent to. So they reach nobody.

Tests:
  main.cpp - options, errors, the example commands, output that cannot be written
  PortScanner.cpp - port lists, states, banners, timeout, connection limits, and
    refused options, which must leave a scanner as it was

Connects to:
  PortScanner.hpp - PortScanner, for the tests that need it in this process
  CMakeLists.txt - passes the path of the program and the documents to check
*/

#define BOOST_TEST_MODULE port_scanner

#include "src/PortScanner.hpp"
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <list>
#include <map>
#include <netdb.h>
#include <optional>
#include <poll.h>
#include <regex>
#include <sstream>
#include <string>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include <boost/test/included/unit_test.hpp>

using namespace std::chrono_literals;
using namespace std::string_literals;
namespace utf = boost::unit_test;

static const std::string LOCALHOST = "127.0.0.1";
static const std::string UNREACHABLE = "255.255.255.255";
static const std::string NO_VALUE = "---";
static const std::string IPV6_FIRST = "ipv6-first.test";
static const std::string IPV6_ONLY = "ipv6-only.test";

struct Row {
    std::string state;
    std::string service;
    std::string banner;
};

struct Scan {
    int exit_code = EXIT_SUCCESS;
    std::chrono::duration<double> elapsed{};
    std::string output;
    std::string errors;
    std::map<int, Row> rows;
};

static std::string read_all(FILE* file) {
    std::string text;
    std::array<char, 4096> chunk;
    while (const std::size_t size = fread(chunk.data(), 1, chunk.size(), file)) {
        text.append(chunk.data(), size);
    }
    return text;
}

static std::string read_file(const std::string& name) {
    std::ostringstream text;
    text << std::ifstream(name).rdbuf();
    return text.str();
}

static std::string column(const std::string& line, std::size_t begin, std::size_t end) {
    const std::string text = line.substr(begin, end - begin);
    return text.substr(0, text.find_last_not_of(' ') + 1);
}

static Scan parse(const std::string& output) {
    static const std::regex color("\x1b\\[\\d+m");
    Scan result;
    result.output = output;
    std::istringstream lines(std::regex_replace(output, color, ""));
    std::string header;
    for (std::string line; std::getline(lines, line);) {
        if (line.rfind("PORT ", 0) == 0) {
            header = line;
        } else if (!header.empty() && std::isdigit(static_cast<unsigned char>(line[0]))) {
            const std::size_t state = header.find("STATE");
            const std::size_t service = header.find("SERVICE");
            const std::size_t banner = header.find("BANNER");
            result.rows[std::stoi(line)] = {column(line, state, service),
                                            column(line, service, banner), line.substr(banner)};
        }
    }
    return result;
}

static Scan scan(const std::string& options, const std::string& limits = "") {
    const std::string scanner = utf::framework::master_test_suite().argv[1];
    char errors[] = "/tmp/port_scanner_XXXXXX";
    close(mkstemp(errors));
    const std::string command =
        "exec 2>"s + errors + "; " + limits + " '" + scanner + "' " + options;
    const auto begin = std::chrono::steady_clock::now();
    FILE* pipe = popen(command.c_str(), "r");
    BOOST_TEST_REQUIRE(pipe != nullptr);
    Scan result = parse(read_all(pipe));
    const int status = pclose(pipe);
    result.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
    result.elapsed = std::chrono::steady_clock::now() - begin;
    result.errors = read_file(errors);
    unlink(errors);
    return result;
}

class StdoutCapture {
public:
    StdoutCapture()
        : terminal(dup(STDOUT_FILENO))
        , file(std::tmpfile()) {
        std::fflush(stdout);
        dup2(fileno(file), STDOUT_FILENO);
    }
    ~StdoutCapture() {
        std::fflush(stdout);
        dup2(terminal, STDOUT_FILENO);
        close(terminal);
        std::fclose(file);
    }
    StdoutCapture(const StdoutCapture&) = delete;
    StdoutCapture& operator=(const StdoutCapture&) = delete;

    std::string text() {
        std::fflush(stdout);
        std::rewind(file);
        return read_all(file);
    }

private:
    int terminal;
    FILE* file;
};

static Scan run(PortScanner& scanner) {
    StdoutCapture capture;
    const auto begin = std::chrono::steady_clock::now();
    scanner.start();
    scanner.run();
    Scan result = parse(capture.text());
    result.elapsed = std::chrono::steady_clock::now() - begin;
    return result;
}

static Scan scan_with(PortScanner& scanner, int port, const std::string& host = LOCALHOST) {
    scanner.set_options(host, std::to_string(port), 1, 1);
    return run(scanner);
}

class Listener {
public:
    explicit Listener(const tcp::endpoint& address = {boost::asio::ip::address_v4::loopback(), 0},
                      int backlog = boost::asio::socket_base::max_listen_connections)
        : acceptor(io, address.protocol()) {
        fcntl(acceptor.native_handle(), F_SETFD, FD_CLOEXEC);
        acceptor.bind(address);
        acceptor.listen(backlog);
    }

    int port() const {
        return acceptor.local_endpoint().port();
    }

protected:
    boost::asio::io_context io;
    tcp::acceptor acceptor;
};

class FilteredPort : public Listener {
public:
    explicit FilteredPort(int port = 0)
        : Listener({boost::asio::ip::address_v4::loopback(), static_cast<std::uint16_t>(port)}, 0) {
        for (tcp::socket& client : clients) {
            client.async_connect(acceptor.local_endpoint(), [](const auto&) {});
        }
    }

private:
    std::array<tcp::socket, 2> clients{tcp::socket(io), tcp::socket(io)};
};

static void stay_connected(tcp::socket&) {
}

static void reset(tcp::socket& client) {
    client.set_option(boost::asio::socket_base::linger(true, 0));
    client.close();
}

static void half_close_and_reset(tcp::socket& client) {
    client.shutdown(tcp::socket::shutdown_send);
    reset(client);
}

class BannerServer : public Listener {
public:
    BannerServer(const std::string& banner, std::chrono::milliseconds delay,
                 void (*hang_up)(tcp::socket&) = stay_connected) {
        acceptor.async_accept(client, [this, banner, delay, hang_up](const auto&) {
            std::this_thread::sleep_for(delay);
            boost::system::error_code ignored;
            boost::asio::write(client, boost::asio::buffer(banner), ignored);
            hang_up(client);
        });
        worker = std::thread([this]() { io.run(); });
    }
    ~BannerServer() {
        io.stop();
        worker.join();
    }

private:
    tcp::socket client{io};
    std::thread worker;
};

static int closed_port() {
    return Listener().port();
}

static std::string ports(int port) {
    return " -p " + std::to_string(port);
}

static bool ipv6_loopback_exists(utf::test_unit_id) {
    boost::asio::io_context io;
    tcp::socket socket(io);
    boost::system::error_code ec;
    socket.open(tcp::v6(), ec);
    socket.bind({boost::asio::ip::address_v6::loopback(), 0}, ec);
    return !ec;
}

static bool source_port_is_the_scanned_port = false;
static bool reset_arrives_first = false;
static std::chrono::milliseconds time_to_connect{0};

extern "C" int connect(int socket, const sockaddr* address, socklen_t size) {
    std::this_thread::sleep_for(time_to_connect);
    if (source_port_is_the_scanned_port) {
        bind(socket, address, size);
    }
    const int result = static_cast<int>(syscall(SYS_connect, socket, address, size));
    if (reset_arrives_first) {
        const int error = errno;
        pollfd connection{socket, 0, 0};
        poll(&connection, 1, -1);
        errno = error;
    }
    return result;
}

extern "C" int getaddrinfo(const char* node, const char* service, const addrinfo* hints,
                           addrinfo** results) {
    static const auto look_up =
        reinterpret_cast<decltype(&getaddrinfo)>(dlsym(RTLD_NEXT, "getaddrinfo"));
    if (node == nullptr || (node != IPV6_FIRST && node != IPV6_ONLY)) {
        return look_up(node, service, hints, results);
    }
    addrinfo numeric{};
    numeric.ai_flags = AI_NUMERICHOST;
    numeric.ai_socktype = SOCK_STREAM;
    const int error = look_up("::1", service, &numeric, results);
    if (error != 0 || node == IPV6_ONLY) {
        return error;
    }
    return look_up("127.0.0.1", service, &numeric, &(*results)->ai_next);
}

static void check_commands(const std::string& text) {
    static const std::string program = "./simplePortScanner ";
    static const std::regex target("-i \\S+");
    int commands = 0;
    std::istringstream lines(text);
    for (std::string line; std::getline(lines, line);) {
        const std::string command = line.substr(std::min(line.find_first_not_of(' '), line.size()));
        if (command.rfind("./", 0) == 0) {
            ++commands;
            BOOST_TEST_CONTEXT(command) {
                BOOST_TEST_REQUIRE(command.rfind(program, 0) == 0);
                const std::string options = command.substr(program.size());
                BOOST_TEST_REQUIRE(std::regex_search(options, target));
                const Scan result = scan(std::regex_replace(options, target, "-i " + UNREACHABLE));
                BOOST_TEST(result.exit_code == EXIT_SUCCESS);
                BOOST_TEST(result.errors == "");
                BOOST_TEST(!result.rows.empty());
            }
        }
    }
    BOOST_TEST(commands > 0);
}

BOOST_AUTO_TEST_CASE(documented_commands_are_accepted) {
    BOOST_TEST_CONTEXT("--help") {
        check_commands(scan("--help").output);
    }
    const auto& arguments = utf::framework::master_test_suite();
    for (int i = 2; i < arguments.argc; ++i) {
        BOOST_TEST_CONTEXT(arguments.argv[i]) {
            check_commands(read_file(arguments.argv[i]));
        }
    }
}

BOOST_AUTO_TEST_CASE(port_lists_scan_exactly_the_ports_named) {
    const std::map<std::string, std::vector<int>> cases{
        {"80", {80}},
        {"22,80,443", {22, 80, 443}},
        {"20-22,8080", {20, 21, 22, 8080}},
        {"81,80,80-82", {80, 81, 82}},
        {"65535", {65535}},
    };
    for (const auto& [list, expected] : cases) {
        BOOST_TEST_CONTEXT("-p " << list) {
            const Scan result = scan("-p " + list);
            std::vector<int> scanned;
            for (const auto& [port, row] : result.rows) {
                scanned.push_back(port);
            }
            BOOST_TEST(result.exit_code == EXIT_SUCCESS);
            BOOST_TEST(scanned == expected, boost::test_tools::per_element());
        }
    }
}

BOOST_AUTO_TEST_CASE(bad_input_is_reported_and_nothing_is_scanned) {
    const std::map<std::string, std::vector<std::string>> cases{
        {"-p",
         {"abc", "0", "65536", "70000", "80-", "-80", "80,", "80,,443", "80junk", "1-10-20",
          "100-50", "0-100", "1-70000", "99999999999", "''"}},
        {"-t", {"0", "-5", "hello"}},
        {"-e", {"0", "256", "A"}},
        {"-i", {"", "''", "no-such-host.invalid"}},
        {"127.0.0.1", {"extra"}},
        {"--target", {"127.0.0.1"}},
        {"-v", {""}},
    };
    for (const auto& [option, values] : cases) {
        for (const std::string& value : values) {
            BOOST_TEST_CONTEXT(option << " " << value) {
                const Scan result = scan(option + " " + value);
                BOOST_TEST(result.exit_code == EXIT_FAILURE);
                BOOST_TEST(result.errors.find("simplePortScanner: ") == 0U);
                BOOST_TEST(result.output == "");
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(output_that_cannot_be_written_is_an_error) {
    const std::string full = std::strerror(ENOSPC);
    const std::map<std::string, std::string> cases{
        {"-i " + UNREACHABLE + " -p 1-3 > /dev/full", full},
        {"-i " + UNREACHABLE + " -p 1-20000 > /dev/full", full},
        {"--help > /dev/full", full},
        {"-i " + UNREACHABLE + " -p 1-3 >&-", ""},
        {"-i " + UNREACHABLE + " -p 1-20000 >&-", ""},
        {"--help >&-", ""},
    };
    for (const auto& [options, reason] : cases) {
        BOOST_TEST_CONTEXT(options) {
            const Scan result = scan(options);
            BOOST_TEST(result.exit_code == EXIT_FAILURE);
            BOOST_TEST(
                result.errors.find("simplePortScanner: cannot write the output: " + reason) == 0U);
        }
    }
}

BOOST_AUTO_TEST_CASE(columns_line_up_whatever_they_hold) {
    const std::map<int, std::string> services{
        {5, NO_VALUE}, {25, "SMTP"}, {67, "DHCP server"}, {5432, "PostgreSQL"}, {65535, NO_VALUE}};
    const Scan result = scan("-i " + UNREACHABLE + " -p 5,25,67,5432,65535");
    BOOST_TEST(result.rows.size() == services.size());
    for (const auto& [port, service] : services) {
        BOOST_TEST_CONTEXT("port " << port) {
            BOOST_TEST(result.rows.at(port).state == "FILTERED");
            BOOST_TEST(result.rows.at(port).service == service);
            BOOST_TEST(result.rows.at(port).banner == std::strerror(ENETUNREACH));
        }
    }
}

BOOST_AUTO_TEST_CASE(more_connections_than_ports_take_no_extra_memory) {
    BOOST_TEST(scan("-p 1-10 -t 10000000", "ulimit -v 200000;").exit_code == EXIT_SUCCESS);
}

BOOST_AUTO_TEST_CASE(timeout_is_a_number_of_seconds) {
    const FilteredPort filtered;
    const Scan result = scan("-e 3" + ports(filtered.port()));
    BOOST_TEST(result.rows.at(filtered.port()).state == "FILTERED");
    BOOST_TEST(result.rows.at(filtered.port()).banner == NO_VALUE);
    BOOST_TEST(result.elapsed.count() >= 3);
    BOOST_TEST(result.elapsed.count() < 10);
}

BOOST_AUTO_TEST_CASE(longest_timeout_that_the_help_allows_is_accepted) {
    BOOST_TEST(scan("-e 255" + ports(closed_port())).exit_code == EXIT_SUCCESS);
}

BOOST_AUTO_TEST_CASE(timeout_covers_the_connection_and_the_banner) {
    const Listener silent;
    PortScanner scanner;
    scanner.set_options(LOCALHOST, std::to_string(silent.port()), 1, 2);
    time_to_connect = 1500ms;
    const Scan result = run(scanner);
    time_to_connect = 0ms;
    BOOST_TEST(result.rows.at(silent.port()).state == "OPEN");
    BOOST_TEST(result.elapsed.count() < 3);
}

BOOST_AUTO_TEST_CASE(help_names_the_defaults) {
    const std::string help = scan("--help").output;
    for (const std::string value : {"(=127.0.0.1)", "(=1-1024)", "(=100)", "(=2)"}) {
        BOOST_TEST(help.find(value) != std::string::npos, value);
    }
}

BOOST_AUTO_TEST_CASE(ports_beyond_the_connection_limit_wait_their_turn) {
    const FilteredPort first;
    const FilteredPort second;
    const Scan result =
        scan("-t 1 -e 1" + ports(first.port()) + "," + std::to_string(second.port()));
    BOOST_TEST(result.rows.size() == 2U);
    BOOST_TEST(result.elapsed.count() >= 2);
}

BOOST_AUTO_TEST_CASE(answered_port_does_not_wait_for_the_timeout) {
    const Scan result = scan("-e 10" + ports(closed_port()));
    BOOST_TEST(result.exit_code == EXIT_SUCCESS);
    BOOST_TEST(result.elapsed.count() < 5);
}

BOOST_AUTO_TEST_CASE(target_given_without_a_flag_is_the_one_scanned) {
    const Listener local;
    const Scan result = scan(UNREACHABLE + ports(local.port()));
    BOOST_TEST(result.rows.at(local.port()).state == "FILTERED");
    BOOST_TEST(result.output.find("Scanning " + UNREACHABLE) == 0U);
}

BOOST_AUTO_TEST_CASE(localhost_finds_services_on_the_ipv4_loopback) {
    const Listener local;
    const Scan result = scan("-e 1 -i localhost" + ports(local.port()));
    BOOST_TEST(result.rows.at(local.port()).state == "OPEN");
    BOOST_TEST(result.output.find("Scanning localhost (127.0.0.1)") == 0U);
}

BOOST_AUTO_TEST_CASE(ipv6_address_is_scanned, *utf::precondition(ipv6_loopback_exists)) {
    const Listener local({boost::asio::ip::address_v6::loopback(), 0});
    const Scan result = scan("-e 1 -i ::1" + ports(local.port()));
    BOOST_TEST(result.rows.at(local.port()).state == "OPEN");
    BOOST_TEST(result.output.find("Scanning ::1 (::1)") == 0U);
}

BOOST_AUTO_TEST_CASE(name_with_both_kinds_of_address_is_scanned_over_ipv4) {
    const Listener local;
    PortScanner scanner;
    const Scan result = scan_with(scanner, local.port(), IPV6_FIRST);
    BOOST_TEST(result.rows.at(local.port()).state == "OPEN");
    BOOST_TEST(result.output.find("Scanning " + IPV6_FIRST + " (127.0.0.1)") == 0U);
}

BOOST_AUTO_TEST_CASE(name_without_an_ipv4_address_is_scanned_over_ipv6,
                     *utf::precondition(ipv6_loopback_exists)) {
    const Listener local({boost::asio::ip::address_v6::loopback(), 0});
    PortScanner scanner;
    const Scan result = scan_with(scanner, local.port(), IPV6_ONLY);
    BOOST_TEST(result.rows.at(local.port()).state == "OPEN");
    BOOST_TEST(result.output.find("Scanning " + IPV6_ONLY + " (::1)") == 0U);
}

BOOST_AUTO_TEST_CASE(unreachable_target_is_filtered_and_says_why) {
    const Scan result = scan("-i " + UNREACHABLE + ports(443));
    BOOST_TEST(result.rows.at(443).state == "FILTERED");
    BOOST_TEST(result.rows.at(443).banner == std::strerror(ENETUNREACH));
    BOOST_TEST(result.output.find("Filtered ports: 1\n") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(only_open_and_closed_carry_color_codes) {
    const Listener open;
    const std::string output = scan("-e 1" + ports(open.port())).output +
                               scan(ports(closed_port())).output +
                               scan("-i " + UNREACHABLE + ports(443)).output;
    for (const std::string state :
         {"\x1b[32mOPEN\x1b[0m    ", "\x1b[31mCLOSED\x1b[0m  ", "FILTERED"}) {
        BOOST_TEST_CONTEXT(state) {
            BOOST_TEST(output.find("  " + state + "  ") != std::string::npos);
        }
    }
}

BOOST_AUTO_TEST_CASE(filtered_port_keeps_its_service_name) {
    const std::map<int, std::string> services{
        {1080, "SOCKS"}, {1521, "ORACLE DB"}, {3306, "MySQL"}, {3389, "RDP"}, {5432, "PostgreSQL"}};
    std::optional<FilteredPort> filtered;
    for (auto service = services.begin(); !filtered && service != services.end(); ++service) {
        try {
            filtered.emplace(service->first);
        } catch (const boost::system::system_error&) {
            BOOST_TEST_MESSAGE("port " << service->first << " is in use, trying the next one");
        }
    }
    BOOST_TEST_REQUIRE(filtered.has_value());
    const Row row = scan("-e 1" + ports(filtered->port())).rows.at(filtered->port());
    BOOST_TEST(row.state == "FILTERED");
    BOOST_TEST(row.service == services.at(filtered->port()));
}

BOOST_AUTO_TEST_CASE(answered_port_shows_its_service_name) {
    BOOST_TEST(scan("-e 1" + ports(22)).rows.at(22).service == "SSH");
}

BOOST_AUTO_TEST_CASE(well_known_ports_have_the_name_of_their_service) {
    const std::map<int, std::string> services{
        {21, "FTP"},         {22, "SSH"},         {23, "TelNet"},      {25, "SMTP"},
        {53, "DNS"},         {67, "DHCP server"}, {68, "DHCP client"}, {80, "HTTP"},
        {110, "POP3"},       {143, "IMAP"},       {161, "SNMP"},       {443, "HTTPS"},
        {445, "SMB"},        {465, "SMTPS"},      {993, "IMAPS"},      {1080, "SOCKS"},
        {1521, "ORACLE DB"}, {3306, "MySQL"},     {3389, "RDP"},       {5432, "PostgreSQL"},
        {6379, "Redis"},
    };
    const Scan result = scan("-p 1-6379 -t 1000 -i " + UNREACHABLE);
    BOOST_TEST(result.rows.size() == 6379U);
    for (const auto& [port, row] : result.rows) {
        const auto service = services.find(port);
        BOOST_TEST(row.service == (service == services.end() ? NO_VALUE : service->second),
                   "port " << port << " is called " << row.service);
    }
}

BOOST_AUTO_TEST_CASE(long_banner_is_cut_after_128_bytes) {
    const BannerServer chatty(std::string(200, 'x'), 0ms);
    const Scan result = scan(ports(chatty.port()));
    BOOST_TEST(result.rows.at(chatty.port()).banner == std::string(128, 'x'));
}

BOOST_AUTO_TEST_CASE(banner_that_takes_a_round_trip_is_shown) {
    const BannerServer ssh("SSH-2.0-OpenSSH_9.2\r\n", 50ms);
    const Row row = scan(ports(ssh.port())).rows.at(ssh.port());
    BOOST_TEST(row.state == "OPEN");
    BOOST_TEST(row.banner == "SSH-2.0-OpenSSH_9.2");
}

BOOST_AUTO_TEST_CASE(silent_service_is_open_and_does_not_hang_the_scan) {
    const Listener silent;
    const Scan result = scan("-e 1" + ports(silent.port()));
    BOOST_TEST(result.rows.at(silent.port()).state == "OPEN");
    BOOST_TEST(result.rows.at(silent.port()).banner == NO_VALUE);
    BOOST_TEST(result.elapsed.count() < 10);
}

BOOST_AUTO_TEST_CASE(banner_control_bytes_are_shown_as_text) {
    const BannerServer hostile("\x1b[2K\x1b]0;owned\x07\0after"s, 50ms);
    const Scan result = scan(ports(hostile.port()));
    BOOST_TEST(result.rows.at(hostile.port()).banner == R"(\x1b[2K\x1b]0;owned\x07\x00after)");
}

BOOST_AUTO_TEST_CASE(running_out_of_descriptors_lowers_concurrency_once_and_misses_no_port) {
    std::list<Listener> open(40);
    std::string list = "1-200";
    for (const Listener& listener : open) {
        list += "," + std::to_string(listener.port());
    }
    const std::string notice = std::strerror(EMFILE) + ": concurrency reduced to "s;
    for (const std::string limit : {"32", "160"}) {
        BOOST_TEST_CONTEXT("ulimit -n " << limit) {
            Scan result = scan("-e 1 -t 240 -p " + list, "ulimit -n " + limit + ";");
            BOOST_TEST(result.exit_code == EXIT_SUCCESS);
            BOOST_TEST(result.rows.size() == 240U);
            for (const Listener& listener : open) {
                BOOST_TEST(result.rows[listener.port()].state == "OPEN");
            }
            BOOST_TEST_REQUIRE(result.errors.find(notice) != std::string::npos);
            BOOST_TEST(result.errors.find(notice) == result.errors.rfind(notice));
            BOOST_TEST(result.output.find("concurrency") == std::string::npos);
        }
    }
}

BOOST_AUTO_TEST_CASE(scan_without_a_free_descriptor_fails_instead_of_looking_empty) {
    for (int limit = 4; limit <= 16; ++limit) {
        BOOST_TEST_CONTEXT("ulimit -n " << limit) {
            const Scan result = scan("-p 1-5", "ulimit -n " + std::to_string(limit) + ";");
            BOOST_TEST((result.exit_code != EXIT_SUCCESS || result.rows.size() == 5U));
        }
    }
}

BOOST_AUTO_TEST_CASE(one_scanner_can_run_several_scans) {
    const Listener open;
    const int closed = closed_port();
    PortScanner scanner;
    const Scan first = scan_with(scanner, open.port());
    BOOST_TEST(first.rows.at(open.port()).state == "OPEN");
    BOOST_TEST(first.output.find("Open ports: 1\n") != std::string::npos);
    const Scan second = scan_with(scanner, closed);
    BOOST_TEST_REQUIRE(second.rows.count(closed) == 1U);
    BOOST_TEST(second.rows.at(closed).state == "CLOSED");
    BOOST_TEST(second.output.find("Open ports: 0\n") != std::string::npos);
    BOOST_TEST(second.output.find("Closed ports: 1\n") != std::string::npos);
    scan_with(scanner, closed, UNREACHABLE);
    const Scan fourth = scan_with(scanner, closed, UNREACHABLE);
    BOOST_TEST(fourth.output.find("Filtered ports: 1\n") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(options_that_are_refused_change_nothing) {
    const Listener open;
    PortScanner scanner;
    scan_with(scanner, open.port());
    const std::map<std::string, std::function<void()>> refused{
        {"host",
         [&]() {
             scanner.set_options("no-such-host.invalid", "1-3", 5, 5);
         }},
        {"ports",
         [&]() {
             scanner.set_options(UNREACHABLE, "1-3,80-", 5, 5);
         }},
        {"connections",
         [&]() {
             scanner.set_options(UNREACHABLE, "1-3", 0, 5);
         }},
        {"timeout",
         [&]() {
             scanner.set_options(UNREACHABLE, "1-3", 5, 256);
         }},
    };
    for (const auto& [option, set_options] : refused) {
        BOOST_TEST_CONTEXT(option) {
            BOOST_CHECK_THROW(set_options(), std::exception);
            const Scan again = run(scanner);
            BOOST_TEST(again.output.find("Scanning 127.0.0.1 (127.0.0.1)") == 0U);
            BOOST_TEST_REQUIRE(again.rows.size() == 1U);
            BOOST_TEST(again.rows.begin()->first == open.port());
            BOOST_TEST(again.rows.begin()->second.state == "OPEN");
            BOOST_TEST(again.elapsed.count() < 4);
        }
    }
}

BOOST_AUTO_TEST_CASE(refused_options_leave_the_connection_limit_alone) {
    const FilteredPort first;
    const FilteredPort second;
    PortScanner scanner;
    scanner.set_options(LOCALHOST,
                        std::to_string(first.port()) + "," + std::to_string(second.port()), 1, 1);
    BOOST_CHECK_THROW(scanner.set_options("no-such-host.invalid", "1", 9, 1), std::exception);
    BOOST_TEST(run(scanner).elapsed.count() >= 2);
}

BOOST_AUTO_TEST_CASE(probe_that_connects_to_itself_is_closed) {
    const int closed = closed_port();
    PortScanner scanner;
    source_port_is_the_scanned_port = true;
    const Scan result = scan_with(scanner, closed);
    source_port_is_the_scanned_port = false;
    BOOST_TEST(result.rows.at(closed).state == "CLOSED");
}

BOOST_AUTO_TEST_CASE(service_that_resets_the_connection_is_open_and_keeps_its_banner) {
    const std::map<std::string, void (*)(tcp::socket&)> endings{
        {"reset", reset},
        {"end of stream, then reset", half_close_and_reset},
    };
    for (const auto& [ending, hang_up] : endings) {
        BOOST_TEST_CONTEXT(ending) {
            const BannerServer busy("Too many connections\r\n", 0ms, hang_up);
            PortScanner scanner;
            reset_arrives_first = true;
            const Scan result = scan_with(scanner, busy.port());
            reset_arrives_first = false;
            BOOST_TEST(result.rows.at(busy.port()).state == "OPEN");
            BOOST_TEST(result.rows.at(busy.port()).banner == "Too many connections");
        }
    }
}
