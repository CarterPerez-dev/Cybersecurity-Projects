/*
PortScanner.cpp

Implements the scan, with many connections at a time on a single thread

finish() prints the row of a port and calls scan() for the next one, so
at most max_connections are open. The timer only closes the socket, and
the handler that was waiting reports FILTERED or OPEN. printable() escapes
banners, because the scanned host may send terminal escape sequences.

Key exports:
  PortScanner::set_options - Checks the values and resolves the host, IPv4 first.
    If that fails, nothing is changed
  PortScanner::start - Resets the counters and posts the first calls to scan()
  PortScanner::run - Scans until every port is done and prints the totals

Connects to:
  PortScanner.hpp - class declaration
*/

#include "PortScanner.hpp"
#include <algorithm>
#include <boost/algorithm/string/classification.hpp>
#include <boost/algorithm/string/split.hpp>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string_view>
#include <vector>

const std::unordered_map<uint16_t, std::string> PortScanner::basicPorts{
    {21, "FTP"},         {22, "SSH"},         {23, "TelNet"},  {25, "SMTP"},   {53, "DNS"},
    {67, "DHCP server"}, {68, "DHCP client"}, {80, "HTTP"},    {110, "POP3"},  {143, "IMAP"},
    {161, "SNMP"},       {443, "HTTPS"},      {445, "SMB"},    {465, "SMTPS"}, {993, "IMAPS"},
    {1080, "SOCKS"},     {1521, "ORACLE DB"}, {3306, "MySQL"}, {3389, "RDP"},  {5432, "PostgreSQL"},
    {6379, "Redis"},
};

static bool connected_to_itself(const tcp::socket& socket) {
    boost::system::error_code ec;
    const tcp::endpoint local = socket.local_endpoint(ec);
    const tcp::endpoint remote = socket.remote_endpoint(ec);
    return !ec && local == remote;
}

static std::string printable(std::string_view bytes) {
    std::string text;
    for (const char c : bytes.substr(0, bytes.find_last_not_of("\r\n") + 1)) {
        if (c >= ' ' && c <= '~') {
            text += c;
        } else {
            char escaped[sizeof("\\xff")];
            snprintf(escaped, sizeof(escaped), "\\x%02x", static_cast<unsigned char>(c));
            text += escaped;
        }
    }
    return text;
}

std::uint16_t PortScanner::parse_port(const std::string& text) {
    std::uint16_t port = 0;
    const char* end = text.data() + text.size();
    const auto [parsed, error] = std::from_chars(text.data(), end, port);
    if (error != std::errc() || parsed != end || port == 0) {
        throw std::invalid_argument("'" + text + "' is not a port from 1 to " +
                                    std::to_string(MAX_PORT));
    }
    return port;
}

std::set<std::uint16_t> PortScanner::parse_ports(const std::string& list) {
    std::set<std::uint16_t> ports;
    std::vector<std::string> items;
    boost::split(items, list, boost::is_any_of(","));
    for (const std::string& item : items) {
        const std::size_t dash = item.find('-');
        const int first = parse_port(item.substr(0, dash));
        const int last = dash == std::string::npos ? first : parse_port(item.substr(dash + 1));
        if (first > last) {
            throw std::invalid_argument("port range '" + item + "' ends before it starts");
        }
        for (int port = first; port <= last; ++port) {
            ports.insert(static_cast<std::uint16_t>(port));
        }
    }
    return ports;
}

void PortScanner::setup_queue() {
    q = std::queue<std::uint16_t>();
    for (const std::uint16_t port : ports) {
        q.push(port);
    }
}

void PortScanner::set_options(const std::string& domainName, const std::string& port_list,
                              int max_connections, int expiry_time) {
    if (max_connections < 1) {
        throw std::invalid_argument("the number of connections must be at least 1");
    }
    if (expiry_time < 1 || expiry_time > MAX_TIMEOUT) {
        throw std::invalid_argument("the timeout must be from 1 to " + std::to_string(MAX_TIMEOUT) +
                                    " seconds");
    }
    std::set<std::uint16_t> chosen_ports = parse_ports(port_list);

    boost::system::error_code ec;
    const auto results = resolver.resolve(domainName, "", ec);
    if (ec) {
        throw std::runtime_error("cannot resolve '" + domainName + "': " + ec.message());
    }
    const auto ipv4 = std::find_if(results.begin(), results.end(), [](const auto& result) {
        return result.endpoint().address().is_v4();
    });

    this->domainName = domainName;
    this->max_connections = max_connections;
    this->expiry_time = expiry_time;
    ports = std::move(chosen_ports);
    endpoint = ipv4 == results.end() ? *results.begin() : *ipv4;
}

void PortScanner::start() {
    io.restart();
    cnt = open_ports.count = closed_ports.count = filtered_ports.count = 0;
    setup_queue();
    const int workers = std::min(max_connections, static_cast<int>(q.size()));
    for (int i = 0; i < workers; i++) {
        boost::asio::post(strand, [this]() { scan(); });
    }
}

void PortScanner::print_row(const std::string& port, const State& state, const std::string& service,
                            const std::string& banner) {
    const int padding = STATE_WIDTH - static_cast<int>(std::strlen(state.name));
    printf("%-*s  %s%s%s%*s  %-*s  %s\n", PORT_WIDTH, port.c_str(), state.color, state.name,
           *state.color == '\0' ? "" : RESET, padding, "", SERVICE_WIDTH, service.c_str(),
           banner.c_str());
}

void PortScanner::run() {
    printf("Scanning %s (%s)\n", domainName.c_str(), endpoint.address().to_string().c_str());
    print_row("PORT", {"STATE", ""}, "SERVICE", "BANNER");
    io.run();
    printf("\nResult:\n");
    printf("  Open ports: %d\n", open_ports.count);
    printf("  Closed ports: %d\n", closed_ports.count);
    printf("  Filtered ports: %d\n", filtered_ports.count);
}

void PortScanner::scan() {
    if (q.empty() || cnt >= max_connections)
        return;

    auto probe = std::make_shared<Probe>(io);
    boost::system::error_code open_error;
    probe->socket.open(endpoint.protocol(), open_error);
    if (open_error) {
        if (cnt == 0) {
            throw std::runtime_error("cannot open a socket: " + open_error.message());
        }
        max_connections = cnt;
        fprintf(stderr, "%s: concurrency reduced to %d\n", open_error.message().c_str(),
                max_connections);
        return;
    }

    probe->port = q.front();
    q.pop();
    ++cnt;

    probe->timer.expires_after(std::chrono::seconds(expiry_time));
    probe->timer.async_wait(
        boost::asio::bind_executor(strand, [probe](const boost::system::error_code& ec) {
            if (!ec) {
                boost::system::error_code ignored;
                probe->socket.close(ignored);
            }
        }));

    probe->socket.async_connect(
        tcp::endpoint(endpoint.address(), probe->port),
        boost::asio::bind_executor(strand, [this, probe](const boost::system::error_code& ec) {
            if (ec == boost::asio::error::connection_refused ||
                connected_to_itself(probe->socket)) {
                finish(*probe, closed_ports);
            } else if (!ec || ec == boost::asio::error::connection_reset ||
                       ec == boost::asio::error::broken_pipe) {
                grab_banner(probe);
            } else if (ec == boost::asio::error::operation_aborted) {
                finish(*probe, filtered_ports);
            } else {
                finish(*probe, filtered_ports, ec.message());
            }
        }));
}

void PortScanner::grab_banner(const std::shared_ptr<Probe>& probe) {
    probe->socket.async_read_some(
        boost::asio::buffer(probe->banner),
        boost::asio::bind_executor(
            strand, [this, probe](const boost::system::error_code&, std::size_t size) {
                finish(*probe, open_ports, printable({probe->banner.data(), size}));
            }));
}

void PortScanner::finish(Probe& probe, State& state, const std::string& detail) {
    boost::system::error_code ignored;
    probe.timer.cancel();
    probe.socket.close(ignored);

    const auto service = basicPorts.find(probe.port);
    print_row(std::to_string(probe.port), state,
              service == basicPorts.end() ? NO_VALUE : service->second,
              detail.empty() ? NO_VALUE : detail);
    ++state.count;
    --cnt;
    scan();
}
