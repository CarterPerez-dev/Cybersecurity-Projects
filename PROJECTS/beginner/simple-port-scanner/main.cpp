/*
main.cpp

Command line entry point of simplePortScanner

Parses the options with boost::program_options, hands them to a
PortScanner and runs one scan. The target may be given with or without
its -i flag. Any exception, from a mistyped option to a host that does
not resolve, ends as one line on stderr and exit status 1. So does a
report that could not be written, for example because the disk is full.

Connects to:
  PortScanner.hpp - PortScanner, which checks the values and scans
  test_port_scanner.cpp - runs the built program and tries the examples in --help
*/

#include "src/PortScanner.hpp"
#include <boost/program_options.hpp>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <system_error>
namespace po = boost::program_options;

int main(int argc, char* argv[]) {
    try {
        po::options_description desc("Allowed options");
        desc.add_options()("help,h", "produce help message")(
            "dname,i", po::value<std::string>()->default_value("127.0.0.1"),
            "domain name or IP address to scan (-i may be left out)")(
            "ports,p", po::value<std::string>()->default_value("1-1024"),
            "ports to scan, such as 80 or 1-1024 or 22,80,8000-8100")(
            "threads,t", po::value<int>()->default_value(100), "max concurrent connections")(
            "expiry_time,e", po::value<int>()->default_value(2)->value_name("sec"),
            "timeout in seconds");

        po::positional_options_description target;
        target.add("dname", 1);

        po::variables_map vm;
        po::store(po::command_line_parser(argc, argv).options(desc).positional(target).run(), vm);
        po::notify(vm);

        if (vm.count("help")) {
            std::cout << desc << "\n";
            std::cout << "Examples:\n"
                      << "  Scan common ports on localhost:\n"
                      << "    ./simplePortScanner -i 127.0.0.1 -p 1-1024\n\n"
                      << "  Full TCP port scan:\n"
                      << "    ./simplePortScanner -i 192.168.1.1 -p 1-65535 -t 200\n\n"
                      << "  Scan with custom timeout:\n"
                      << "    ./simplePortScanner -i example.com -p 80-443 -e 5\n\n"
                      << "  Postscriptum:\n"
                      << "  Scan only systems you own or have explicit permission to test.\n";
        } else {
            PortScanner scanner;
            scanner.set_options(vm["dname"].as<std::string>(), vm["ports"].as<std::string>(),
                                vm["threads"].as<int>(), vm["expiry_time"].as<int>());
            scanner.start();
            scanner.run();
        }

        const int reason = std::fflush(stdout) == 0 ? EIO : errno;
        if (std::ferror(stdout) != 0) {
            throw std::system_error(reason, std::generic_category(), "cannot write the output");
        }
    } catch (const std::exception& e) {
        std::cerr << "simplePortScanner: " << e.what() << "\n";
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
