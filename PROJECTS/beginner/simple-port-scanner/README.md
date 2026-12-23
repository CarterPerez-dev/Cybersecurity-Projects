```ruby
██████╗  ██████╗ ██████╗ ████████╗    ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗
██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝    ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
██████╔╝██║   ██║██████╔╝   ██║       ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
██╔═══╝ ██║   ██║██╔══██╗   ██║       ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
██║     ╚██████╔╝██║  ██║   ██║       ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝       ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%237-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/simple-port-scanner)
[![C++20](https://img.shields.io/badge/C++-20-00599C?style=flat&logo=cplusplus)](https://isocpp.org)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![CMake](https://img.shields.io/badge/CMake-3.16+-064F8C?style=flat&logo=cmake)](https://cmake.org)

> Asynchronous TCP port scanner built with C++ and Boost.Asio for high-concurrency network reconnaissance.

*This is a quick overview — security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*
> *Developed by [@deniskhud](https://github.com/deniskhud)*

## What It Does

- Asynchronous TCP port scanning using Boost.Asio for high concurrency
- Configurable port selection: single ports, ranges, lists such as `22,80,8000-8100`, or all 65535
- Adjustable concurrency level to control scan speed and network load
- Connection timeout configuration to handle filtered ports gracefully
- Banner grabbing, with control characters escaped so a scanned host cannot rewrite the report
- Clean terminal output showing open, closed, and filtered port states

## Quick Start

```bash
mkdir build && cd build
cmake ..
make
./simplePortScanner -i 192.168.1.1 -p 1-1024
```

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Building

**Requirements:** C++20 compiler, Boost library, CMake >= 3.16

`just build` compiles an optimized scanner into `build/`. `just test` builds it and runs the test suite, which needs Linux.

## Usage

```bash
./simplePortScanner -i 10.0.0.1 -p 22,80,443 -t 200
./simplePortScanner -i 172.16.0.5 -p 1-65535 -e 1
```

| Option | Meaning | Default |
|--------|---------|---------|
| `-i` | Domain name or IP address to scan. The `-i` itself is optional. | `127.0.0.1` |
| `-p` | Ports to scan: `80`, `1-1024`, or `22,80,8000-8100` | `1-1024` |
| `-t` | How many connections may be open at the same time | `100` |
| `-e` | Seconds to spend on one port before giving up on it, from 1 to 255 | `2` |

Scan only systems you own or have explicit permission to test.

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | Security theory and real-world breaches |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | System design and data flow |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas and exercises |


## License

AGPL 3.0
