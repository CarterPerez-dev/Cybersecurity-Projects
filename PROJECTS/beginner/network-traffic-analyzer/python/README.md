```ruby
███╗   ██╗███████╗████████╗ █████╗ ███╗   ██╗ █████╗ ██╗
████╗  ██║██╔════╝╚══██╔══╝██╔══██╗████╗  ██║██╔══██╗██║
██╔██╗ ██║█████╗     ██║   ███████║██╔██╗ ██║███████║██║
██║╚██╗██║██╔══╝     ██║   ██╔══██║██║╚██╗██║██╔══██║██║
██║ ╚████║███████╗   ██║   ██║  ██║██║ ╚████║██║  ██║███████╗
╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2312-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/network-traffic-analyzer)
[![Python](https://img.shields.io/badge/Python-3.14+-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![PyPI](https://img.shields.io/pypi/v/netanal?color=3775A9&logo=pypi&logoColor=white)](https://pypi.org/project/netanal/)

> Network traffic capture and analysis CLI with protocol distribution, top talkers, and bandwidth visualization.

*This is a quick overview — security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- Capture live traffic on one interface until a packet count, a timeout, or Ctrl+C, all of it or only one protocol, port, or host
- Print every packet as it arrives with `--verbose`, and a report when the capture ends
- Protocol distribution with percentages, and the top talkers by traffic volume
- Bandwidth on average, and in the busiest and the quietest second
- The same analysis for pcap and pcapng files from tcpdump or Wireshark, packed with gzip or not, and a warning if the end of a file is missing
- JSON and CSV export, and charts as PNG files

## Quick Start

```bash
uv tool install netanal
sudo "$(command -v netanal)" capture -i eth0 -c 100
```

`sudo` searches its own `PATH`, which leaves out `~/.local/bin` where uv installs tools, so the command passes it the full path. Leave out `-c` to capture until you press Ctrl+C, which prints the results. Without `-i` the capture runs on the interface with the default route. Every other command runs without `sudo`.

With `--verbose` on a slow terminal, packets that were already captured can still be waiting for their turn when you press Ctrl+C. They are printed before the results. Press it again to skip them, and they count as dropped.

The summary of a capture includes the packets that were dropped because they arrived faster than they could be processed. If that number is not 0, narrow the traffic down with `--protocol https`, `--port`, or `--host`. `--filter` takes any other BPF expression, for example `--filter "tcp port 443 or tcp port 8443"`. macOS and Windows do not tell `netanal` what they dropped themselves. There the number is missing from the summary, unless `netanal` knows of a loss of its own.

`netanal analyze traffic.pcap --json` writes nothing but JSON to stdout, so its output can go straight into `jq`. A file that cannot be read, an unknown interface, or an invalid filter ends a command with one line on stderr and exit code 1. An option with a value it does not accept, such as `-c 0`, ends it with exit code 2.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands. They run in bash, so on Windows use them in Git Bash or WSL.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Commands

| Command | Description |
|---------|-------------|
| `netanal capture` | Capture live packets and report protocols, top talkers, and bandwidth at the end |
| `netanal analyze FILE` | Report protocols and top talkers of a pcap file, or everything as JSON with `--json` |
| `netanal stats FILE` | Choose the tables with `--protocols`, `--endpoints`, and `--bandwidth` |
| `netanal export FILE -o OUT` | Write statistics and packets to a JSON file, or packets to a CSV file with `-f csv` |
| `netanal chart FILE` | Draw protocols, top talkers, and bandwidth over time as PNG files, all of them into the directory after `-d`, or one with `--type protocols -o OUT` |
| `netanal interfaces` | List the network interfaces |

`FILE` is a pcap or pcapng file, or `/dev/stdin` for the output of another program. `netanal` reads such files but does not write them. If one is cut off or damaged, you get a warning and the results for the packets before that point. Wireshark saves its captures in this format, and so does `sudo tcpdump -i eth0 -c 1000 -w traffic.pcap`. `netanal COMMAND --help` lists all options.

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/network-traffic-analyzer/python/learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/network-traffic-analyzer/python/learn/01-CONCEPTS.md) | Security theory and real-world breaches |
| [02 - Architecture](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/network-traffic-analyzer/python/learn/02-ARCHITECTURE.md) | System design and data flow |
| [03 - Implementation](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/network-traffic-analyzer/python/learn/03-IMPLEMENTATION.md) | Code walkthrough |
| [04 - Challenges](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/network-traffic-analyzer/python/learn/04-CHALLENGES.md) | Extension ideas and exercises |


## License

AGPL 3.0
