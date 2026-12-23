```ruby
██████╗  ██████╗ ██╗  ██╗████████╗ ██████╗  ██████╗ ██╗
██╔══██╗██╔════╝ ██║  ██║╚══██╔══╝██╔═══██╗██╔═══██╗██║
██████╔╝██║  ███╗███████║   ██║   ██║   ██║██║   ██║██║
██╔══██╗██║   ██║╚════██║   ██║   ██║   ██║██║   ██║██║
██████╔╝╚██████╔╝     ██║   ██║   ╚██████╔╝╚██████╔╝███████╗
╚═════╝  ╚═════╝      ╚═╝   ╚═╝    ╚═════╝  ╚═════╝ ╚══════╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2313-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/base64-tool)
[![Python](https://img.shields.io/badge/Python-3.14+-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![PyPI](https://img.shields.io/pypi/v/b64tool?color=3775A9&logo=pypi&logoColor=white)](https://pypi.org/project/b64tool/)

> Multi-format encoding/decoding CLI with recursive layer detection for security analysis.

*This is a quick overview — security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

**[Screenshots & demo →](DEMO.md)**

## What It Does

- Encode and decode Base64, Base64URL, Base32, Hex, and URL formats
- Auto-detect encoding format with confidence scoring
- Peel command recursively strips multi-layered encoding (WAF bypass analysis)
- Chain multiple encoding steps to test obfuscation patterns
- Pipeline-friendly output for integration into security workflows

## Quick Start

```bash
uv tool install b64tool
b64tool encode "Hello World"
```

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Commands

| Command | Description |
|---------|-------------|
| `b64tool encode` | Encode text into Base64, Base64URL, Base32, Hex, or URL format |
| `b64tool decode` | Decode encoded text back to plaintext |
| `b64tool detect` | Auto-detect the encoding format with confidence scoring |
| `b64tool peel` | Recursively strip multi-layered encoding to reveal original data |
| `b64tool chain` | Chain multiple encoding steps together for obfuscation testing |

Data that starts with a dash would be read as an option. Put `--` in front of it:

```bash
b64tool decode -f base64url -- -_-_
```

### Piping

On a terminal the results are shown in panels and tables. When the output is piped or redirected, only the result is written to stdout, and everything else goes to stderr:

| Command | Written to stdout |
|---------|-------------------|
| `encode`, `chain` | The encoded text |
| `decode` | The decoded bytes, unchanged |
| `detect` | One line per format: name, tab, confidence |
| `peel` | The innermost data, unchanged, or the input if there was nothing to peel |

```bash
b64tool encode -i image.png | b64tool decode > copy.png
b64tool peel 5957786c636e516f4a33687a63796370 | grep alert
```

`decode`, `detect`, and `peel` first remove whitespace around their input, such as the line break at the end of a file. `encode` and `chain` keep it.

`peel` stops at text it can read, and after 20 layers unless you set another limit with `--max-depth`. If the text could still be encoded, such as a digest or a key, it names the format and leaves the decision to you. To go further, run `peel` on the output.

The exception is base64 or base32 text that ends in `=`, which is always decoded. A key with padding therefore comes out as raw bytes. The list of layers still shows the first 72 characters of its text. To get the text as the result, stop before the last layer with `--max-depth`.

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
