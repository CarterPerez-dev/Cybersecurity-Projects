```ruby
██████╗  ██████╗ ██╗  ██╗████████╗ ██████╗  ██████╗ ██╗
██╔══██╗██╔════╝ ██║  ██║╚══██╔══╝██╔═══██╗██╔═══██╗██║
██████╔╝███████╗ ███████║   ██║   ██║   ██║██║   ██║██║
██╔══██╗██╔═══██╗╚════██║   ██║   ██║   ██║██║   ██║██║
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

### Output

The result goes to stdout. On a terminal it is shown in a panel or a table, and characters that could deceive you, or that your terminal cannot show, appear as codes, such as `\x1b`. When the output is piped or redirected, you get the plain result:

| Command | Written to a pipe or a file |
|---------|-----------------------------|
| `encode`, `chain` | The encoded text |
| `decode` | The decoded bytes, unchanged |
| `detect` | One line per format: name, tab, confidence |
| `peel` | The innermost data, unchanged, or the input if there was nothing to peel |

Everything else goes to stderr: the layers that `peel` took off, the scores of `--verbose`, and errors. `chain` lists its steps there, too, but only if the result goes to a terminal.

```bash
b64tool encode -i image.png | b64tool decode > copy.png
b64tool peel 5957786c636e516f4a33687a63796370 | grep alert
```

### Input

`decode`, `detect`, and `peel` first remove whitespace around their input, such as the line break at the end of a file. `encode` and `chain` keep it.

`decode` ends with an error if the text is not valid in its format: if it has a character outside the alphabet, a length that no encoder produces, or only a part of the padding. Base64url and base32 may leave out the padding altogether. Hex may have spaces, colons, dots, or dashes between its bytes, but not inside a byte, so a MAC address like `0:1b:21:a:b:c` needs its leading zeros. Percent-encoding has no invalid text. A `%` without two hex digits after it is a percent sign and stays one.

### Where peel stops

`peel` takes off the first layer that it finds, whatever is under it. After that, it stops at text it can read, and after 20 layers unless you set another limit with `--max-depth`. If the text could still be encoded, such as a digest or a key, it names the format and leaves the decision to you. To go further, run `peel` on the output.

Two kinds of text are always decoded, even if only raw bytes are under them:

- Text with percent sequences, such as `%2F`
- Text of more than 128 characters, the length of a SHA-512 digest in hex. The colons of a fingerprint do not count. The lines of wrapped text count together, but a list of keys or digests, one per line, is left alone. If its lines are as long as those of wrapped text, `peel` recognizes it by its bytes, which look random in every line. If they differ in length, the shortest has to hold at least 16 bytes, as an MD5 digest does

A longer key, such as an RSA key, therefore comes out as raw bytes. The list of layers still shows the first 72 characters of its text. To get the text as the result, stop before the last layer with `--max-depth`.

Wrapped text can look exactly like such a list if its last line is as long as the others. `peel` then stops as well and names the format. There are two reasons for that:

- The data is encrypted or compressed, so its bytes look random too. This happens only if the text does not end in `=`
- The lines have a length that common tools do not use. They wrap hex after 60 or 76 digits, and the other formats after 60, 64, 70, 72, 76, or 80 characters. Hex dumps with 16 or 32 bytes per line, as `od -An -tx1` and `xxd -p -c 32` write them, belong here as well: their lines are as long as an MD5 or a SHA-256 digest

## Upgrading from 0.2

- `peel` leaves keys that end in `=` alone, like all others, and also hex of up to 128 digits with separators in it, such as a SHA-512 fingerprint with colons. To decode one, run `peel` on the output. A list of keys or digests is left alone even if an empty line follows it.
- `peel` also decodes wrapped text whose last line is full, unless it looks like a list of keys. Before, it did that only if the text ended in `=`. Now a `=` at the end is not enough if the lines have a length that common tools do not use, so a list of ECDSA signatures is left alone as well. Empty lines around or inside a layer no longer hide it.
- `detect` and `peel` no longer take names like `userName`, `toBase64`, or `objectType` for encoded data, nor words like `file` or `instance`. A few still pass, such as `blog` and `SHA-256`. Some short texts score 10 points less. In return, some short data without padding is missed that was found before:
  - In base64 and base64url, fewer than 12 unreadable bytes
  - In base64, three bytes that are not only letters, digits, and spaces, such as `a=1` or `là`
  - In base32 without a digit, five or six characters that are not a single word, and in base64url without `-` and `_` four or five, such as `39279`
  - In base64url, a few words with punctuation or accents, such as `abandonment's` or `acción`
- On a terminal, the result goes to stdout and not to stderr. If you redirect stderr, you still see it.
- `decode` rejects base64url and base32 with an incomplete padding, such as `Zg=`, and hex in which a separator splits a byte, such as `0:1b:21:a:b:c`.
- Panels, tables, and the list of layers show more characters as codes, because terminals do not agree on their width: accents, vowel signs, and other marks that are characters of their own, flags, and skin tones. Piped output is unchanged.
- Panels, tables, and the list of layers fit the terminal even if it is narrow, if `TERM` is `dumb`, or if `COLUMNS` is 0 or too large. The table of `detect` shows a long word in several lines and does not cut it.
- A command without input ends with exit code 2 even if stdin is closed.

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
