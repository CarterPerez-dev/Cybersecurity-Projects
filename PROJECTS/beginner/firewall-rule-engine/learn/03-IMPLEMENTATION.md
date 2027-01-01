<!-- © AngelaMos | 2026 | 03-IMPLEMENTATION.md -->

# Code Walkthrough

This document walks through the actual source code file by file. Every function reference includes its location so you can open it and read alongside. The goal is to make the implementation legible, not to repeat the code verbatim. Open the files in your editor as you read.

---

## V Language Patterns Used

Quick reference of V patterns you will see throughout the codebase. If you already know Go or C, most of this will feel familiar. The main things that might surprise you are option types and flag enums.

**Module system.** Every file starts with `module name`. Imports use selective syntax: `import src.models { Rule, Ruleset, Finding }` pulls specific types into scope without requiring the `models.` prefix at every call site. The directory name is the module name. All files in a directory share the same module scope, which is how test files access private functions.

**Option types.** `?Type` means the value might be `none`. Two ways to unwrap:

- `if val := optional { ... }` where the `:=` inside `if` binds the unwrapped value only if it is not `none`
- `val := opt or { default }` for providing a fallback

The parser uses option types heavily for fields like `source ?NetworkAddr` and `in_iface ?string` in the `MatchCriteria` struct in `models.v`. A firewall rule might or might not specify a source address, and "not specified" is semantically different from any address value. The option type makes this distinction impossible to forget.

**Result types.** `!Type` means the function might return an error. Same unwrap patterns as option types. The `!` propagation operator lets callers bubble errors upward without writing error-handling boilerplate: `parse_port_spec(trimmed)!` in the `parse_port_list` function returns the error to the caller if parsing fails. Most parse functions return `!` because input can always be malformed.

**Flag enums.** The `@[flag]` attribute on an enum declaration makes it a bitfield instead of a single-value enum. Each variant occupies one bit position. The `ConnState` enum in `models.v` uses this so a single variable can hold any combination of connection states. The operations: `.has()` tests one flag, `.set()` turns one on, `.all()` checks if all flags in one value are present in another, `.is_empty()` checks if no flags are set, `.zero()` creates a value with no flags set. V 0.5.3 compiles `.zero()` only inside the module that declares the enum, so `models.v` wraps it in `no_conn_states()` for everyone else.

**String interpolation.** `'text ${expression} more text'` with `${}` for any expression. V calls the `.str()` method automatically when you interpolate a type that has one, which is why every enum in models.v defines a `str()` method.

**Array methods.** `.map()`, `.filter()`, `.any()`, `.all()`, `.contains()` work like you would expect from functional languages. The implicit `it` variable refers to the current element. For example, in the `find_mergeable_ports` function in `optimizer.v`, `members.map(indices[it])` turns positions within a chain into indices of the whole ruleset.

**`in` operator.** Checks membership in arrays: `port !in ports` in the `find_mergeable_ports` function in `optimizer.v`. Also works on maps: `name in taken` in the `check_iptables_chain` function in `export.v`.

**`mut` for mutability.** Variables and parameters are immutable by default. Declare `mut i := 0` to allow mutation. Function parameters that the function modifies must also be declared `mut` in the signature, like the `parse_nft_table` function in `nftables.v` which takes `mut ruleset Ruleset`.

---

## CLI Entry Point (main.v)

`src/main.v`

The entry point is a subcommand dispatcher. The `main` function checks `os.args.len`, extracts the subcommand from `os.args[1]`, and dispatches via a `match` statement to one of: `cmd_load`, `cmd_analyze`, `cmd_optimize`, `cmd_harden`, `cmd_export`, `cmd_diff`, `cmd_version`, `cmd_help`. Unknown commands print an error and exit with `config.exit_usage_error`.

Each command function follows the same pattern: validate arguments, call `load_ruleset` to parse the input file, then call the appropriate module functions and display the results.

**`require_args`**: Compares the number of arguments with what the command takes. A missing argument ends the program with the usage line, and so does one too many. Ignoring the extra ones would hide mistakes: `fwrule analyze *.rules` would check the first file only and still exit with 0.

**`load_ruleset`**: The bridge between the CLI and the rest of the system. It reads the input and parses it, and it ends the program if one of the two fails:

```v
fn load_ruleset(path string) models.Ruleset {
	content := read_input(path) or {
		eprintln('cannot read ${path}: ${err.msg()}')
		exit(config.exit_file_error)
	}
	return parse_ruleset(content) or {
		eprintln('cannot parse ${path}: ${err.msg()}')
		exit(config.exit_parse_error)
	}
}
```

Both steps only return an error, and this function decides what it means. That way every command reports a missing file with the same message and the same exit code. A line the parser can skip is not a failure. It ends up in `Ruleset.warnings`, and the commands print those to stderr through `display.print_warnings`.

**`read_input` and `read_to_end`**: Read a file, or standard input when the path is `-`. The loop in `read_to_end` looks like something the standard library already does, but `os.read_file` asks for the size of a file before it reads it. A pipe has no size, so `iptables-save | fwrule analyze -` and `fwrule analyze <(iptables-save)` would fail. `io.read_all` can read a pipe, but it takes a read error for the end of the file. A ruleset that is cut off in the middle would then be analyzed as if it were complete.

**`parse_ruleset`**: Calls `parser.detect_format` to auto-detect iptables vs nftables and dispatches to the correct parser. It takes the text and not a path, so the tests in `roundtrip_test.v` can call it with a ruleset written in the test.

**`cmd_harden`**: The most complex command because it accepts flags. It uses V's `flag` module to parse `--services` (comma-separated service names, defaults to `config.default_services`), `--iface` (network interface, defaults to `config.default_iface`), and `--format` (iptables or nftables). `fp.finalize` returns whatever belongs to no flag, and `require_args` turns that into an error. In `harden -s http ssh` the leftover is `ssh`, and a ruleset without it would lock you out. After parsing flags, the command converts the service string to lower case, splits it on commas, trims whitespace, and calls `generator.generate_hardened`. If one of the services is unknown, that call returns an error and the command exits with `config.exit_usage_error`. Otherwise it prints the result without a banner. `iptables-restore` and `nft` would stop at the first decorative line of a saved file.

**`cmd_export`**: Loads the ruleset and calls `generator.export_ruleset`. That call returns an error when a rule has no equivalent in the target format, and the command then prints the affected lines to stderr and exits with `config.exit_analysis_error` instead of writing a ruleset that does something else. Remarks from `generator.export_notes` also go to stderr, so `fwrule export rules.txt > new.rules` still shows them.

**`cmd_analyze`**: Loads the ruleset, prints a summary, then runs both conflict detection (`analyzer.analyze_conflicts`) and optimization suggestions (`analyzer.suggest_optimizations`). The results are printed as two separate sections with their own headers. If one of the conflicts is CRITICAL, the command exits with `config.exit_analysis_error`, so `fwrule analyze new.rules || exit 1` works in a deployment script. Warnings do not change the exit code, because some of them describe a choice and not a mistake.

**`cmd_diff`**: Loads two rulesets from two different files and passes both to `display.print_diff`. Because `parse_ruleset` auto-detects format, you can diff an iptables file against an nftables file. `compare_rulesets` in `display.v` does the comparison, and `Rule.str()` gives it one line of text per rule that looks the same for both formats.

---

## Config Module (config.v)

`src/config/config.v`

This file is nothing but `pub const` declarations. No functions, no logic, no state. Everything the rest of the codebase needs as a fixed value lives here. The point is that no other file contains a magic number or string literal that could drift out of sync.

**Exit codes**: `exit_success = 0`, `exit_parse_error = 1`, `exit_file_error = 2`, `exit_analysis_error = 3`, `exit_usage_error = 64`. The usage error code is 64 following the BSD `sysexits.h` convention, which reserves codes 64-78 for program-specific errors. The CLI entry point in `main.v` uses these for every `exit()` call: 1 if the input is not a ruleset, 2 if it cannot be read, 3 if `analyze` finds a CRITICAL conflict or `export` refuses a rule, and 64 for a wrong command, option, or service name and for a missing or superfluous argument.

**Well-known ports**: Named constants such as `port_ssh = 22` and `port_mysql = 3306`. Three lists say which of them the optimizer looks for: `sensitive_ports` (SSH and three databases) should not be open to everybody, `brute_force_ports` (SSH) need a rate limit, and `high_traffic_ports` (HTTP, HTTPS, DNS) belong near the top of a chain. To check for another exposed service, add its port to a list.

**CIDR and network ranges**: `cidr_max_v4 = 32` and `cidr_max_v6 = 128`, `private_ranges` listing RFC 1918 space (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and loopback addresses for v4 and v6. `loopback_iface` is `lo`, the interface whose traffic never leaves the host. The `generate_iptables_hardened` function in `generator.v` iterates `private_ranges` to build anti-spoofing rules that drop packets claiming to originate from private addresses when arriving on the public interface.

**Rate limits**: `ssh_rate_limit = '3/minute'`, `ssh_rate_burst = 5`, `icmp_rate_limit = '1/second'`, `icmp_rate_burst = 5`. These feed directly into the hardened template generation. SSH rate limiting makes brute-force attacks impractical: each source address gets 3 new connections per minute with a burst allowance of 5. `ssh_limit_expiry = 120` is how many seconds an address is remembered. An empty bucket needs 100 seconds to fill up again, and an address that is forgotten earlier would get a full burst back too soon. ICMP rate limiting prevents ping flood attacks while still allowing legitimate echo requests.

**Netfilter facts**: `builtin_chains` lists the built-in chains of each iptables table. `table_priorities` and `nat_priorities` hold the priority the kernel gives each of them, for example `-150` for mangle and `100` for `POSTROUTING` in the nat table. iptables never shows these numbers, but nftables wants them written down. It also accepts names for them, which `nft_priorities` translates back, so `priority filter` and `priority 0` compare as equal. In a `bridge` table the names stand for other numbers, so there is a second map for it. `ipv4_statements` and `ipv6_statements` list how the nftables statements start that only apply to one IP version.

**Vocabulary maps**: iptables and nftables have different words for the same thing. `icmp_type_names` turns the `8` that `iptables-save` prints into `echo-request`, which both tools read. `reject_reasons` pairs `icmp type host-prohibited` with `icmp-host-prohibited`. `icmpx_answers` says what `reject with icmpx` sends to an IPv4 packet and what to an IPv6 packet, because iptables has no word for both. `log_levels` is ordered so that the index is the syslog number iptables uses. `service_names` lists the names a rule file can use for a port. They are the names from `/etc/services` (`postgresql`, `domain`), which is where both tools look them up.

**Display constants**: Column widths for the rule table (`col_num = 5`, `col_chain = 18`, etc.), Unicode symbols for the terminal output (`sym_check`, `sym_cross`, `sym_warn`, `sym_arrow`, `sym_bullet`), and the name of the environment variable that turns colors off (`no_color_variable`). The display module uses the widths to build fixed-width columns without depending on terminal width detection.

**Service map**: `service_ports` maps service names to port numbers. This is a `map[string]int` literal. When you run `fwrule harden -s ssh,http,https`, the generator looks up each name in this map via `config.service_ports[svc]`. A name that is not in the map is an error, and the message lists the names that are. `fwrule help` prints the same list, so a new entry in the map shows up in both. The map covers ssh, dns, http, https, smtp, ntp, ftp, mysql, pg (PostgreSQL), and redis. These are the tool's own short names, so rule files are read with `service_names` instead.

---

## Models Module (models.v)

`src/models/models.v`

This file defines every type the rest of the codebase operates on, plus the CIDR math functions that the analyzer depends on. It is the shared vocabulary between all modules.

### Enums

Seven enums: `Protocol`, `IpVersion`, `Action`, `Table`, `ChainType`, `RuleSource`, `Severity`. Each has a `.str()` method returning the canonical string form. All use `as u8` backing type to keep memory small.

`Protocol`: tcp, udp, icmp, icmpv6, all, sctp, gre. The `all` variant matches any protocol and is the default when a rule does not specify one.

`IpVersion`: any, ipv4, ipv6. Only rules in a table for both versions, such as `table inet`, need more than `any`.

`Action`: Covers the built-in iptables targets. The `return_action` variant is named that way because `return` is a V keyword. The `.str()` method maps it to `"RETURN"`. `jump` stands for every target that is not built in, either a user-defined chain or an extension such as `TCPMSS`, and `Rule.target` holds its name. `no_verdict` is a rule without any target. It is also the default of `Rule.action`, so a rule can only become an ACCEPT if something in the file says so.

`Table`: filter, nat, mangle, raw, security. Most rulesets only use filter. The complex testdata files use filter and nat together.

`ChainType`: input, output, forward, prerouting, postrouting, custom. The `custom` variant is the catch-all for user-defined chains.

### ConnState as a Flag Enum

```v
@[flag]
pub enum ConnState {
    new_conn
    established
    related
    invalid
    untracked
}
```

Five variants. Because it is a flag enum, each variant is a single bit. `new_conn` is bit 0, `established` is bit 1, `related` is bit 2, and so on. A single `ConnState` value can hold any combination. When the parser reads `ESTABLISHED,RELATED`, it calls `.set(.established)` and `.set(.related)`, producing a value where bits 1 and 2 are set: `0b0110`.

Why bitfields instead of an array? Because the analyzer needs to compare state sets efficiently. "Does the outer rule's state set contain all the inner rule's states?" is a single `outer.states.all(inner.states)` call, which is a bitwise AND under the hood. An array comparison would need nested loops.

### NetworkAddr

Three fields: `address` (string), `cidr` (int, defaults to 32), `negated` (bool). A plain IP like `192.168.1.1` gets `cidr = 32` (a single host). A CIDR like `10.0.0.0/8` gets `cidr = 8`. Negated addresses from `! -s 10.0.0.0/8` get `negated = true`. The `host_prefix` function returns 128 for an IPv6 address, which is what the parser uses for `2001:db8::1`, and `str` leaves the prefix out when it only repeats that default. `is_any` is true for `0.0.0.0/0` and `::/0`. The parser asks it and does not store such an address.

### ip_to_u32

The `ip_to_u32` function in `models.v` converts a dotted-quad IP string to a 32-bit unsigned integer for bit-level CIDR math. It splits on `.`, validates that there are exactly four octets, then processes each one. Each octet is validated character-by-character to ensure only ASCII digits are present:

```v
for ch in trimmed.bytes() {
	if ch < `0` || ch > `9` {
		return error('invalid octet in address: ${ip}')
	}
}
val := trimmed.int()
if val < 0 || val > 255 {
	return error('invalid octet in address: ${ip}')
}
result = (result << 8) | u32(val)
```

The per-character validation rejects anything that is not a digit before calling `.int()` for the conversion, and a range check catches values outside 0-255. The shift-and-OR accumulates the four octets into a single 32-bit value.

Walk through `192.168.1.1`:

| Iteration | Octet | result before shift | << 8     | \| octet     | result     |
|-----------|-------|-------------------|----------|-------------|------------|
| 1         | 192   | 0                 | 0        | 192         | 192        |
| 2         | 168   | 192               | 49152    | 49320       | 49320      |
| 3         | 1     | 49320             | 12625920 | 12625921    | 12625921   |
| 4         | 1     | 12625921          | 3232235776| 3232235777 | 3232235777 |

The final value `3232235777` equals `0xC0A80101`, which is `192*2^24 + 168*2^16 + 1*2^8 + 1`. This packs four bytes into one integer, which is the standard representation for IPv4 addresses in networking code.

### cidr_contains

The `cidr_contains` function in `models.v` determines if the `inner` network falls within the `outer` network. Three checks:

First: if `outer.cidr > inner.cidr`, return false immediately. A /24 cannot contain a /8. The outer network must be equal width or broader.

Second: if `outer.cidr == 0`, return true immediately. A /0 network covers the entire IPv4 address space, so any inner network is contained:

```v
if outer.cidr == 0 {
	return true
}
```

Third: compute `shift = 32 - outer.cidr` and compare `(outer_ip >> shift) == (inner_ip >> shift)`. This right-shifts both IPs to discard the host bits, keeping only the network prefix. If the prefixes match, inner is inside outer.

Concrete examples:

Does `10.0.0.0/8` contain `10.1.2.3/32`? outer.cidr (8) <= inner.cidr (32), passes the first check. Shift = 24. `ip_to_u32("10.0.0.0") >> 24 = 10`. `ip_to_u32("10.1.2.3") >> 24 = 10`. Network prefixes match. Yes.

Does `10.0.0.0/8` contain `172.16.0.0/12`? outer.cidr (8) <= inner.cidr (12), passes. Shift = 24. `ip_to_u32("10.0.0.0") >> 24 = 10`. `ip_to_u32("172.16.0.0") >> 24 = 172`. Prefixes differ. No.

Does `192.168.1.0/24` contain `192.168.0.0/16`? outer.cidr (24) > inner.cidr (16). Fails the first check immediately. No. A /24 is narrower than a /16.

Does `192.168.0.0/16` contain `192.168.1.0/24`? outer.cidr (16) <= inner.cidr (24), passes. Shift = 32 - 16 = 16. `ip_to_u32("192.168.0.0") >> 16 = 49320`. `ip_to_u32("192.168.1.0") >> 16 = 49320`. Equal. Yes. The entire 192.168.1.0/24 block sits inside the 192.168.0.0/16 block.

Does `0.0.0.0/0` contain `192.168.1.0/24`? outer.cidr (0) <= inner.cidr (24), passes the first check. The early `outer.cidr == 0` check returns true without any bit math. Yes.

This function is called by the `addr_relation` helper in `conflict.v` whenever it needs to determine whether one address range covers another. The shadowed-rules example from the overview (10.0.0.0/8 shadows 10.0.0.0/24) works because `cidr_contains` correctly identifies the /8 as containing the /24.

### PortSpec

Start port, optional end port (defaults to -1 meaning single port), and negated flag. The `effective_end` method normalizes single ports by returning `start` when `end < 0`. This means all port comparison code can treat every `PortSpec` as a range without special-casing singles. The `port_range_contains` function then just checks `outer.start <= inner.start && outer.effective_end() >= inner.effective_end()`.

### MatchCriteria

The struct that holds everything a rule can match on: IP version (defaults to `.any`), protocol (defaults to `.all`), source and destination (both `?NetworkAddr`), src/dst port lists, in/out interface (both `?string`, each with a negated flag), connection states, ICMP types, rate limit, limit burst, and comment. The option types for address and interface fields are not just a convenience. They encode the semantic difference between "this rule does not filter on source address" and "this rule filters on a specific source address". The conflict detector relies on this distinction: a `none` source means "matches all sources", which is a superset of any specific source.

The last field, `unsupported`, holds the text of every condition that none of the others can express. A rule with an entry there matches less traffic than its fields suggest, and every function that reads `MatchCriteria` has to respect that. The fields are `pub mut:` so the parsers can fill the struct one condition at a time.

The `is_v6` method tells whether a rule can only match IPv6 packets. The exporter leaves such rules out of an iptables file.

The `other_conditions` method returns every condition without a column of its own as a list of short texts, for example `in eth0`, `state NEW`, or `limit 3/minute burst 5`. `fwrule load` prints them at the end of a row, and `Rule.str` includes them, so a field that is added there shows up in `load` and in `diff` at once.

### Rule

Wraps `MatchCriteria` with metadata: table, chain name, chain type, action, target, target arguments, line number from the source file, raw text, and source format. The `line_number` field preserves the original file position for error reporting. The `raw_text` field stores the unparsed line, and an export to the same format writes it back unchanged.

The `str` method produces a tab-separated canonical form: protocol, source, destination, ports, the verdict with its target and arguments, and then the other conditions. Two rules with the same text do the same thing, so `compare_rulesets` compares these texts and `find_mergeable_ports` groups by them. A comment is not part of it, because it changes nothing. `merge_ports` sorts the ports and joins ranges that touch, which makes `443,80` and `80,443` equal.

Small methods answer questions that several modules ask. `is_terminal` is false for LOG, for a plain jump, and for a rule without a verdict, because a packet continues after all of them. It is true for a goto, which does not come back. `logs` is true for a LOG rule and for an nftables rule that logs and then decides, like `log prefix "DROPPED: " drop`.

Three more methods return changed copies of a rule. `single_actions` splits a rule that logs and decides into a LOG rule and a verdict rule. `iptables_rules` returns every rule iptables needs for one nftables rule. The exporter writes them, and the diff compares them with the rules of an iptables file. `in_family` says what a rule means for one address family. It removes the IP version if a table of that family only sees packets of that version anyway, and it replaces `icmpx` with the ICMP or ICMPv6 answer the packet gets.

`iptables_rules` deals with three limits of iptables. A rule has one target, which `single_actions` takes care of. `--icmp-type` takes one type, so a set of types becomes one rule per type. `multiport` takes 15 ports, where a range counts as two, so `multiport_chunks` cuts a longer list into pieces. It joins neighboring ports into ranges before it cuts, and a set of 20 ports in a row ends up as `--dport 1:20`. Two cases have no solution and are errors. A rate limit would count for each part separately, and "none of these 20 ports" cannot be written as two rules.

### Chain and chain_key

A `Chain` records where a chain hangs in the kernel: address family, table, hook, type, and priority. The nftables parser reads those from the file. For iptables, `iptables_chain` looks them up in `config.builtin_chains` and the priority maps, and returns a chain without a hook when the name is not built in.

`chain_key` joins family, table, and chain name into one string and leaves out what is usual: `inet` or no family, and the table `filter`. The filter chain is `INPUT`, the nat chain is `nat INPUT`. This string is the key of `Ruleset.policies` and of the map `rules_by_chain` returns, and it is also the name the tool prints. A rule builds two of them: `chain_key` for the chain it is in, and `target_key` for the chain it jumps to.

`iptables_table` and `iptables_name` answer where an nftables chain would live in iptables. nftables lets you name a table anything, iptables has five fixed ones. A chain of type `nat` goes into the `nat` table and a chain of type `route` into `mangle`, whatever their nftables table is called. Any other chain goes into the table of the same name if there is one, and into `filter` if not. The exception is a chain of type `filter` in a table called `nat`, which goes into `filter` as well. The nat table of iptables only sees the first packet of a connection, so a DROP policy there would let every answer through. The name of a chain with a hook follows from the hook. Both the exporter and the diff use these two methods, so they always agree on which chains belong together.

### Ruleset

A list of rules, the declared chains, a map of chain key to default policy, and the source format. The `pub mut:` visibility makes the fields mutable from outside the module, which the parsers need when building the ruleset incrementally. The `rules_by_chain` method groups rule indices by chain key into `map[string][]int`. Both the analyzer and generator call this to iterate per-chain instead of scanning the flat list repeatedly. The `all_chains` method returns the declared chains and adds any chain that only appears in a rule, so a file without `:INPUT` headers works too.

---

## Parsing: Common Functions (common.v)

`src/parser/common.v`

Shared parsing functions used by both the iptables and nftables parsers. They have one rule in common: text they cannot read is an error. A default would be a guess. `'mysql'.int()` in V returns `0`, so without that rule `--dport mysql` would quietly become port 0.

**`store_condition`**: The place where both formats meet. A parser hands it a `Condition` with the field, the values, and whether they are negated. It writes the value into `MatchCriteria` and returns true, or returns false and leaves the struct alone. It says false in three cases: the value cannot be read, the field cannot hold it (two source addresses, a negated protocol), or the field already has a value. The caller then keeps the original text. An address also sets `ip_version`. For `0.0.0.0/0` and `::/0` that is everything it sets, because such an address matches every packet of its version.

**`parse_network_addr`**: Handles four address formats: plain IP (`192.168.1.1` defaults to /32 CIDR, `2001:db8::1` to /128), CIDR notation (`10.0.0.0/8`), a dotted netmask (`10.0.0.0/255.0.0.0`), and negated (`!172.16.0.0/12`). The negation prefix is stripped first, then the address is split on `/` if present. An IPv4 address has to pass `ip_to_u32`, and the prefix length cannot be longer than the address.

**`parse_prefix_length`**: Turns a netmask into a prefix length by counting. Inverted, `255.255.255.0` becomes `0.0.0.255`: 24 zeros, then only ones. The number of leading zeros is the prefix length. A mask such as `255.0.0.255` has a hole and stands for no prefix, so it is an error. `host_bits & (host_bits + 1)` finds the hole. Adding one to an unbroken block of ones flips all of them to zero, so the two numbers have no bit in common. With a hole, the ones above it stay where they are.

**`parse_port_spec`**: Same pattern as addresses: strip `!` for negation, then look for a range. iptables separates a range with a colon (`1024:65535`), nftables with a dash (`1024-65535`), and iptables also allows one side to be missing (`1024:`). Single ports get `end = -1`. Each bound can be a number or a name from `config.service_names`. A name such as `http-alt` contains a dash itself, so the function looks for the whole text in that map before it tries to split it. Validates all ports are within 0-65535 and that a range is not reversed.

**`parse_port_list`**: Splits a comma-separated string and calls `parse_port_spec` on each piece. An empty list is an error, because an empty `dst_ports` means "every port".

**`parse_protocol`**: Maps string names and IANA protocol numbers to `Protocol` variants. Accepts `'tcp'`, `'TCP'`, and `'6'` as equivalent. The number mappings (6 for TCP, 17 for UDP, 1 for ICMP, 58 for ICMPv6, 132 for SCTP, 47 for GRE) match IANA assignments, which is what kernel-level tools sometimes emit instead of names.

**`parse_action`**: Maps action strings to `Action` variants. Case insensitive via `.to_upper()`. The target `NFQUEUE` of iptables and the verdict `queue` of nftables are the same action.

**`parse_chain_type`**: Maps chain name strings to `ChainType` variants. Anything not recognized (INPUT, OUTPUT, FORWARD, PREROUTING, POSTROUTING) becomes `.custom`.

**`parse_conn_states`**: Splits a comma-separated state string and sets flags on a `ConnState` bitfield. Starts with `no_conn_states()` (all bits clear) and calls `.set()` for each recognized name. An unknown name is an error. `--ctstate DNAT` with the unknown name ignored would leave an empty state set, which matches every connection.

**`parse_icmp_types`**: Stores each ICMP type under a name both tools know. `iptables-save` prints `--icmp-type 8`, nftables prints `echo-request`, and both end up as `echo-request`. A type without a shared name keeps its number.

**`parse_rate`**: `iptables-save` shortens the unit to `3/min`, which nftables does not accept, so the unit is always stored in full as `3/minute`. A limit without a burst gets 5, the default of both tools. `nft list ruleset` prints that number and `iptables-save` does not, and storing it in both cases makes the two rules equal.

**`log_level_arg` and `reject_reason_arg`**: The same idea for target arguments. `--log-level 4` and `--reject-with icmp-port-unreachable` only spell out what happens without them, so they are left out. Queue number 0 is treated the same way by each parser. `iptables-save` prints it as `--queue-num 0` and `nft list ruleset` as `queue to 0`, even if the rule was added without a number.

**`strip_counters`**: Removes `[5:400]` from the front of a line that `iptables-save -c` wrote. A line that merely starts with a bracket stays as it is and ends up in the warnings.

**`detect_format`**: Looks for the first line that gives the format away, without its counters. Lines starting with `*` (table header like `*filter`) or `:` (chain policy) signal iptables, and so do lines whose first word is `-A` or `-I` (rule). The first word `table` signals nftables. All other lines are passed over. The `/etc/nftables.conf` of Debian starts with `flush ruleset` and the one of Arch Linux with `destroy table inet filter`, and other files put a `define` or an `include` first. If no line matches, returns an error. This auto-detection is called in `parse_ruleset` in `main.v` so users never need to specify the input format.

---

## Parsing: iptables Format (iptables.v)

`src/parser/iptables.v`

**`tokenize_iptables`**: A byte-by-byte tokenizer that handles quoted strings. Three state variables: `in_quote` tracks whether the scanner is inside a quoted region, `escaped` marks the byte after a backslash, and `current` accumulates bytes for the token being built.

The scanner iterates over each byte of the line. In normal mode, spaces and tabs flush the current token into the output list. A double quote switches to quoted mode. In quoted mode, only the next double quote ends the token; spaces are accumulated as part of the value. The quotes themselves are stripped from the output, so `"DROPPED: "` becomes `DROPPED: `. This matters for iptables log prefixes and comments that contain spaces.

Three details decide whether real files parse correctly. A closing quote always emits a token, even an empty one. In `--comment "" -j DROP` the empty string is the comment, and without that token `-j` would be taken for the comment and the DROP would be lost. Inside quotes a backslash protects the next byte, because `iptables-save` writes `--comment "the \"admin\" port"`. And an apostrophe is ordinary text. A shell would treat it as a quote, but `iptables-restore` does not. If the tokenizer did, `--comment don't -j DROP` would turn everything after `don` into the comment, and the rule would lose its target.

The parser test in `parser_test.v` validates quoted string handling directly: tokenizing `-j LOG --log-prefix "DROPPED: "` produces 4 tokens, with the fourth being `DROPPED: ` (trailing space preserved, quotes stripped).

**`parse_iptables`**: Line-by-line iteration with four line types:

- Lines starting with `*` set the current table context via `parse_table`. The `current_table` variable carries forward to all subsequent rules until the next table header appears. This is how `iptables_complex.rules` (which has both `*filter` and `*nat` sections) assigns the correct table to each rule.
- Lines starting with `:` declare a chain via `parse_chain_policy`. `:INPUT DROP [0:0]` becomes chain `INPUT` with policy `DROP`. The `[0:0]` packet/byte counters are ignored.
- Lines starting with `-A` are parsed as rules by `parse_iptables_rule`, passing the current table and 1-based line number, and appended to `Ruleset.rules`.
- Lines starting with `-I` are parsed the same way, but the rule is inserted.
- Blank lines, comments (starting with `#`), and `COMMIT` lines are skipped. Any other line is skipped with a warning.

**`parse_insert` and `insert_rule`**: `-I INPUT` puts a rule at the head of the chain and `-I INPUT 3` at position 3. `parse_insert` cuts the position out of the line and turns the rest into its `-A` form. That form is also what an export to iptables writes, since the rule already stands in the right place. `insert_rule` counts only the rules of the same chain, because `Ruleset.rules` holds all chains in one list:

```v
chain := ruleset.rules_by_chain()[rule.chain_key()]
index := chain[position - 1] or { ruleset.rules.len }
ruleset.rules.insert(index, rule)
return position >= 1 && position <= chain.len + 1
```

iptables refuses a position the chain does not have. The function returns false in that case, and the resulting warning blocks an export.

**`parse_chain_policy`**: Strips the leading `:`, splits on whitespace, returns the chain name and policy action as a tuple. Uses V's multi-return: `!(string, Action)`. User-defined chains have a `-` where the policy would be (`:DOCKER - [0:0]`), which comes back as `.no_verdict`. The chain is still declared, because `iptables-restore` rejects a rule in a chain it has not seen.

**`iptables_family`**: An `iptables-save` file and an `ip6tables-save` file look the same apart from the comment in the first line and the addresses. This function reads both, so an IPv6 dump is not exported as an IPv4 table.

**`parse_iptables_rule`**: The main rule parser. After tokenizing the line, it walks the token array with a mutable index `i`. The `iptables_fields` map says which `MatchCriteria` field an option belongs to, and `store_condition` does the rest. A match statement covers the options that work differently:

| Flag(s)                               | What it sets                                     |
|---------------------------------------|--------------------------------------------------|
| `-p`, `--protocol`                    | Protocol                                         |
| `-s`, `--source`, `--src`             | Source `NetworkAddr`                             |
| `-d`, `--destination`, `--dst`        | Destination `NetworkAddr`                        |
| `--sport`, `--sports`                 | Source ports                                     |
| `--dport`, `--dports`                 | Destination ports                                |
| `-i`, `--in-interface`                | Input interface                                  |
| `-o`, `--out-interface`               | Output interface                                 |
| `--state`, `--ctstate`                | Connection states                                |
| `--icmp-type`, `--icmpv6-type`        | ICMP type                                        |
| `-A`                                  | Chain name (next token)                          |
| `--limit`, `--limit-burst`            | Rate limit and burst count                       |
| `--comment`                           | Comment string                                   |
| `-j`, `--jump`, `-g`, `--goto`        | Action, or a jump with its target name           |
| `-m`, `--match`                       | Nothing if the module is in `config.iptables_modules` |
| `--log-prefix`, `--reject-with`, `--to-destination`, ... | Target arguments              |
| anything else                         | `criteria.unsupported`                           |

**Negation handling**: Each turn of the loop starts by looking for `!`. If it is there, it applies to the option in the same turn and is forgotten afterwards. For addresses, ports, and interfaces the model can store the negation. For `! -p tcp` or `! --ctstate NEW` it cannot, so `store_condition` returns false and the option goes into `unsupported` together with its `!`.

**Unknown values**: `-p esp` is a known option with a value the model does not have. `store_condition` returns false for it as well, so one IPsec rule ends up partly read and the other rules of the file are analyzed as usual.

**Unknown options**: The parser does not know how many arguments an option it has never seen takes. It collects tokens until the next one that starts with `-` or is a `!`, joins them, and appends them to `unsupported`. `-m socket` has no options at all and still restricts the rule, so a module outside `config.iptables_modules` counts as a condition by itself.

**Position of a limit**: iptables checks `-p`, `-s`, `-d`, `-i`, and `-o` first, no matter where they stand, then runs the match modules in the order they are written. `-m limit --limit 5/min -m tcp --dport 22` counts every TCP packet, not only those for port 22. `MatchCriteria` has no field for a position, so the rule gets the entry `-m limit ahead of --dport 22` in `unsupported`.

**Targets**: `parse_target` returns `.jump` for every name that is not a built-in target. The names are case sensitive in iptables. `-j REJECT` rejects the packet, while `-j reject` jumps to a chain that somebody named `reject`.

**Target arguments**: `nft_target_arg` turns `--log-prefix "DROPPED: "` into `prefix "DROPPED: "` and `--to-destination 10.0.0.1:8080` into `to 10.0.0.1:8080`. That is the nftables spelling, and `Rule.target_args` uses it no matter which format the rule came from. With one spelling, each exporter only has to know its own format. An argument that nftables has no spelling for goes into `unsupported`, for example `--to-destination 10.0.0.1:180-190/80`, which maps port 80 to 180, 81 to 181, and so on.

---

## Parsing: nftables Format (nftables.v)

`src/parser/nftables.v`

nftables uses a block structure (`table { chain { rule } }`) instead of flat flags. The parser first turns the whole file into tokens, then walks the blocks with one function per level.

**`tokenize_nft`**: Splits the file at whitespace and makes `{`, `}`, `,`, `;`, `!=`, and the newline tokens of their own, so `{22,80}` and `{ 22, 80 }` read the same, and so do `!=22` and `!= 22`. A quoted string stays one token and keeps its quotes. That is why `comment "do not accept this host"` cannot change the verdict: the token is `"do not accept this host"`, which equals no keyword. Each token remembers its line and its position in the file. The function also counts braces and returns an error with a line number when they do not match, so the code after it can rely on every block being closed.

**`NftReader`**: A cursor over the tokens. `peek` looks at the next token, `next` consumes it, and `take('{')` consumes it only if it is the expected one. `statement` returns a new reader for everything up to the next newline or semicolon outside of braces. `block` returns a new reader for the content of the next pair of braces. Because each level gets its own reader, no function can run past the end of its block.

**`parse_nftables`**: Reads the statements of the file. A `table` goes to `parse_nft_table`. Anything else becomes a warning, because something is missing from the result: the rules behind an `include`, or the value of a `define`. The exception is a statement that clears old rules ahead of the first chain, like `flush ruleset`, or the `delete table inet filter` in the output of `fwrule harden`. It says nothing about the rules in the file. After the last statement, `add_nft_chain` puts every chain block into the `Ruleset`, in the order of the file.

**`parse_nft_table`**: The family is optional and defaults to `ip`, as in nft itself. Statements that start with `chain` go to `parse_nft_chain`. All others define sets, maps, counters, and the like. They are stored as text in `Ruleset.objects`, because an export has to repeat `set blocklist { ... }` for `ip saddr @blocklist` to load. An `include` or a `define` can also stand here, and it leaves a warning like one outside of the table. The included file might add another chain on the same hook with `policy drop`, and without it the ruleset looks open.

**`parse_nft_chain`**: Collects the hook from the `type` statement, the policy from the `policy` statement, and treats every other statement as a rule. The result is an `NftChain`: the chain, its policy if there was one, and the rules as unread statements.

**`add_nft_chain`**: Declares the chain, stores its policy, and parses its rules. A base chain without a policy gets `accept`, which is what the kernel does. A chain can be opened a second time to add rules, and then the policy is only replaced if the new block has a `policy` statement. The kernel keeps the old one otherwise. A reset to `accept` would report a closed firewall as open, and an export would open it.

**`nft_chain_label`**: The chain keeps its name for exports and gets a label for output. A base chain called `input` becomes `INPUT` to match the iptables convention, other names stay as they are. If the table has a second chain that differs from it only in case, both keep the name they have. Two chains with the same label would share one policy and one list of rules. A chain without a hook keeps its name too, because a rule jumps to it by that name.

**`parse_nft_rule`**: Reads one statement expression by expression. The `nft_fields` map says which `MatchCriteria` field an expression belongs to, and a match statement covers everything that is not a match:

| Expression                                      | What it sets                                     |
|-------------------------------------------------|--------------------------------------------------|
| `tcp dport X`, `udp sport X`                    | Protocol and ports                               |
| `ip saddr X`, `ip6 daddr X`                     | Source or destination `NetworkAddr`, and IP version |
| `meta nfproto X`                                | IP version                                       |
| `ip protocol X`, `meta l4proto X`               | Protocol by name, and IP version for the first   |
| `icmp type X`, `icmpv6 type X`                  | Protocol, ICMP types, and IP version             |
| `ct state X`                                    | Connection states                                |
| `iifname X`, `iif X`, `oifname X`, `oif X`      | Interface (quotes stripped, `tun*` becomes `tun+`) |
| `limit rate X`                                  | Rate limit, and burst if one follows             |
| `log`                                           | LOG action, or `log_args` if a verdict follows   |
| `counter`                                       | Skipped (counter is metadata, not match logic)   |
| `comment X`                                     | Comment string (quotes stripped)                 |
| `accept`, `drop`, `jump X`, `dnat to X`, ...    | Action, target, and target arguments             |
| anything else                                   | `criteria.unsupported`                           |

**Hidden conditions**: Some statements only apply to one IP version, and nft tests for it without a word in the rule. `nft --debug=netlink` shows the hidden check. For `reject with icmp type host-prohibited` in an `inet` table it prints:

```
[ meta load nfproto => reg 1 ]
[ cmp eq reg 1 0x00000002 ]
[ reject type 0 code 10 ]
```

The first two lines mean "continue only if this is an IPv4 packet." For `dnat ip to`, the kernel makes the same decision inside the statement: an IPv6 packet goes on to the next rule. The loop compares the text of every statement with `config.ipv4_statements` and `config.ipv6_statements` and sets `ip_version` on a match. `reject with tcp reset` hides a check for TCP, which `reject_args` adds as the protocol. At the end, `in_family` drops the version again in an `ip` or `ip6` table, where it is true for every packet.

**Values and sets** (the `operand` method): The value after an expression is a single token, a list like `established,related`, or a set in braces. `operand` returns all three as a list of strings, and `store_condition` decides whether the field can hold them. A port list can hold a set. A source address cannot, so `ip saddr { 10.0.0.1, 10.0.0.2 }` goes into `unsupported`.

**Unknown expressions** (the `store_expression` method): If neither the word nor the word with its successor is in `nft_fields`, the method skips to the next word from `config.nft_statements` and returns false. Everything it skipped is one unsupported condition. In `fib daddr type local accept` that is `fib daddr type local`, and `accept` is read as the verdict.

**Rate limits** (the `store_limit` method): It reads exactly `rate N/unit` and an optional `burst N packets`, then hands control back.

**Order**: nftables runs a rule from left to right. In `tcp dport 22 limit rate 5/second accept` the limit counts SSH packets. In `limit rate 5/second tcp dport 22 accept` it counts every packet, and the port is checked for the few that pass. `log` works the same way. `MatchCriteria` has no field for a position, so the second rule gets the entry `limit rate 5/second ahead of tcp dport 22` in `unsupported`.

**Actions**: In nftables, actions are not flagged with `-j`. They appear as standalone tokens: `accept`, `drop`, `reject`, `masquerade`, `return`, `queue`. `log` is a statement of its own and can stand in front of a verdict. `log prefix "DROPPED: " drop` becomes a DROP rule with `log_args` set, while a rule that only logs becomes a LOG rule. A rule without any of them keeps `.no_verdict`.

---

## Conflict Detection (conflict.v)

`src/analyzer/conflict.v`

**`analyze_conflicts`**: Gets the chain-grouped indices from `rs.rules_by_chain()`, then for each chain runs four detection passes: `find_duplicates`, `find_shadowed_rules`, `find_contradictions`, `find_redundant_rules`. Grouping by chain first is critical because netfilter evaluates rules within a single chain sequentially. A rule in INPUT cannot shadow a rule in FORWARD since they process different traffic flows entirely.

### match_is_superset

The central function for conflict detection. Determines if `outer` criteria match every packet that `inner` criteria match. Every dimension must pass the superset test. The function returns false at the first dimension that fails, providing an early exit. Addresses come last because they are the most expensive to compare.

1. **Limits and unsupported conditions**: If outer has a rate limit or text in `unsupported`, `is_exact` is false for it, and so is the result. Some packets that fit all its other fields still pass it by.

2. **IP version**: If outer is limited to one version, inner has to be limited to the same one. `ip protocol tcp drop` in an `inet` table does not cover `tcp dport 22 accept`, which also matches IPv6.

3. **Protocol**: If outer is `.all`, it matches any protocol, so it is always a superset. If outer specifies a protocol that differs from inner's, it cannot be a superset.

4. **Destination and source ports**: Delegates to `ports_is_superset`. Empty outer list means "match all ports", which is a superset of anything. Non-empty outer must cover every port of inner's list, whether with one range or with several that follow each other.

5. **Interfaces**: Delegates to `iface_is_superset`. `none` outer is superset. `iface_covers` compares two names and treats a trailing `+` as a wildcard, so `tun+` covers `tun0`.

6. **Connection states**: If outer has state constraints (not empty), inner needs some too, and outer must include every one of them. `outer.states.all(inner.states)` performs a bitwise check. If outer has no state constraints, it passes regardless.

7. **ICMP types**: Same pattern as states, on a list of names.

8. **Source address**: Delegates to `addr_is_superset`. The logic:
   - outer is `none` (no source filter) -> superset of anything, return true
   - outer is some, inner is `none` (inner matches everything) -> outer cannot cover "everything", return false
   - both are some -> delegate to `cidr_contains` from models.v

9. **Destination address**: Same pattern as source.

`is_unconditional` asks whether a rule matches every packet. It is `match_is_superset` with an empty `MatchCriteria` as inner, so a new field in the struct only has to be handled in one place.

### matches_overlap and are_disjoint

Both ask whether two rules can match the same packet, in either direction. `are_disjoint` is true if one field makes that impossible: different IP versions or protocols, ports or interfaces or networks that do not touch, no common state or ICMP type. `matches_overlap` is true if every field allows it.

They sound like opposites, but there is a third answer. A rule with text in `unsupported` might or might not match a packet that fits its other fields, and two different IPv6 networks cannot be compared yet. For such a pair both functions return false. `find_contradictions` reports only what `matches_overlap` confirms, and `optimizer.v` suggests moving a rule past another one with a different verdict only if `are_disjoint` is certain.

### Detection Passes

**`find_shadowed_rules`**: Nested loop with `i < j`, so rule `i` always appears before rule `j` in the chain. The outer loop skips every rule that does not end evaluation (`is_terminal`). A shadow is detected when `match_is_superset(rules[i].criteria, rules[j].criteria)` is true AND the two rules have different verdicts:

```v
if !same_verdict(rules[i], rules[j])
	&& match_is_superset(rules[i].criteria, rules[j].criteria) {
	findings << Finding{
		severity:     .critical
		title:        'Shadowed rule detected'
		description:  'Rule ${indices[j] + 1} (${rules[j].action.str()}) can never match because rule ${
			indices[i] + 1} (${rules[i].action.str()}) catches all its traffic first'
		rule_indices: [indices[i], indices[j]]
		suggestion:   'Remove rule ${indices[j] + 1} or reorder it before rule ${
			indices[i] + 1}'
	}
}
```

The verdict comparison is key: if both rules have the same verdict, the later rule is redundant (wasteful but harmless) rather than shadowed (actively wrong). Shadows only fire when the verdicts differ, because that means the later rule's intended behavior can never take effect. `same_verdict` compares the action together with its target and arguments. Two DNAT rules for port 80 that point to different hosts are not the same verdict, and the second host never gets a connection.

Netfilter processes rules top to bottom and stops at the first rule whose target decides about the packet. If that rule covers everything the later one matches, the later rule is dead code. This is CRITICAL severity because the rule has zero effect regardless of intent. A LOG rule or a jump does not stop anything. `-A INPUT -j LOG` in front of `-A INPUT -j DROP` is the normal way to log what gets dropped.

Concrete scenario: rule 1 is `DROP tcp/22` (block SSH from anywhere) and rule 2 is `ACCEPT tcp/22 from 10.0.0.0/8` (allow SSH from the 10.x range). Rule 1 has no source constraint, so `match_is_superset` is true with rule 1 as outer and rule 2 as inner: the protocol matches (both TCP), `addr_is_superset(none, 10.0.0.0/8)` is true (no constraint is superset of any constraint), and port 22 matches port 22. The actions differ (DROP vs ACCEPT), so this is a shadow. Rule 2 never fires.

**`find_contradictions`**: Also `i < j`. Two rules contradict when their matches overlap and their actions conflict (one allows, the other denies). If the earlier rule covers the later one completely, the function skips the pair, because that case is already reported as a shadow.

Overlap alone would be too much. The `-j DROP` at the end of a default-deny chain overlaps every ACCEPT before it, and nobody wants a warning for each open port. `about_same_traffic` therefore looks at what the two rules talk about:

- Both name a source, or both a destination, or both a port: compare them.
- They have no such field in common, but the ACCEPT comes first and both name an address or port: compare them too. `--dport 443 -j ACCEPT` followed by `-s 203.0.113.0/24 -j DROP` blocks that network too late.
- Anything else is the usual way to write a firewall: a closing DROP, a DROP for a blocked network ahead of the open ports, an exception for `lo`.

A rule with a rate limit is not compared with later ones either. The rule after it is there for the packets above the limit.

Concrete scenario, from `testdata/iptables_conflicts.rules`: rule 7 is `ACCEPT tcp/443 from 192.168.1.0/24` and rule 8 is `DROP tcp/443 from 192.168.0.0/16`. Their source addresses overlap (the /24 is inside the /16), ports match, and actions conflict (ACCEPT vs DROP). But rule 7 does not cover rule 8, which also matches sources like 192.168.2.0/24. So this is a contradiction, not a shadow.

The `actions_conflict` function defines conflict as one "allow-like" (ACCEPT) and one "deny-like" (DROP or REJECT). DROP vs REJECT is not a conflict (both deny). ACCEPT vs ACCEPT is not a conflict (both allow).

**`find_duplicates`**: Uses `criteria_equal` combined with `same_verdict`. Two rules are duplicates only when every field matches exactly: same IP version, same protocol, same source, same destination, same ports, same interfaces, same states, same ICMP types, and same verdict. `-j DOCKER-USER` and `-j DOCKER-ISOLATION-STAGE-1` are two jumps, not a duplicate.

A rule for which `is_exact` is false is never reported. Take two equal rules with `--dport 22 -m limit --limit 3/min -j ACCEPT`. Each has an allowance of its own, so a connection the first one turns down can still pass the second. With both rules twice as many get through, and the advice to remove one would cut that in half. A condition in `unsupported` might count packets as well, like `-m statistic`.

**`find_redundant_rules`**: Superset relationship with the same verdict, again only for an earlier rule that ends evaluation. A broad `ACCEPT tcp` and a narrow `ACCEPT tcp dport 80` for the same chain mean the narrow rule does nothing because the broad rule already accepts all TCP, including port 80. This differs from shadows in two ways: the verdicts must match, and the finding is INFO severity rather than CRITICAL (the narrow rule is harmless, just wasteful). The check explicitly excludes exact duplicates (`!criteria_equal(...)`) since those are reported by `find_duplicates`.

### Helper Functions

The conflict detector has a layer of helper functions that handle the option-type unwrapping and comparison logic for each field type. Understanding these is key to understanding why the superset and overlap checks work correctly.

**`addr_is_superset`**: This function demonstrates the option-type pattern used throughout the conflict module. The logic reads as a truth table:

| outer   | inner   | result | reasoning                                          |
|---------|---------|--------|----------------------------------------------------|
| `none`  | `none`  | true   | no filter is superset of no filter                 |
| `none`  | some    | true   | no filter matches everything, superset of anything |
| some    | `none`  | false  | specific filter cannot cover "everything"          |
| some    | some    | cidr   | delegate to `cidr_contains`                        |

This pattern repeats for `iface_is_superset`: `none` outer is superset of anything, otherwise the outer name or wildcard must cover the inner one. And for `ports_is_superset`: empty outer list is superset of anything, non-empty outer must cover all inner ports.

The consistent rule is: "no constraint" is always a superset (it matches everything), and "some constraint" can only be a superset if it demonstrably covers the other.

**`signed_superset` and `signed_overlap`**: Addresses, ports, and interfaces can all be negated, and `! -s 10.0.0.0/8` is not a network that `cidr_contains` can compare. So each kind first describes how the two values relate without looking at the sign, in a `Relation`: does A contain B (`contains`), is A contained in B (`contained`), do they have anything in common (`touches`), and do they leave nothing out together (`exhausts`). `addr_relation`, `port_relation`, and `iface_relation` fill it in. The signs come afterwards, and they work the same for all three:

| outer   | inner   | outer covers inner when          | they overlap when                |
|---------|---------|----------------------------------|----------------------------------|
| plain   | plain   | outer contains inner             | they touch                       |
| negated | plain   | they do not touch                | outer does not contain inner     |
| plain   | negated | they leave nothing out together  | inner does not contain outer     |
| negated | negated | inner contains outer             | they leave something out together |

The second row is the common one. `! -s 10.0.0.0/8 -j DROP` covers a later rule for `192.168.1.1`, and has nothing in common with a rule for `10.1.2.3`. The third row is for pairs like `--dport 1024:65535` and `! --dport 0:1023`, which are two ways to write the same ports.

IPv6 addresses can be equal or not, but `cidr_contains` cannot compare them, so `addr_relation` returns `none` and neither function claims anything. Challenge 1 is about closing that gap.

**`criteria_equal`**: Field-by-field equality check. Uses `addrs_equal` for address comparison: both `none` is equal, both present must match address, CIDR, and negation flag, one `none` and one present is not equal. Uses `ports_equal` for port lists: must be same length, and each pair must match start, effective_end, and negation. Uses `opt_str_equal` for optional strings like interface names: both `none` is equal, both present must be identical, mixed is not equal.

**`addrs_overlap`**: If either address is `none`, overlap is true (an unfiltered dimension matches everything, so any specific value overlaps with it). Otherwise, check `cidr_contains` in both directions: if A contains B or B contains A, they touch. Two CIDR blocks are either nested or completely apart, so there is no third case. `signed_overlap` then takes the negation flags into account.

**`ports_overlap`**: If either port list is empty, overlap is true (no port filter means all ports). Otherwise, check every pair from the two lists. Two port ranges overlap when `a.start <= b.effective_end() && b.start <= a.effective_end()`. This is the standard interval overlap test: two intervals [a,b] and [c,d] overlap when a <= d and c <= b.

**`port_ranges_cover`**: Answers whether a list of ranges contains every port of another list. It starts at the first port of an inner range, finds an outer range with that port in it, and continues right behind the end of that range:

```v
mut port := range.start
for port <= range.effective_end() {
	covering := range_with_port(outer, port) or { return false }
	port = covering.effective_end() + 1
}
```

`1024:2047,2048:4095` covers `1500:3000` in two steps: from 1500 to 2047, then from 2048 on. A port that no outer range contains ends the loop with false.

**`covers_port`**: Asks whether a port list includes one particular port, negation and ranges considered. The optimizer uses it to find port 22 in `--dport 20:25` and not in `! --dport 22`.

---

## Optimization Suggestions (optimizer.v)

`src/analyzer/optimizer.v`

**`suggest_optimizations`**: Groups rules by chain and runs up to seven checks per chain, plus two global checks (`find_default_accept` and `find_missing_logging`). Four of the seven make sense for every chain: `find_mergeable_ports`, `suggest_reordering`, `find_unreachable_after_drop`, and `find_redundant_terminal_drop`. `find_missing_rate_limits` and `find_overly_permissive` ask what other machines can reach, so they only run for the chains `inbound_chains` returns. `find_missing_conntrack` only runs for the built-in chains of the filter table.

**`reached_from`**: Finds the chains a packet can get to from a given one. It starts with a list of chains and appends every chain they jump to. The loop runs until it reaches the end of the list, which grows in the meantime, so a jump from one user-defined chain to the next is followed too. A chain that is already in the list is not added again, so two chains that jump to each other cannot keep the loop running.

**`inbound_chains`**: Decides where the checks for exposed ports run. It calls `reached_from` for the base chains on the input and forward hooks and again for all other base chains. It keeps every chain in the first result, and a filter chain that is in neither:

```v
return chains.filter(it.key() in inbound
	|| (it.key() !in elsewhere && it.iptables_table() == 'filter')).map(it.key())
```

On an Ubuntu host with ufw, that is the difference between `ufw-user-input`, where `ufw allow 22` ends up, and `ufw-user-output`, where `ufw allow out 22` does.

**`find_default_accept`**: Looks at every filter chain on the input or forward hook. It warns when the policy is ACCEPT and no rule drops or rejects everything that is left, which is the other common way to deny by default. With nftables, several chains can sit on the same hook and a packet has to pass all of them. On a Docker host, `ip INPUT` often has an ACCEPT policy while the administrator's own `inet` chain drops the rest, so the check stays quiet when another chain on the hook covers the same address family and denies by default. Separately, it warns about a rule that accepts all traffic in one of these chains.

Both questions are asked once for IPv4 and once for IPv6. An `inet` chain with an ACCEPT policy that ends in `reject with icmp type port-unreachable` is closed for IPv4 and wide open for IPv6, and the finding says so: "unmatched IPv6 traffic gets through."

**`catch_all`**: Finds the rule both questions are about, the first ACCEPT, DROP, or REJECT that every packet still undecided gets to. It does not have to be in the base chain, because a jump without conditions sends every packet on. `last_word` goes through the rules of one chain and stops at the first answer:

- An ACCEPT, DROP, or REJECT without conditions decides.
- A jump without conditions decides if the chain behind it does. Otherwise the packets come back and the next rule is next.
- A `RETURN` ends the search in a chain that was jumped to, even if it has a condition. Rules behind it do not see every packet. In a base chain a `RETURN` means "use the policy", so one with a condition is a decision like an ACCEPT.
- A goto with a condition does not decide, but the packets it takes never come back to this chain. If the chain it leads to has no last word, they end up at the policy, and a DROP further down does not close the base chain.

The answer for a chain depends on the chains it jumps to. `catch_all` goes through all reached chains again and again and keeps the answers in a map, until a pass changes nothing. That is slower than a recursive function would be, but a file with thousands of chains in a row cannot overflow the stack.

**`find_mergeable_ports`**: Groups single-port rules by `text_without_ports`, the text of the rule from `Rule.str` with the ports taken out. Rules with the same text differ only in destination port and could be merged into one multiport rule. For example, three separate rules accepting TCP on ports 80, 443, and 8080 from the same source could become one rule with `--dports 80,443,8080`. Two rules for different interfaces or two DNAT rules to different hosts have different texts and stay separate.

`is_mergeable` keeps some rules out from the start. A rule with a port list or a range already covers several ports. A rule with a rate limit has a bucket of its own, and merging two of them would make both ports share one. A rule with text in `unsupported` might count packets in a way the model does not see.

The upper bound of 15 ports comes from `config.multiport_max`, which is the iptables multiport extension limit. The kernel's `xt_multiport` module supports at most 15 ports per rule. Larger groups are skipped.

The merged rule takes the place of the first one in the group, so the others move up. `last_barrier` checks that none of them would pass a rule that treats its packets differently, and the whole group is skipped if one would.

**`last_barrier`**: Walks up from a rule and returns the nearest one it must not be moved past: a rule with a different verdict that might match the same packet. `find_mergeable_ports` and `suggest_reordering` share it.

**`find_missing_rate_limits`**: Judges every ACCEPT on its own. It warns if the rule covers port 22, admits new connections, and has no limit. A limit on another rule usually does not help:

```
-A INPUT -p tcp --dport 22 -m limit --limit 3/min -j ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT
```

The first rule accepts what stays within the limit and passes the rest on to the second rule, which accepts it as well. Nothing is limited. The same goes for a limited LOG rule. It only works the other way round, when a rule ahead of the ACCEPT drops what is too much, for example with `--hashlimit-above`, `--connlimit-above`, `recent --hitcount`, or `limit rate over`. `drops_excess_of` recognizes those by the words in `config.excess_conditions`. SSH is the only port checked because it is the primary brute-force target on internet-facing servers.

**`find_missing_conntrack`**: Scans for a rule with `.has(.established)` in its states, or with the word in a condition the model cannot hold, such as `ct state vmap { established : accept, invalid : drop }`. Three outcomes: the chain has more than 2 rules and no conntrack rule exists in it or in a chain it jumps to (WARNING), conntrack exists but at position 4 or later in the chain (INFO, because it works but costs unnecessary cycles), or conntrack is in the first three positions (no finding). The ESTABLISHED/RELATED rule is the single highest-impact performance optimization in any firewall. On a busy server, the vast majority of packets belong to existing connections. Without early conntrack, every one of those packets traverses the entire chain.

**`suggest_reordering`**: Skips the first three rules in each chain since those are typically loopback, conntrack, and invalid-drop rules that should stay at the top. For remaining rules, if a rule matches a high-traffic port (HTTP 80, HTTPS 443, DNS 53 from `config`) and is an ACCEPT, it suggests moving it earlier. The rationale: netfilter evaluates rules sequentially, so putting frequently-hit rules near the top reduces the average number of comparisons per packet. If `last_barrier` finds a rule right above, there is no room and no suggestion. If it finds one further up, the suggestion names it: "but keep it behind rule 3."

**`find_unreachable_after_drop`** and **`find_redundant_terminal_drop`**: Both look for a rule that drops everything, one to report the rules behind it, the other to report that the chain policy already does the same. `is_unconditional` decides what counts as everything. `-m conntrack --ctstate INVALID -j DROP` has a condition, so the rules after it are reachable. The nftables rule `log prefix "DROPPED: " drop` is not redundant even though the policy drops as well, because without it nothing would be logged.

**`find_overly_permissive`**: Reports an ACCEPT that opens SSH, MySQL, PostgreSQL, or Redis to everybody. `opens_port` looks at the whole port list, so `--dport 3000:6000` gives one finding for port 3306 and one for port 5432, while `! --dport 22` gives none for port 22. `-p tcp -j ACCEPT` names no port and gives a finding for each of them. That is only certain if `unsupported` is empty. `tcp dport @web accept` has no port in the model either, and what it opens is in the set. A rule without a protocol, such as `-i wg0 -j ACCEPT`, is not reported here. It says that a whole network is trusted, and if it has no condition at all, `find_default_accept` finds it. A rule with `-i lo` opens nothing, because `is_loopback` recognizes traffic that never leaves the host. `open_origin` looks at the source. No address means everybody, and a negated one (`! -s 10.0.0.0/8`) means nearly everybody. A source condition the model cannot hold, such as `--src-range` or `ip saddr @trusted`, counts as a restriction. `config.source_conditions` lists the words that give one away. A limit per source address contains them too, but it lets everybody in, so `config.limit_conditions` makes the exception.

**`find_missing_logging`**: Global check, not per-chain. For each chain with a DROP or REJECT default policy, it checks if any rule in that chain or in a chain it jumps to logs. `rules_from` collects those rules with `reached_from`. Without logging, dropped packets disappear silently and diagnosing connectivity issues becomes guesswork.

---

## Hardened Generation (generator.v)

`src/generator/generator.v`

**`generate_hardened`**: Dispatches to `generate_iptables_hardened` or `generate_nftables_hardened` based on the requested format. Both generators follow the same template order. Before that, it checks every service name against `config.service_ports` and returns an error that lists the unknown ones. Leaving them out would give you a default-deny ruleset that blocks the very service you asked for.

### generate_iptables_hardened

Builds a complete iptables-save format ruleset as an array of strings joined with newlines. The template order is not arbitrary. It reflects the packet processing priority of a production firewall, where early rules handle the highest-volume traffic and later rules handle progressively rarer cases:

1. **Default deny**: `:INPUT DROP [0:0]`, `:FORWARD DROP [0:0]`, `:OUTPUT ACCEPT [0:0]`. Whitelisting approach: deny everything, then allow only what is needed.
2. **Loopback**: Allow all traffic on the `lo` interface. Blocking loopback breaks most applications that communicate internally.
3. **Conntrack**: Accept ESTABLISHED/RELATED (packets belonging to existing connections) and drop INVALID. Placed early for performance.
4. **Anti-spoofing**: Iterates `config.private_ranges` and drops packets from RFC 1918 addresses arriving on the public interface. A packet claiming to be from `10.0.0.0/8` on your internet-facing `eth0` is spoofed.
5. **ICMP**: Rate-limited echo-request at `config.icmp_rate_limit` (1/second). Echo-reply, destination-unreachable, and time-exceeded are always allowed since they are essential for path MTU discovery and traceroute.
6. **Services**: Per-service rules driven by `config.service_ports`. SSH gets conntrack NEW state and rate limiting at `config.ssh_rate_limit`, see below. DNS gets both TCP and UDP because zone transfers use TCP. NTP gets UDP only. Everything else defaults to TCP.
7. **Logging**: Rate-limited LOG with `config.log_prefix_dropped` before the final drop. Rate limiting prevents log flooding during a DDoS.
8. **Final DROP**: Explicit drop as a safety net even though the chain policy is already DROP. Defense in depth.

The SSH rule uses the `hashlimit` module:

```
-A INPUT -p tcp --dport 22 -m conntrack --ctstate NEW -m hashlimit --hashlimit-upto 3/minute --hashlimit-burst 5 --hashlimit-mode srcip --hashlimit-htable-expire 120000 --hashlimit-name ssh -j ACCEPT
```

`--hashlimit-mode srcip` gives every source address a bucket of its own. With `-m limit` there is one bucket for the whole internet, and a scanner that opens four connections per minute is enough to keep it empty. Brute force would be impossible, and so would your own login. `--hashlimit-htable-expire` is `config.ssh_limit_expiry` in milliseconds.

The iptables form covers IPv4 only. A host with an IPv6 address needs a second file for `ip6tables-restore`, or the nftables form.

### generate_nftables_hardened

Same template in nftables syntax with `table inet filter { chain input { ... } }` block nesting. Syntactic differences: `ct state established,related accept` instead of `-m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`. `ip saddr 10.0.0.0/8 drop` instead of `-s 10.0.0.0/8 -j DROP`. `limit rate 1/second burst 5 packets` instead of `-m limit --limit 1/second --limit-burst 5`. Also includes `chain forward` and `chain output` declarations.

Four things have no counterpart in the iptables form:

**Replacing the old table.** The first two lines are `table inet filter` and `delete table inet filter`. `nft -f` adds to what is loaded, so without them a service you removed from the list would stay open, because its rule from the last run is still there. nft runs a file as one transaction, which means there is no moment without a firewall in between. `flush ruleset` would also delete the tables of Docker and other programs.

**One limit per source address.** `source_set` declares two sets, `ssh_v4` and `ssh_v6`, with `flags dynamic` so that rules can add elements. `update @ssh_v4 { ip saddr limit rate 3/minute burst 5 packets }` adds the source address of the packet to the set together with a limit for it, and the rule goes on as long as that limit allows. The IPv6 rule cuts the address down to its first 64 bits. A provider usually gives each customer at least a /64 network, so a limit for a single address could be avoided by using the next one.

**ICMPv6.** An `inet` table applies its DROP policy to IPv6 too, and IPv6 does not work without ICMPv6. `nd-neighbor-solicit` and `nd-neighbor-advert` do what ARP does for IPv4. If they are dropped, other machines on the network cannot find the host once their neighbor entry expires. `nd-router-advert` tells the host its router, and `mld-listener-query` keeps switches forwarding the multicast traffic all of this relies on. `packet-too-big` matters more than its IPv4 counterpart, because IPv6 routers never fragment packets.

**DHCPv6.** The answer of a DHCPv6 server comes from its link-local address to port 546. The request went to a multicast address, so conntrack does not see the two as one connection, and the answer needs a rule.

---

## Format Export (export.v)

`src/generator/export.v`

An export is only useful if you can load it and get the same firewall. That is why every function in this file that converts something can also fail.

**`export_ruleset`**: Calls `export_as_iptables` or `export_as_nftables` with a `mut problems []string` that starts out with the parser's warnings. Both functions work through the whole ruleset and add one entry for each line they cannot convert. If the list is not empty at the end, the text is thrown away and the list becomes the error. You see all problems at once, and never a half-converted file.

**`export_as_iptables`**: Groups the chains from `Ruleset.all_chains` by iptables table (`Chain.iptables_table`), so all rules of a table end up in one `*filter ... COMMIT` block no matter how the source ordered them. Each block declares its chains first, with their policy or with `-` for a user-defined chain, then writes the rules chain by chain. A table with `flags dormant` is an error. The kernel skips it, and in an iptables file its rules would apply.

**`export_notes`**: Says what an iptables file leaves out. Tables such as `ip6`, `bridge`, and `arp` have no place in it. A `bridge` table does filter IPv4, but between the ports of a bridge, where iptables normally does not look. The note names these tables, even if they consist of nothing but a DROP policy. Rules that only match IPv6, such as `tcp dport 23 reject with icmpv6 type addr-unreachable` in an `inet` table, are left out too, and the note lists their lines.

**`check_iptables_chain`**: iptables has exactly one chain per hook in each table. Two nftables chains that both hook into `input` cannot share `INPUT`, because an `accept` in the first one would skip the second. This function returns an error for that, for a hook the table does not have, and for a name that is too long.

**`export_as_nftables`**: Groups the chains by family and table. Chains with a hook get their declaration:

```v
lines << '        type ${chain.kind} hook ${chain.hook} priority ${chain.priority}; policy ${policy};'
```

Type and priority matter. The kernel refuses a `dnat` in a chain of type `filter`, and the priority decides in which order the chains on one hook run. Mangle has -150 and nat has -100, so `mangle PREROUTING` still sees the original destination of a packet that `nat PREROUTING` is about to change. User-defined chains get no declaration and are only reached by a jump. Rules from `iptables-save` go into `table ip` and rules from `ip6tables-save` into `table ip6`. `table inet` would apply an IPv4 policy like `DROP` to IPv6 as well.

**`nft_name`**: `INPUT` is written as `input`, the usual name in nftables. In iptables you can also have a chain of your own called `input` next to it. Two blocks with the same name would be one chain for nft, so in that case `INPUT` stays in upper case.

### Rule Conversion Functions

Rules that stay in their format never get here. `iptables_lines` and `nft_line` return `raw_text` for them, so an export to the same format cannot lose anything. For all others, the first thing both functions below do is look at `unsupported` and return an error if it is not empty.

**`rule_to_iptables`**: Builds an iptables rule string by conditionally appending parts to a `[]string` array that is joined with spaces. The emission order follows iptables convention:

1. Chain: `-A ${r.chain}` (always present)
2. Protocol: `-p ${c.protocol.str()}` (skipped when `.all`)
3. Source: `-s` or `! -s` with `address/cidr` (only if source is not `none`)
4. Destination: `-d` or `! -d` (only if destination is not `none`)
5. Interfaces: `-i` and/or `-o`, with `!` in front if negated (only if present)
6. Conntrack: `-m conntrack --ctstate NEW,ESTABLISHED,RELATED,INVALID`, built by `models.state_names`
7. Ports: `-m tcp --dport X` for a single port or range, `-m multiport --dports X,Y,Z` for multiple
8. ICMP type: `--icmp-type X`, or `--icmpv6-type X` for ICMPv6
9. Rate limit: `-m limit --limit X --limit-burst Y` (only if limit_rate is set)
10. Comment: `-m comment --comment "X"`
11. Target: `-j DROP`, `-j DNAT --to-destination X`, `-g CHAIN`, or nothing

`state_names` is the inverse of `parse_conn_states`: it checks each flag with `.has()` and builds an array of state name strings, which are then joined with commas.

The `-m tcp` in step 7 looks superfluous, since `-p tcp --dport 80` works without it. It is not. After `-m multiport --sports 1000,2000`, iptables reads `--dport` as an abbreviation of `--dports`, and multiport rejects a second port list.

**`rule_to_nftables`**: Same conditional emission pattern, different syntax. The emission order follows nftables convention:

1. Interfaces: `iifname "X"` and/or `oifname "X"` with quoted values
2. Source: `ip saddr [!= ]address/cidr` using `!=` for negation instead of `!`, and `ip6 saddr` for IPv6
3. Destination: `ip daddr [!= ]address/cidr`
4. Conntrack: `ct state new,established,related,invalid` (lowercase, comma-separated)
5. Protocol together with its ports or types: `tcp dport 443`, `tcp dport { 80, 443 }`, `icmp type echo-request`, or `meta l4proto tcp` when there is nothing else to say about it
6. Rate limit: `limit rate X burst Y packets`
7. Log: `log prefix "X"` for a rule that logs and decides
8. Verdict: `accept`, `jump CHAIN`, `dnat to X`, or `counter` for a rule that only counts
9. Comment: `comment "X"`

The key structural difference from `rule_to_iptables` is step 5: in nftables, protocol and port are a single expression. `meta l4proto` is used for the bare protocol because it works in every table family. `ip protocol tcp` in an `ip6` table is an error.

Steps 6 to 8 have to come in this order, after everything that matches. Otherwise the limit counts, or the log shows, packets that the rule was not about.

---

## Display Module (display.v)

`src/display/display.v`

The display module does all the colored output with V's `term` package. It never touches parser, analyzer, or generator internals. It reads `models` types and `config` constants only.

**`paint`**: Applies one style to a text, and only when somebody can see it. Every other function in this file gets its colors from here:

```v
fn paint(style fn (string) string, text string) string {
	return if os.getenv(config.no_color_variable).len > 0 {
		text
	} else {
		term.colorize(style, text)
	}
}
```

`style` is a function from `term`, such as `term.bold` or `term.red`. Called directly, those functions always add escape codes, and a saved report would be full of sequences like `^[[1m`. `term.colorize` first checks whether stdout is a terminal, so `fwrule analyze rules.txt > report.txt` writes plain text. The environment variable `NO_COLOR` is a convention of many command line tools (see [no-color.org](https://no-color.org)): if it is set to anything but an empty text, there are no colors on a terminal either. In the other direction, V's `term` keeps the colors for `VCOLORS=always fwrule analyze rules.txt | less -R`.

**`print_banner`**: Draws a box using Unicode box-drawing characters in bold cyan. Shows the app name and `config.version`. The version number and the subtitle are dimmed.

**`print_heading`**: Prints the title of a section in bold. `main.v` calls it for the two sections of `analyze`, and the functions below for their own titles.

**`print_warnings`**: Prints the lines the parser skipped to stderr, so you still see them when you redirect the report into a file.

**`print_rule_table`**: Builds a fixed-width table using column constants from config (`col_num = 5`, `col_chain = 18`, `col_proto = 8`, `col_source = 22`, `col_dest = 22`, `col_ports = 16`, `col_action = 12`). The header line concatenates `pad_right` calls for each column label. A separator line of dashes repeats to the total width. Each rule gets one row with its 1-based index, chain, protocol, source, destination, ports, and colorized action, where a jump names its target. Everything else the rule asks for follows under "Other conditions" in a dimmed color, taken from `other_conditions`. Without it, `-i lo -j ACCEPT` would look like a rule that accepts everything.

The `format_addr` function unwraps the option type: if the address is `none` (no source or destination constraint), it returns `'*'`. Otherwise it calls `truncate` to fit the address within the column width. The `format_ports` function does the same for port lists, joining multiple ports with commas before truncation. The `colorize_action` function maps ACCEPT to `term.green`, DROP and REJECT to `term.red`, and LOG to `term.yellow`. Other actions are not colorized.

**`print_finding`**: Renders a single finding. The severity badge is wrapped in brackets and colored via `colorize_severity`: `[CRITICAL]` in bold red, `[WARNING]` in yellow, `[INFO]` in cyan. The title is bolded. Affected rule numbers are converted from 0-indexed (internal representation) to 1-indexed (user-facing) by `.map('${it + 1}')`. The suggestion line uses `config.sym_arrow` (a Unicode right arrow) as a prefix and green for the text, making actionable advice visually distinct from descriptive text.

**`print_findings`**: First counts findings by severity category (critical, warning, info), then prints a summary header with color-coded counts, then iterates each finding and prints it. If no findings exist, prints `config.sym_check` (a Unicode checkmark) in green with "No issues found".

**`print_summary`**: Shows the ruleset format, total rule count, chain count, and per-chain breakdown. Each chain entry shows its rule count and colorized default policy. A chain without rules is listed too, because its policy still decides about packets. The policy lookup uses `if p := rs.policies[key]` to handle chains without a policy (which get a dimmed dash character). The `Partial` line at the end lists the rules that have conditions in `unsupported`.

**`compare_rulesets`**: Compares two rulesets chain by chain and returns a `Difference`. `comparable_chains` turns each chain into a list of texts: the policy if it is not ACCEPT, then `Rule.str()` for every rule in order. An ACCEPT policy is left out because it changes nothing, so a file that does not mention `OUTPUT` equals one with `:OUTPUT ACCEPT`.

`split_by` compares two such lists. It takes the entries of one list, crosses out one matching entry of the other list for each, and returns what was found and what was not. Because every match is used up, a rule that appears twice on one side and once on the other is a difference. If the entries found on both sides do not come in the same order, the chain goes into `reordered`.

Two nftables files are also compared by hook, type, and priority of each chain and by the text of their sets. Chains are paired by their label, so `input` in one file equals `INPUT` in the other. If one of the files has both, each is paired with the chain of its own name. That way a diff of your firewall before and after fail2ban was started shows one added chain, and not a changed one.

If the formats differ, `iptables_key` gives each nftables chain the name of the iptables chain it corresponds to, and `in_family` removes the IP version that the iptables file has for all of its rules. A second chain with the same `iptables_key` is listed as `INPUT (name)` and never merged with the first. `is_iptables_chain` makes sure that a chain created by `iptables-nft` comes first, so comparing `iptables-save` with `nft list ruleset` on one host shows what nftables has on top. Put into one list, a chain that drops everything but SSH and a chain that accepts port 80 would look like a firewall that opens both ports, although the first chain drops port 80.

**`print_diff`**: Prints the result. Entries unique to left get a red `-` prefix. Entries unique to right get a green `+` prefix. Chains with the same rules in a different order are listed by name. If there is nothing to report, it prints "Rulesets are equivalent" with a green checkmark.

**Utility functions**: `pad_right` right-pads a string with spaces to a target width. If the string is already at or beyond the target width, it adds a single space, so a long chain name does not run into the next column. `truncate` cuts strings that exceed a maximum length and appends `...` as an ellipsis indicator. For maximum lengths of 3 or less, it skips the ellipsis and just truncates, since there would not be room for both content and the ellipsis marker.

---

## Testing

V test conventions: files end in `_test.v`, functions are prefixed with `test_`, and assertions use the `assert` keyword. No test framework is needed.

**Module-internal access.** Test files declare themselves in the same module as the code they test. `src/parser/parser_test.v` uses `module parser`, giving it access to private functions like `tokenize_iptables`. `src/analyzer/analyzer_test.v` uses `module analyzer` to directly call `find_shadowed_rules`, `match_is_superset`, `ports_overlap`, and other unexported functions. This is the same pattern as Go's `_test.go` files in the same package.

**Testdata files.** Tests use `@VMODROOT`, a compile-time constant that resolves to the directory containing `v.mod` (the project root). For example, `os.read_file(@VMODROOT + '/testdata/iptables_basic.rules')` loads fixture files with a path that works regardless of the current working directory.

**Running tests.** `v test src/` from the project root discovers and runs all `_test.v` files in parallel. The Justfile wraps this as `just test`. Individual test output with timing uses `just test-verbose`, which passes the `-stats` flag. Tests are designed to be fast: no external dependencies and no network calls. Everything reads from the testdata directory or uses text and structs written in the test. Only `cli_test.v` creates files. It builds the program, saves a few rulesets next to it in V's temporary directory, and removes all of it at the end.

**Test isolation.** Each test function constructs its own data and makes assertions. There are no test ordering dependencies, and the only setup is the build in `cli_test.v`. A test like `test_find_shadowed_rule` in `analyzer_test.v` creates two `Rule` structs with specific criteria, calls the private `find_shadowed_rules` function directly, and asserts the result has the expected severity and title.

**Parser tests** (`src/parser/parser_test.v`): Organized in three tiers.

The first tier is unit tests for each shared parse function. `parse_network_addr` is tested with plain IP (asserts `cidr == 32`), CIDR /8, CIDR /24, dotted netmasks, negated (asserts `negated == true`), and an IPv6 host (asserts `cidr == 128`). `parse_port_spec` covers single port, range (asserts `start == 1024` and `end == 65535`), nftables and open-ended ranges, service names, and negated. `parse_port_list` tests comma-separated parsing with and without spaces. The tests with `rejects_what_it_cannot_read` in their name feed the functions text like `10.0.0.0/33`, `65536`, and `nosuchport` and assert that each one is an error. `parse_protocol` verifies name parsing (tcp, udp, icmp), IANA number parsing (`'6'` -> tcp, `'17'` -> udp), and case insensitivity (`'TCP'` -> tcp). `parse_action` covers ACCEPT, DROP, REJECT, LOG, MASQUERADE. `parse_table` covers filter, nat, mangle. `parse_chain_type` checks standard types and the custom fallback. `parse_conn_states` verifies single state, multiple states, all four states, and case-insensitive input.

The second tier is format detection and tokenizer tests. `detect_format` is tested with iptables table headers, chain policies, rule lines with and without counters, nftables blocks, inputs starting with comments (verifies the comment is skipped) or with statements such as `flush ruleset`, and text that contains no ruleset (asserts an error). The tokenizer tests cover basic splitting (8 tokens from a simple rule), double-quoted strings with embedded spaces (verifies `"DROPPED: "` becomes `DROPPED: ` with space preserved and quotes stripped), an apostrophe that does not quote anything (verifies `don't` stays one word and `'my rule'` becomes two), an empty string, and escaped quotes. `tokenize_nft` has its own, for comments, quoted text, negation, and braces that do not match.

The third tier is integration tests loading real testdata files. `test_parse_iptables_basic_rule_count` loads `iptables_basic.rules` and asserts 9 rules. `test_parse_iptables_basic_policies` checks that INPUT is DROP, FORWARD is DROP, OUTPUT is ACCEPT. `test_parse_iptables_basic_ssh_rule` verifies the SSH rule has protocol TCP, one destination port of 22, and action ACCEPT. `test_parse_iptables_basic_conntrack` checks that the conntrack rule has both `.established` and `.related` states set. `test_parse_nftables_basic_rule_count` loads `nftables_basic.rules` and asserts 8 rules. Complex file tests verify multiport rules from `iptables_complex.rules`, rate limit extraction, and NAT table MASQUERADE rules. The tests after them each parse a few lines written in the test itself, for one detail of the format at a time: a goto, a user-defined chain, a rule inserted with `-I`, packet counters, a policy on its own line, a limit with a burst, a statement that only applies to IPv6.

**Analyzer tests** (`src/analyzer/analyzer_test.v`): The most comprehensive test file, organized into detection tests, helper function tests, and optimizer tests.

Detection tests use manually constructed `Rule` structs to test each pass in isolation. `test_find_shadowed_rule` creates a broad TCP rule (no port filter) and a narrow TCP/port-80 rule, calls `find_shadowed_rules` directly, and asserts one CRITICAL finding with "Shadowed" in the title. `test_find_contradiction` creates two rules with overlapping criteria (TCP port 80 from 192.168.1.0/24 with ACCEPT vs TCP port 80 to 10.0.0.0/8 with DROP), asserts one WARNING finding. `test_find_duplicate` passes the same rule twice, asserts one WARNING. `test_find_redundant` uses a broad TCP/ACCEPT and narrow TCP-port-80/ACCEPT, asserts one INFO finding. `test_disjoint_rules_are_never_in_conflict` pairs an ACCEPT for TCP port 53 with a rule for the same port over UDP and with a rule for TCP port 54, runs `analyze_conflicts` on a full `Ruleset`, and asserts that there is no finding. It does this with equal and with opposing actions, because a wrong comparison shows up as a redundant rule in one case and as a shadowed rule in the other. This test is important because it validates that rules on different protocols or ports are not falsely flagged.

Helper function tests exercise the building blocks. `matches_overlap` is tested with: same protocol and port (overlaps), different protocols (does not overlap), `.all` protocol (overlaps with anything), non-overlapping ports (tcp/80 vs tcp/443), empty port list matching everything. `match_is_superset` is tested with: broader criteria covering narrower, narrower criteria not covering broader, `.all` protocol as superset of specific, CIDR containment via 10.0.0.0/8 containing 10.1.2.0/24, CIDR non-containment via 10.0.0.0/24 not containing 172.16.0.0/24. `test_rules_are_disjoint_only_if_a_condition_proves_it` covers the pairs for which neither `matches_overlap` nor `are_disjoint` may answer yes.

`criteria_equal` tests: identical criteria, different ports, different protocol, matching addresses, `none` vs `some` address. `actions_conflict` tests: accept/drop (true), accept/reject (true), drop/accept (true), accept/accept (false), drop/drop (false), drop/reject (false). Port helpers: `ports_overlap` for same port, different ports, range containing single, empty lists. `ports_is_superset` for empty outer (superset), empty inner (not superset), range covering single, single not covering other, neighboring ranges covering the range they form, and negated lists. Address helpers: `addr_is_superset` with broader CIDR, `none` outer (always superset), `none` inner (not superset), both `none` (true).

Optimizer tests: `test_find_mergeable_ports` creates three TCP rules on ports 80, 443, 8080 with same protocol/source/dest/action, asserts one finding suggesting merge. `test_find_missing_rate_limits_ssh` creates one TCP/22 ACCEPT rule without rate limiting, asserts one WARNING finding. `test_find_missing_conntrack_empty` passes empty inputs, asserts no findings (edge case guard). `test_opt_str_equal_*` tests verify the optional string equality helper with both-none, same-value, different-value, and one-none cases.

**Generator tests** (`src/generator/generator_test.v`): Tests the hardened template in both formats. The testing strategy for generators is string containment: generate the output and assert that specific substrings appear. This verifies that the right rules are present without being brittle to exact whitespace or ordering within sections.

iptables hardened tests verify: default deny policies (checks for `:INPUT DROP` and `:FORWARD DROP`), loopback rules (checks for `-A INPUT -i lo -j ACCEPT`), conntrack (checks for `--ctstate ESTABLISHED,RELATED -j ACCEPT` and `--ctstate INVALID -j DROP`), SSH with a rate limit per source (checks that the one rule for port 22 has `--hashlimit-upto 3/minute`, `--hashlimit-burst 5`, and `--hashlimit-mode srcip`), HTTP/HTTPS ports, anti-spoofing for all three RFC 1918 ranges (individually checks `-s 10.0.0.0/8`, `-s 172.16.0.0/12`, `-s 192.168.0.0/16`), ICMP rate limiting, logging prefix, final DROP as the last INPUT rule (scans for the last `-A INPUT` line and asserts it equals `-A INPUT -j DROP`), COMMIT markers, DNS dual-protocol (checks both `-p tcp --dport 53` and `-p udp --dport 53`), NTP UDP-only (checks `-p udp --dport 123`), and custom interface name (passes `'ens192'` and checks for `-i ens192`).

nftables hardened tests verify: table/chain structure, that the file deletes its own table first and nothing else, conntrack syntax (checks `ct state established,related accept`), SSH rate limit per source for IPv4 and IPv6, the ICMPv6 and DHCPv6 rules, anti-spoofing (checks `ip saddr 10.0.0.0/8 drop`), loopback (checks `iifname "lo" accept`), DNS dual-protocol.

Two tests cover the service list in both formats: every name in `config.service_ports` produces a rule for its port, and any other name is an error that names it.

`rule_to_iptables` unit tests: Each test constructs a `Rule` struct with specific criteria and asserts the output string contains the expected flags. TCP port test checks for `-A INPUT`, `-p tcp`, `--dport 80`, `-j ACCEPT`. Negated source test checks for `! -s 10.0.0.0/8`. Multiport test checks for `-m multiport --dports`.

`rule_to_nftables` unit tests: Same pattern with nftables syntax. Negated source checks for `!= 10.0.0.0/8` (nftables negation syntax). Multiport set checks for `tcp dport {` with both port numbers present. Log with prefix checks that `log prefix "DROPPED: "` appears as a single expression.

Export integration tests: `test_export_ruleset_iptables` creates a minimal `Ruleset` with one rule and one policy, exports it, and checks the output contains `*filter`, `:INPUT DROP`, `-A INPUT`, and `COMMIT`. `test_export_ruleset_nftables` does the same and checks for `table ip filter`, `chain input`, `tcp dport 80`. `test_export_empty_ruleset` verifies that an empty ruleset gives an empty text in both formats. The last group is about rules that do not map one to one: `test_long_port_set_is_split_at_the_multiport_limit` checks that 14 ports and a range become two rules, and `test_split_rule_cannot_share_a_rate_limit` checks that a limited rule with two ICMP types is an error.

**Round trip tests** (`src/roundtrip_test.v`): The tests above build a struct by hand or stop after parsing, so none of them notices when the parser stores a condition that the exporter then forgets. These start with text and end with text, findings, or a `Difference`. They live in `module main`, because that is the only place that imports parser, analyzer, generator, and display together.

`test_iptables_fixtures_survive_the_trip_through_nftables` converts every iptables fixture to nftables and back and compares all `MatchCriteria`. `test_iptables_condition_outside_the_model_is_never_dropped` and its nftables counterpart take a list of rules such as `-m iprange --src-range ...` or `fib daddr type local accept` and assert three things for each: an export to the same format still contains the rule, a conversion is refused, and the analyzer does not mistake the rule for a wider one. If you teach the parser a new match, remove its line from that list and add one to `test_every_match_field_reaches_nftables`. `test_ruleset_equals_its_own_conversion` exports every fixture and a list of single rules to the other format, and expects `compare_rulesets` to find no difference between the original and the result. It fails when the exporter and the diff disagree about what a rule means.

Most tests for the optimizer's advice are here too, because the interesting cases take several rules and are easier to read as text. `test_reordering_never_moves_an_accept_above_a_rule_it_overlaps` puts different rules between an ACCEPT and the top of the chain and expects no suggestion. `test_ports_are_not_exposed_by_traffic_that_starts_on_the_host` puts the same ACCEPT for SSH into `OUTPUT`, behind two jumps from `OUTPUT`, and on the loopback interface. `test_diff_sees_a_change_in_every_part_of_a_rule` takes one rule with every kind of condition, changes one of them at a time, and expects a difference each time.

**Command line tests** (`src/cli_test.v`): Start the compiled program from a shell, the way you do. They catch what a function call cannot show: that `fwrule harden > new.rules` saves nothing but the ruleset and `fwrule analyze new.rules` can read it, that a ruleset can come from a pipe, that redirected output contains no escape codes, and which exit code a script gets for each kind of failure.
