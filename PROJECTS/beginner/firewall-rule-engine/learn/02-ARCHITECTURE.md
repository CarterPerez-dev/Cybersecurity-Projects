<!-- © AngelaMos | 2026 | 02-ARCHITECTURE.md -->

# Architecture

## System Overview

The tool reads a raw ruleset file (iptables-save or nft list ruleset output), converts it into an internal representation, and then does one of several things with it depending on which subcommand you ran. Here is the full picture:

```
                         ┌──────────────┐
                         │  Raw Ruleset │
                         │    (file)    │
                         └──────┬───────┘
                                │
                         ┌──────▼───────┐
                         │ detect_format│
                         └──────┬───────┘
                                │
                 ┌──────────────┼──────────────┐
                 │                             │
          ┌──────▼───────┐              ┌──────▼───────┐
          │parse_iptables│              │parse_nftables│
          └──────┬───────┘              └──────┬───────┘
                 │                             │
                 └──────────────┬──────────────┘
                                │
                         ┌──────▼───────┐
                         │   Ruleset    │
                         │ (internal)   │
                         └──────┬───────┘
                                │
          ┌─────────┬───────────┼───────────┬──────────┐
          │         │           │           │          │
   ┌──────▼──┐ ┌───▼────┐ ┌───▼────┐ ┌────▼───┐ ┌───▼────┐
   │ display │ │analyze │ │optimize│ │ export │ │  diff  │
   │  table  │ │conflict│ │suggest │ │ruleset │ │compare │
   └─────────┘ └───┬────┘ └───┬────┘ └────┬───┘ └───┬────┘
                   │           │           │         │
            ┌──────▼───────────▼──┐   ┌────▼───┐ ┌──▼─────┐
            │   print_findings    │   │ string │ │print_  │
            └─────────────────────┘   │ output │ │ diff   │
                                      └────────┘ └────────┘
```

Each CLI subcommand maps to a function in `main.v` that calls into one or more modules. No subcommand touches more than two or three modules. The `harden` command is the exception: it skips the parser entirely and goes straight to the generator.

| Command    | Modules used                       |
|------------|------------------------------------|
| `load`     | parser, display                    |
| `analyze`  | parser, analyzer, display          |
| `optimize` | parser, analyzer, display          |
| `harden`   | generator                          |
| `export`   | parser, generator                  |
| `diff`     | parser, display                    |


## Module Layout

In V, every directory under `src/` is a module. The module name matches the directory name. Files inside a module share the same namespace automatically, so `common.v`, `iptables.v`, and `nftables.v` all belong to `module parser` and can call each other's functions directly.

```
src/
├── main.v          (module main)
├── config/
│   └── config.v    (module config)
├── models/
│   └── models.v    (module models)
├── parser/
│   ├── common.v    (module parser)
│   ├── iptables.v  (module parser)
│   └── nftables.v  (module parser)
├── analyzer/
│   ├── conflict.v  (module analyzer)
│   └── optimizer.v (module analyzer)
├── generator/
│   ├── generator.v (module generator)
│   └── export.v    (module generator)
└── display/
    └── display.v   (module display)
```

The dependency graph:

```
                        ┌──────┐
                        │ main │
                        └──┬───┘
                           │
          ┌────────┬───────┼────────┬──────────┐
          │        │       │        │          │
      ┌───▼──┐ ┌──▼───┐ ┌─▼──┐ ┌──▼────┐ ┌───▼───┐
      │parser│ │analyz.│ │gen.│ │display│ │config │
      └──┬───┘ └──┬───┘ └─┬──┘ └──┬────┘ └───────┘
         │        │       │       │
         │     ┌──▼───┐   │    ┌──▼───┐
         ├────►│models │◄──┘   │models│
         │     └──┬───┘        └──┬───┘
         │        │               │
         ▼        ▼               ▼
      ┌──────┐ ┌──────┐       ┌──────┐
      │config│ │config│       │config│
      └──────┘ └──────┘       └──────┘
```

Three things to notice:

- `config` is the leaf. It imports nothing from the project. `models` imports only `config`.
- `parser`, `analyzer`, `generator`, and `display` never import each other. Zero cross-dependencies.
- `main` is the only module that imports everything. It is the composition root.

This means you can rewrite the entire nftables parser without touching the analyzer, or overhaul the display layer without the generator knowing. V enforces no circular imports at compile time, so this structure cannot accidentally degrade.


## Data Flow

### `load` command

```
fwrule load testdata/iptables_basic.rules

  read_input(path)
       │
       ▼
  detect_format(content)  ──►  RuleSource.iptables
       │
       ▼
  parse_iptables(content)
       │
       ├── iterate lines
       ├── "*filter"         → set current_table = .filter
       ├── ":INPUT DROP"     → chains << INPUT, policies["INPUT"] = .drop
       ├── "-A INPUT ..."    → tokenize → parse flags → Rule at the end
       ├── "-I INPUT 2 ..."  → the same → Rule at position 2 of its chain
       ├── anything else     → warnings << "line N ... was skipped"
       │
       ▼
  Ruleset { rules: [...], chains: [...], policies: {...}, source: .iptables }
       │
       ├── display.print_warnings(rs)
       ├── display.print_banner()
       ├── display.print_summary(rs)
       └── display.print_rule_table(rs)
```

`load_ruleset` in `main.v` covers the steps up to the `Ruleset`. `read_input` reads the file, or standard input if the path is `-`, and `parse_ruleset` auto-detects the format and dispatches to the right parser. The resulting `Ruleset` goes to the display module for rendering. Warnings go to stderr, so they stay visible when the output is redirected. If the input cannot be read, the program ends with exit code 2, and if it is not a ruleset, with exit code 1.

### `analyze` command

```
fwrule analyze testdata/iptables_conflicts.rules

  load_ruleset(path)  ──►  Ruleset
       │
       ├── analyzer.analyze_conflicts(rs)
       │       │
       │       ├── rs.rules_by_chain()  →  map[string][]int
       │       │
       │       └── for each chain:
       │              find_duplicates(rules, indices)
       │              find_shadowed_rules(rules, indices)
       │              find_contradictions(rules, indices)
       │              find_redundant_rules(rules, indices)
       │       │
       │       └──►  []Finding
       │
       ├── analyzer.suggest_optimizations(rs)
       │       │
       │       ├── find_default_accept(rs)   (whole-ruleset check)
       │       │
       │       ├── for each chain:
       │       │      find_mergeable_ports(rules, indices)
       │       │      suggest_reordering(rules, indices)
       │       │      find_missing_rate_limits(rules, indices)   (inbound chains)
       │       │      find_overly_permissive(rules, indices)     (inbound chains)
       │       │      find_missing_conntrack(rs, chain, indices) (built-in filter chains)
       │       │      find_unreachable_after_drop(rules, indices)
       │       │      find_redundant_terminal_drop(rules, indices, policies, chain)
       │       │
       │       └── find_missing_logging(rs)  (whole-ruleset check)
       │       │
       │       └──►  []Finding
       │
       ├── display.print_findings(conflicts)
       │   display.print_findings(optimizations)
       │
       └── a CRITICAL conflict → exit code 3
```

Two passes: conflict detection (things that are broken) then optimization analysis (things that could be better). Both return `[]Finding` that the display module renders with severity coloring. The exit code lets a script or a CI job stop when a rule can never match, without reading the text.

### `harden` command

```
fwrule harden -s ssh,http,https -f nftables

  flag.new_flag_parser(args)
       │
       ├── services = ["ssh", "http", "https"]
       ├── iface = "eth0", format = nftables
       ├── an argument that belongs to no flag → error, exit code 64
       │
       ▼
  generator.generate_hardened(services, iface, .nftables)
       │
       ├── a service that is not in config.service_ports → error, exit code 64
       ├── delete the old table (nftables only)
       ├── default-deny policy → loopback accept → conntrack
       ├── anti-spoofing (RFC 1918 on public iface)
       ├── ICMP: echo-request rate-limited, error messages accepted
       ├── ICMPv6 neighbor discovery and DHCPv6 (nftables only)
       ├── per-service rules from config.service_ports,
       │   SSH rate-limited per source address
       ├── drop logging → final drop
       │
       └──►  string (printed to stdout)
```

This is the only command that does not parse a file. It builds a ruleset from scratch using templates and the service-to-port mapping from `config.v`. Like `export`, it prints the ruleset and nothing else, not even the banner, because the output is meant to be saved and loaded: `fwrule harden > new.rules`. For the same reason a service name it does not know is an error. If you type `shh` and get a default-deny ruleset without a rule for SSH, it looks complete, and it locks you out as soon as you load it. A space in the list has the same effect: in `-s http ssh`, the shell hands over `ssh` as an argument of its own. `require_args` in `main.v` stops every command that is left with an argument it has no use for.

### `export` command

```
fwrule export testdata/iptables_basic.rules -f nftables

  load_ruleset(path)  ──►  Ruleset (source: .iptables)
       │
       ▼
  generator.export_ruleset(rs, .nftables)
       │
       ├── group chains by table
       ├── for each chain: header + policy, then rule_to_nftables per rule
       │
       ├──►  string (printed to stdout)
       └──►  error with one line per rule that cannot be converted
             (printed to stderr, exit code 3)
```

Each `Rule` struct carries enough information to be serialized into either format. The `rule_to_iptables` and `rule_to_nftables` functions read fields off the struct and reconstruct the target syntax. A condition the struct has no field for is kept as text in `criteria.unsupported`, and both functions return an error when they find one. There is no partial output, because a firewall that is missing one condition is worse than no file at all.

A rule that stays in its own format is not rebuilt. `export -f iptables` on an iptables file writes each rule from its `raw_text`, so nothing can get lost in between.

### `diff` command

```
fwrule diff old.rules new.rules

  load_ruleset(path1)  ──►  Ruleset (left)
  load_ruleset(path2)  ──►  Ruleset (right)
       │
       ▼
  display.print_diff(left, right)
       │
       ├── compare_rulesets(left, right)  →  Difference
       │       │
       │       ├── each chain → ["policy DROP", rule 1, rule 2, ...]  (both sides)
       │       ├── entries without a match on the other side → only_left, only_right
       │       └── the rest in another order → reordered
       │
       └── nothing in any of the three → "Rulesets are equivalent"
```

Every chain becomes an ordered list with its policy in front, and every rule becomes one line of text via `Rule.str()`. That text names everything that decides what the rule does: protocol, addresses, ports, verdict with its target, interfaces, states, ICMP types, rate limit, and the text of every condition the model has no field for. If one of them were missing, `-i lo -j ACCEPT` and `-j ACCEPT` would count as the same rule. Order matters just as much. The two orderings in [01-CONCEPTS.md](./01-CONCEPTS.md#first-match-wins) contain the same rules, and `diff` reports them as `Same rules in a different order: INPUT`.

The comparison looks at meaning, not at spelling. `-s 10.0.0.0/255.0.0.0` equals `-s 10.0.0.0/8`, `--dport ssh` equals `--dport 22`, and `-j REJECT` equals `-j REJECT --reject-with icmp-port-unreachable`, because the parser stores both forms the same way.

You can also compare an iptables file with an nftables file. The two sides then meet in iptables terms: an nftables chain is matched by its hook and type whatever its name is, `log ... drop` counts as a LOG rule followed by a DROP rule, a set of ICMP types counts as one rule per type, and a set with more ports than one `multiport` rule holds counts as several rules. `Rule.iptables_rules` does that splitting for the export as well. So the only differences between a ruleset and its own conversion are the ones `export` mentions in its notes, such as rules for IPv6. The sets and comments of an nftables table are left out of this comparison, since they do nothing on their own. If two nftables chains need the same iptables chain, only one is compared with it: the one that iptables would create itself, such as `INPUT` in `table ip filter`, or else the first. A packet has to pass both, so their rules cannot be read as one list, and everything in the other chain counts as a difference.


## Core Types

All types live in `src/models/models.v`. The parser produces them, the analyzer inspects them, the generator and display modules consume them.

### Ruleset

```
Ruleset {
    rules    []Rule                ordered list of all parsed rules
    chains   []Chain               every declared chain, with or without rules
    policies map[string]Action     chain key → default action ("INPUT" → .drop)
    objects  map[string][]string   nftables sets, maps and flags as raw text, per table
    warnings []string              lines the parser had to skip, or could not follow or place
    family   string                address family of an iptables file (ip or ip6)
    source   RuleSource            iptables or nftables
}
```

The top-level container. `rules` holds the rules of each chain in the order the kernel checks them. That is the order of the file, except that a line with `-I` goes to the head of its chain or to the position it names. `policies` maps chain keys to their default actions. The `rules_by_chain()` method groups rule indices by chain key so the analyzer can restrict comparisons to within a single chain. The `all_chains()` method returns the declared chains plus any chain that only appears in a rule.

### Chain

```
Chain {
    family   string    inet, ip, ip6, ... (empty for an iptables file)
    table    string    table name as written
    name     string    chain name as written
    label    string    name used in output, "INPUT" for a base chain called input
    hook     string    input, forward, ... (empty for a user-defined chain)
    kind     string    filter, nat, or route
    priority string    order among the chains on the same hook
}
```

A chain with a hook is a base chain: the kernel sends packets to it. A chain without one only runs when a rule jumps to it. nftables spells out hook, type, and priority in every base chain, and a chain that filters inbound traffic can have any name. iptables fixes all of it per table and name, so `iptables_chain` in `models.v` fills in the values the kernel uses, such as `nat` and `100` for `POSTROUTING` in the nat table.

`Chain.key()` and `Rule.chain_key()` return the same string for a chain and its rules: `INPUT` in a filter table, `nat INPUT` in the nat table, `ip6 INPUT` in an `ip6` table. Everything that looks up a chain uses this key, which keeps the policy of `nat INPUT` away from `INPUT`.

nftables tells `input` and `INPUT` apart, and one table can hold both. That happens on any host where you load your own `table ip filter` and a program such as fail2ban then adds rules through `iptables-nft`, which creates the uppercase chains. Your chain may drop by default while the other one accepts, so mixing them up would open the firewall on paper. If a table has both, each chain keeps its name as the label.

### Rule

```
Rule {
    family      string           address family of the table (nftables only)
    table       Table            filter, nat, mangle, raw, security
    table_name  string           table name (nftables only, where it is free text)
    chain       string           "INPUT", "FORWARD", or custom name
    chain_type  ChainType        parsed enum for known hooks
    action      Action           accept, drop, reject, log, jump, no_verdict, ...
    criteria    MatchCriteria    all match conditions (see below)
    target      string           chain a jump goes to, or an extension target
    is_goto     bool             the jump does not come back
    target_args string           arguments of the action, in nftables spelling
    log_args    ?string          set when the rule logs before its verdict
    line_number int              original line number in source file
    raw_text    string           unparsed original line
    source      RuleSource       which format this rule came from
}
```

Whether the input was iptables or nftables, every parsed rule becomes this same struct. `chain_type` defaults to `.custom` for user-defined chains. `action` defaults to `.no_verdict`: a rule without a target only counts packets, and treating it as an ACCEPT would open the firewall. `target_args` has one spelling for both formats, so `--log-prefix "DROPPED: "` and `log prefix "DROPPED: "` are both stored as `prefix "DROPPED: "`. `line_number` lets an export error name the line, and `raw_text` lets a rule keep its original form.

### MatchCriteria

```
MatchCriteria {
    ip_version        IpVersion      default: .any, see below
    protocol          Protocol       default: .all (matches everything)
    source            ?NetworkAddr   optional source CIDR
    destination       ?NetworkAddr   optional destination CIDR
    src_ports         []PortSpec     source port ranges
    dst_ports         []PortSpec     destination port ranges
    in_iface          ?string        input interface, "tun+" matches tun0, tun1, ...
    in_iface_negated  bool           matches every other input interface
    out_iface         ?string        output interface
    out_iface_negated bool           matches every other output interface
    states            ConnState      bitmask: new|established|related|invalid|untracked
    icmp_types        []string       ICMP type names
    limit_rate        ?string        rate limit (e.g., "3/minute")
    limit_burst       ?int           burst count
    comment           ?string        rule comment
    unsupported       []string       conditions without a field, as text
}
```

This is where V's option types (`?Type`) pay off. `source ?NetworkAddr` means "this rule might or might not constrain the source address." When `none`, the rule matches any source. When set, it matches only that network. This distinction is critical for superset/subset logic: `source = none` is a superset of `source = 10.0.0.0/8`, because "match anything" contains "match this network." An empty string or a zero address in place of `none` would be one more special case in every comparison.

The parser stores `-s 0.0.0.0/0` as `none` too. It says the same as no `-s` at all, and with one form for both, no check can treat an open rule as a restricted one because somebody wrote the address out.

`ip_version` is for `inet` tables, where a rule sees IPv4 and IPv6 packets. Some rules only match one of the two, and not all of them show it in an address:

| Rule in an `inet` table | Matches |
|-------------------------|---------|
| `tcp dport 22 accept` | IPv4 and IPv6 |
| `ip saddr 0.0.0.0/0 accept` | IPv4 |
| `ip protocol tcp drop` | IPv4 |
| `reject with icmp type port-unreachable` | IPv4 |
| `tcp dport 443 dnat ip6 to 2001:db8::5` | IPv6 |

Take a port forwarding for both versions: `tcp dport 443 dnat ip to 10.0.1.5` and then `tcp dport 443 dnat ip6 to 2001:db8::5`. Without this field the second rule would look unreachable behind the first, and the advice to remove it would cut off every IPv6 client. In an `ip` or `ip6` table and in an iptables file every packet has the same version, so the field stays `.any` there.

`unsupported` is what keeps the model honest. iptables has dozens of match extensions and nftables has more expressions than any struct this size can hold. If the parser dropped a condition it does not know, `-m iprange --src-range 203.0.113.5-203.0.113.9 -j ACCEPT` would turn into "accept everything." Instead the text goes into `unsupported`. The analyzer then never treats the rule as covering another one, the exporter refuses to convert it, and `load` prints the text at the end of the row, after the interfaces, states, and limits that have no column of their own.

### Finding

```
Finding {
    severity     Severity        info, warning, critical
    title        string          short label ("Shadowed rule detected")
    description  string          full explanation with rule numbers
    rule_indices []int           zero-based indices into Ruleset.rules
    suggestion   string          actionable fix
}
```

The output of both conflict detection and optimization analysis. `rule_indices` contains zero-based indices into `Ruleset.rules`, so the display layer can say "Rules 7, 8" without needing to hold rule objects.

### NetworkAddr and PortSpec

```
NetworkAddr {                PortSpec {
    address string               start   int
    cidr    int = 32             end     int = -1
    negated bool                 negated bool
}                            }
```

`NetworkAddr` stores an IP and prefix length. The `cidr` field defaults to 32 (a single host), and the parser sets 128 for an IPv6 address without a prefix. A dotted netmask such as `10.0.0.0/255.0.0.0` becomes a prefix length as well. The `negated` flag handles `!` prefixes in both iptables (`! -s 10.0.0.0/8`) and nftables (`ip saddr != 10.0.0.0/8`).

`PortSpec` stores a port or port range. A single port like 22 has `end = -1`, and `effective_end()` returns `start` in that case so range math works uniformly. A range like `1024:65535` has `start = 1024, end = 65535`, and so does the open-ended `1024:`.

`cidr_contains` and `port_range_contains` are the two containment primitives that the analyzer's entire superset/subset logic is built on.

### ConnState as a @[flag] enum

```
@[flag]
pub enum ConnState {
    new_conn       bit 0 → value 1
    established    bit 1 → value 2
    related        bit 2 → value 4
    invalid        bit 3 → value 8
    untracked      bit 4 → value 16
}
```

The `@[flag]` attribute makes this a bitfield. Each variant is a power of two, and a single `ConnState` value can represent multiple states at once. `ESTABLISHED,RELATED` is two bits set in one integer. The `set()`, `has()`, `all()`, and `is_empty()` methods are generated automatically by V.

This mirrors how the kernel's conntrack system actually works: connection states are bitmask flags, not mutually exclusive values. A packet in state `ESTABLISHED` is not also `NEW`, but a rule can match both `ESTABLISHED` and `RELATED` simultaneously. The bitfield makes subset checks in the analyzer trivial: `outer.states.all(inner.states)` is a single bitwise AND.


## Parser Design

The parser solves a two-format problem. iptables-save and nft list ruleset express the same firewall concepts but with completely different syntax.

### iptables parser (iptables.v)

iptables-save output is line-oriented. Every rule is one line with flag-value pairs:

```
-A INPUT -p tcp -s 10.0.0.0/8 --dport 22 -m conntrack --ctstate NEW -j ACCEPT
```

The parser works in two stages. `tokenize_iptables` splits on whitespace while respecting strings in double quotes, then the token iterator consumes flag-value pairs:

```
["-A", "INPUT", "-p", "tcp", "-s", "10.0.0.0/8", "--dport", "22", "-j", "ACCEPT"]
  │       │       │      │     │         │            │         │     │       │
  └─chain─┘       └proto─┘    └──source──┘            └──port───┘    └action─┘
```

The `!` operator belongs to the option right after it. The loop reads it together with that option, so in `! -i lo -s 127.0.0.0/8` it cannot end up on the address. At the file level, `parse_iptables` iterates all lines: `*filter` sets the current table, `:INPUT DROP [0:0]` declares a chain and its policy, `:DOCKER - [0:0]` declares a user-defined chain, `COMMIT` is skipped, and lines starting with `-A`/`-I` get fed to the rule parser. The packet counters that `iptables-save -c` puts in front of a rule (`[5:400] -A INPUT ...`) are removed first. Any other line becomes a warning.

`-A` adds a rule to the end of its chain and `-I` puts it at the head, or at the position it names. A block added with `-I` takes effect before an ACCEPT that is higher up in the file, so the parser inserts it where the kernel would and stores it in its `-A` form.

### nftables parser (nftables.v)

nftables output is block-structured with braces:

```
table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;
        ct state established,related accept
        tcp dport 22 accept
    }
}
```

Lines are the wrong unit here. A set can span ten lines, a whole chain can sit on one, and a `}` can close a set, a chain, or a table. So the file is split into tokens first, and `NftReader` walks over them. Its `statement` method returns everything up to the next newline or semicolon that is not inside braces, and its `block` method returns what is between a pair of braces. With those, each level of the file gets a function of its own:

```
parse_nftables            statements of the file: tables
    │
    ├── parse_nft_table   statements of a table: chains, sets, maps
    │       │
    │       └── parse_nft_chain   statements of a chain: hook, policy, rules
    │
    └── add_nft_chain     one call per chain block, after the last table
            │
            └── parse_nft_rule   expressions of one rule
```

The rules come last because a chain needs its label first, and whether `input` can be shown as `INPUT` depends on every other chain in the table. A table can be opened again further down in the file, so that is only known at the end.

A set or map is not a chain, so its text goes into `Ruleset.objects` and parsing continues after it. Everything in a chain that is not the hook, the policy, or a comment is a rule, which means no statement can disappear. An `include` or a `define` outside of a chain leaves a warning, because what it adds is missing from the `Ruleset`.

Inside a rule, one or two tokens name what is matched: `tcp dport`, `ip saddr`, `ct state`, `iifname`. The value that follows can be negated with `!=` and can be a single item or a set in braces. Keywords such as `accept`, `drop`, and `jump` set the action.

A few statements also restrict the rule without looking like a condition. nft compiles `reject with icmp type port-unreachable` in an `inet` table to "if this is IPv4, reject it," and `reject with tcp reset` to "if this is TCP, reject it." The parser adds those conditions to the rule. Otherwise a chain with an ACCEPT policy that ends in `reject with icmp ...` would look closed, although every IPv6 packet still gets through.

### Shared parsing layer (common.v)

Both parsers share functions from `common.v`: `parse_network_addr` (CIDR or netmask + negation), `parse_port_spec` (single ports, ranges, service names, negation), `parse_port_list` (comma-separated), `parse_protocol` (names and numbers to enum), `parse_action`, `parse_table`, `parse_chain_type`, and `parse_conn_states` (comma-separated states to bitfield). Text they cannot read is an error, never a default value.

The two formats meet in `store_condition`. Each parser translates its own syntax into a `Condition` (which field, which values, negated or not), and `store_condition` puts it into `MatchCriteria`:

```
--dports 80,443          ─┐
                          ├─►  Condition { dst_ports, ["80", "443"], false }  ─►  true
tcp dport { 80, 443 }    ─┘

ip saddr @blocklist      ───►  Condition { source, ["@blocklist"], false }    ─►  false
```

A `false` tells the parser to keep the original text in `unsupported`. An option or expression that has no field at all, such as `--src-range` or `fib daddr type local`, goes there directly. A field that is already taken also returns `false`. nftables allows `ip saddr 10.0.0.0/8 ip saddr != 10.0.0.5`, and overwriting the first condition with the second would change the rule.

That goes for a single bad value too. `-p esp` or `--dport nosuchport` marks one rule as partly read, and the rest of the file loads as usual.

`detect_format` looks for the first line that only one of the formats can have. A line that starts with `*`, `:`, `-A`, or `-I` means iptables, and one that starts with `table` means nftables. It skips any other line, because a config file for `nft -f` often begins with `flush ruleset`, a `define`, or an `include`. If no line gives the format away, the text is not a ruleset and the result is an error.


## Analyzer Design

### Pairwise comparison

The analyzer groups rules by chain via `rs.rules_by_chain()`, then compares every pair within each chain (N*(N-1)/2 comparisons per chain). Rules in different chains are never compared because the kernel evaluates each chain independently. That includes chains with the same name in different tables: the groups use the chain key, so `OUTPUT` and `nat OUTPUT` stay apart.

### Four conflict types

```
┌────────────────┬─────────────────────────────────────────────────────┐
│ Type           │ How it is detected                                  │
├────────────────┼─────────────────────────────────────────────────────┤
│ Shadowed       │ Rule A appears before rule B in the chain and ends  │
│                │ evaluation. A's criteria is a superset of B's. B    │
│                │ can never fire because A catches all its traffic    │
│                │ first.                                              │
├────────────────┼─────────────────────────────────────────────────────┤
│ Contradiction  │ Rules A and B are about the same addresses or       │
│                │ ports, overlap, and have opposing actions (one      │
│                │ accepts, one drops or rejects). A does not cover    │
│                │ all of B, or it would be shadowing instead.         │
├────────────────┼─────────────────────────────────────────────────────┤
│ Duplicate      │ Two rules have identical criteria AND the same      │
│                │ action with the same target. The second one is      │
│                │ dead weight.                                        │
├────────────────┼─────────────────────────────────────────────────────┤
│ Redundant      │ Rule A comes first, ends evaluation, and is a       │
│                │ superset of rule B with the same action, but they   │
│                │ are not exact duplicates. B is unnecessary but not  │
│                │ harmful.                                            │
└────────────────┴─────────────────────────────────────────────────────┘
```

"Ends evaluation" matters for LOG and jump rules. A LOG rule without conditions matches every packet, but every packet also goes on to the next rule, so it hides nothing.

### Superset/subset math

"Does rule A match every packet that rule B matches?" breaks down field by field.

**CIDR containment** converts IPs to 32-bit integers and compares prefixes via bit shifts:

```
outer = 10.0.0.0/8       inner = 10.1.2.0/24

ip_to_u32("10.0.0.0")  = 0x0A000000
ip_to_u32("10.1.2.0")  = 0x0A010200

shift = 32 - 8 = 24

0x0A000000 >> 24 = 0x0A
0x0A010200 >> 24 = 0x0A

Same prefix after shift → 10.0.0.0/8 contains 10.1.2.0/24
```

**Port range containment** is a simple bounds check:

```
outer = 1024:65535     inner = 8080:8443

outer.start (1024) <= inner.start (8080)  true
outer.end (65535)  >= inner.end (8443)    true

→ outer contains inner
```

A rule can also list several ports and ranges, and those have to be judged together. `1024:2047,2048:4095` covers `1500:3000`, although neither of the two ranges does so alone. `port_ranges_cover` therefore starts at the first port of the inner range and jumps from one covering range to the next until it reaches the end or a gap.

**Protocol hierarchy**: protocol `.all` is a superset of every specific protocol. If the outer rule matches `.all` and the inner matches `.tcp`, the outer covers everything the inner does. `ip_version` works the same way: `.any` covers `.ipv4` and `.ipv6`, and neither of those covers the other.

**Option type handling**: `none` (no constraint) is a superset of any specific value. `source = none` covers `source = 10.0.0.0/8` because "match anything" contains "match this network." If the outer has a specific address, the inner must also have one, and CIDR containment must hold.

**Negation** turns containment around. `! -s 10.0.0.0/8` covers a rule for `192.168.1.1` because the two networks do not touch, and it covers `! -s 10.0.0.0/7` because everything outside the larger network is also outside the smaller one. Addresses, ports, and interfaces all follow the same four cases, so `signed_superset` and `signed_overlap` in `conflict.v` hold them once.

**Limits and unknown conditions**: a rule with a rate limit lets the excess packets continue to the next rule, and a rule with text in `unsupported` matches less than its other fields say. Neither can be a superset of anything.

### Advice that is safe to follow

`optimizer.v` suggests merging rules and moving them up. Both change which rule a packet meets first, so each suggestion comes with a question: does it change what happens to any packet?

```
1. -i lo -j ACCEPT
2. -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
3. -s 203.0.113.0/24 -j DROP
4. -p tcp --dport 443 -j ACCEPT
```

Rule 4 handles a busy port and sits near the end. Above rule 3 it would be faster, and it would let the blocked network in. A rule can only pass another one if both have the same verdict or no packet can match both. `last_barrier` looks for the nearest rule above that fulfills neither. Here that is rule 3, right above rule 4, so there is nothing to suggest. If there is room in between, the suggestion says which rule has to stay ahead.

"No packet can match both" has to be certain. A rule with a condition the model cannot read might match anything its other fields allow, so `are_disjoint` answers no unless one of those fields rules it out. `find_contradictions` needs the opposite certainty before it reports an overlap. That is why `matches_overlap` is a function of its own and not just the negation of `are_disjoint`.

### Which chains a check looks at

An ACCEPT for port 22 is a hole in `INPUT` and normal in `OUTPUT`, where it lets the host connect to other machines. So the two checks for exposed ports only run for chains that inbound traffic goes through. For the built-in chains that follows from the hook. For a user-defined chain it depends on who jumps to it:

```
INPUT  ──jump──►  user-input   ──►  --dport 22 -j ACCEPT   checked
OUTPUT ──jump──►  user-output  ──►  --dport 22 -j ACCEPT   not checked
```

`inbound_chains` follows the jumps from every base chain, however many there are in a row. A chain that both sides use is checked. So is a chain without any jump to it, because the parser does not see a jump in a verdict map like `iifname vmap { "eth0" : jump world }`, and a missed hole is worse than a superfluous warning.

`find_default_accept` follows jumps too, but only those that every packet takes. It wants to know what happens to the packets no other rule has matched, and the rule that decides about them is often one jump away:

```
:INPUT ACCEPT
-A INPUT -j FIREWALL                              every packet goes to FIREWALL
-A FIREWALL -p tcp --dport 22 -j ACCEPT
-A FIREWALL -j REJECT                             so this closes INPUT
```

If the first rule of `FIREWALL` were `! -s 203.0.113.0/24 -j RETURN`, nearly all packets would come back to `INPUT` and be accepted by its policy, although the `REJECT` is still there. `catch_all` keeps track of that.

`find_missing_conntrack` runs for `INPUT`, `FORWARD`, and `OUTPUT` of the filter table. In the nat table its advice would be wrong. Those chains only see the first packet of a connection, so an ESTABLISHED rule there never matches. It follows jumps as well, and so does `find_missing_logging`. On a host with ufw, `INPUT` consists of six jumps. The ESTABLISHED rule is in `ufw-before-input`, and the rule that logs blocked packets is in `ufw-after-logging-input`.

### Why findings carry rule indices

Every `Finding` includes `rule_indices` pointing back to specific positions in `Ruleset.rules`. The display layer uses these to print "Rules: 7, 12" next to each finding without needing the `Rule` objects themselves.


## Generator Design

### Template-based hardened rulesets

`generate_hardened` dispatches to either `generate_iptables_hardened` or `generate_nftables_hardened`. Both build a string array line by line following the same logical template: default-deny policies, loopback accept, conntrack, anti-spoofing (RFC 1918 on public interface), rate-limited ICMP, per-service rules from `config.service_ports`, drop logging, and a final explicit DROP. DNS gets both TCP and UDP. NTP gets UDP only. Everything else gets TCP.

SSH gets a rate limit (`3/minute` burst 5) for every source address. A plain `limit` has one bucket for everybody. Internet scanners would keep it empty, and the administrator could not log in anymore. iptables counts per address with the `hashlimit` module, nftables with a dynamic set that holds one limit per address.

The nftables form differs in two more places, because nftables itself does:

- `table inet` filters IPv6 as well. A host with IPv6 finds its router and its neighbors through ICMPv6 messages, so a default-deny policy that does not let them in cuts it off. The template accepts those messages, the ICMPv6 errors, and answers from a DHCPv6 server. The iptables form covers IPv4 only.
- `nft -f` adds rules to a table that already exists, while `iptables-restore` replaces the table. The template starts with `table inet filter` and `delete table inet filter`, so loading a new version replaces the old one. The first line creates the table if it is missing, which keeps the second from failing. Other tables, such as the ones Docker creates, are not touched.

### Format export

`export_ruleset` in `export.v` goes through every chain and calls `rule_to_iptables` or `rule_to_nftables` to reconstruct the syntax:

```
Rule { protocol: .tcp, dst_ports: [PortSpec{22}], action: .accept }
    │
    ├── rule_to_iptables → "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"
    └── rule_to_nftables → "tcp dport 22 accept"
```

The export functions also handle structural elements: table headers, chain declarations with policies, and format-specific markers like `COMMIT` for iptables. They start from `all_chains()` and not from the rules, because `:FORWARD DROP` without a single rule still decides what happens to forwarded traffic.

The two formats do not line up one to one, and the exporter has to know where:

| iptables | nftables | What the exporter does |
|----------|----------|------------------------|
| One address family per file | Family per table | Writes `table ip` for `iptables-save` input and `table ip6` for `ip6tables-save` input. Going back, it leaves out rules that only match IPv6 and tables such as `ip6` or `bridge`, and `export_notes` names them |
| Hook and priority follow from table and chain | Written in every base chain | `POSTROUTING` in the nat table becomes `type nat hook postrouting priority 100` |
| One chain per hook in each table | Any number, with any name | Maps a chain by its hook, and refuses when two of them need the same iptables chain |
| `INPUT` is always the built-in chain, and `input` can be a chain of yours | The hook makes a base chain, not the name | Writes `INPUT` as `input`, unless the file has a user-defined chain of that name. Then both keep theirs |
| A table is always active | `flags dormant` switches a table off | Refuses such a table, because its rules would apply in iptables |
| LOG and DROP are two rules | `log prefix "x" drop` is one | Writes the LOG rule, then the DROP rule |
| One `--icmp-type` per rule, 15 ports per `multiport` | Sets of any size | Splits the rule, unless it has a rate limit that would then apply to each part. Neighboring ports are joined into ranges first, which often makes the split unnecessary |
| `REJECT --reject-with` names an ICMP or an ICMPv6 answer | `reject with icmpx` stands for either | Writes the ICMP answer |
| Checks address, interface, and protocol first, then the modules in the order they are written | Runs a rule from left to right | Writes a rate limit after all other conditions, and refuses a rule that has it earlier. The limit counts packets there that the rest of the rule does not match |
| `tun+` | `tun*` | Translates the wildcard. `iifname "tun+"` would load without an error and match none of the tunnels |


## Design Decisions

### Why V

V compiles to a native binary with zero runtime dependencies. You run `v .` and get a single executable. No interpreter, no VM, no shared libraries beyond libc. For a security tool that might run on locked-down servers, this matters. The `v.mod` file shows `dependencies: []`.

The syntax is deliberately simple. If you can read C, Go, or Python, you can read V immediately. Option types (`?Type`) give you null safety without Rust's ceremony. The `@[flag]` enum attribute gives you bitfield operations for free, mapping perfectly to how conntrack states work in the kernel.

### Why pairwise comparison instead of a decision tree or BDD

This is O(n^2), and there are faster approaches (decision trees, BDDs, interval trees). For the size of a real ruleset it does not matter. A chain with 100 rules has 4,950 pairs, and `fwrule analyze` is done after about 3 milliseconds, the start of the program included. With 1000 rules (extreme) it is about 500,000 pairs and a tenth of a second. If all of them are for the same port it takes half a second, because then every pair gets as far as the comparison of the addresses.

Those times are from a desktop CPU of 2023 with the optimized build that `just release` and `install.sh` make. The binary from `just build` compiles faster and takes three to five times as long to analyze 1000 rules.

More importantly, pairwise comparison produces findings referencing exactly two rules. "Rule 7 shadows rule 12" is immediately actionable. A BDD-based approach would need extra work to trace back to the specific rules involved.

### Why no external dependencies

The V standard library provides `os` (file I/O), `flag` (argument parsing), `term` (ANSI colors), and small helpers such as `strconv` (text to number) and `math.bits` (netmask to prefix length). That covers everything needed. External dependencies in security tools create supply chain risk. A single static binary can be dropped onto any Linux system and run immediately with no package manager involved.

### Why separate modules instead of a single file

You could put everything in one file. V would not care. But separate modules give you compiler-enforced boundaries (the parser cannot call display functions), independent test files (`v test src/parser/` runs parser tests in isolation), and navigability (conflict detection bug means look at `src/analyzer/conflict.v`).

Adding a new parser (for `ufw` rules, say) would require a new file in `src/parser/`, a new `RuleSource` variant, a new case in `detect_format`, and a new case in `parse_ruleset`. No changes needed in analyzer, generator, or display. They already operate on the `Ruleset` abstraction.
