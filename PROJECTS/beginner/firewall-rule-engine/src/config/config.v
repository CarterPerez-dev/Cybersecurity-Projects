/*
©AngelaMos | 2026
config.v

Application-wide constants for ports, limits, display, and exit codes

Centralizes every magic number and string the tool uses. Well-known
ports and service_ports drive the hardened ruleset generator so adding a
new service is a one-line map entry. service_names is a different map: it
holds the names a rule file can use in place of a port number. Rate-limit
defaults (ssh_rate_limit, icmp_rate_limit) match common CIS and NIST
hardening baselines. private_ranges lists RFC 1918 CIDR blocks used for
anti-spoofing rules, and icmpv6_accepted the messages without which IPv6
stops working. builtin_chains and the priority maps say where the kernel
runs each iptables chain, which nftables needs spelled out. The name maps
hold the words that iptables and nftables write differently for the same
thing. Column widths and Unicode symbols control the terminal table
layout in the display module.

Key exports:
  version, app_name         - Binary identity
  exit_success .. exit_usage_error - Process exit codes
  stdin_path, read_chunk_size - Name of standard input as a file argument, bytes per read
  port_ssh .. port_dhcpv6_client - Well-known port constants
  sensitive_ports, brute_force_ports, high_traffic_ports - Ports the optimizer looks for
  leading_rules             - How many rules count as the top of a chain, where the conntrack rule
                              belongs and no rule is told to move
  private_ranges            - RFC 1918 CIDR blocks for spoofing checks
  loopback_iface            - Interface that only carries traffic of the host itself
  ssh_rate_limit, icmp_rate_limit - Default rate-limit strings
  ssh_limit_expiry          - Seconds a source address stays in the SSH limiter
  icmpv6_accepted           - ICMPv6 messages every IPv6 host needs
  service_ports             - Service name to port number map
  service_names             - IANA service name to port number map
  builtin_chains            - Built-in chains of each iptables table
  table_priorities, nat_priorities - Netfilter priority of each built-in chain
  nft_priorities, nft_bridge_priorities - Number behind each priority name of nftables, which is
                              another one in a bridge table
  iptables_modules          - Match modules whose options the parser can store
  nft_families, ipv4_families - Address families a table can have, and those that carry IPv4
  ipv4_statements, ipv6_statements - Start of each nftables statement that applies to one IP
                              version only
  nft_resets                - Words that start a statement which clears old rules
  nft_unfollowed            - Words that start a statement whose effect the parser does not follow
  nft_transports            - Protocols whose fields nftables can match
  nft_separators            - Tokens that end an nftables statement
  nft_statements            - Words that start an nftables statement
  nft_order_sensitive       - Statements whose position in a rule changes what they count
  nft_comment_max, iptables_name_max - Longest comment and longest chain name each tool loads
  icmp_type_names, icmpv6_type_names - ICMP type number to name maps
  source_conditions, limit_conditions, excess_conditions - Text that tells what an unsupported
                              condition is about
  reject_reasons            - nftables reject reason to iptables name map
  icmpx_answers             - What "reject with icmpx" sends to a packet of each address family
  log_levels                - nftables log levels, indexed by syslog number
  default_limit_rate .. default_queue - What both tools assume when a rule does not say
  limit_units               - Time units a rate limit can use
  col_num .. col_action     - Terminal table column widths
  sym_check .. sym_bullet   - Unicode glyphs for display
  no_color_variable         - Environment variable that turns colors off

Connects to:
  models/models.v        - reads prefix lengths, builtin_chains, priority maps, multiport_max,
                            icmpx_answers, default_limit_burst
  parser/common.v        - reads port_max, service_names, limit_units, ICMP type names, defaults
  parser/iptables.v      - reads iptables_modules, reject_reasons, log_levels, limit defaults,
                            default_queue
  parser/nftables.v      - reads nft_families, ipv4_statements, ipv6_statements, nft_resets,
                            nft_unfollowed, nft_transports, nft_separators, nft_statements,
                            nft_order_sensitive, default_limit_burst, default_queue
  analyzer/conflict.v    - reads port_max
  analyzer/optimizer.v   - reads port lists, leading_rules, rate-limit defaults, multiport_max,
                            loopback_iface, builtin_chains, source_conditions, limit_conditions,
                            excess_conditions
  generator/generator.v  - reads service_ports, private_ranges, rate-limit strings, ssh_limit_expiry,
                            ipv6_subnet_mask, icmpv6_accepted, link_local_v6, log prefixes
  generator/export.v     - reads builtin_chains, reject_reasons, log_levels, ipv4_families,
                            nft_statements, nft_transports, nft_comment_max, iptables_name_max
  display/display.v      - reads column widths, Unicode symbols, version, no_color_variable,
                            nft_unfollowed
  main.v                 - reads app_name, version, exit codes, stdin_path, read_chunk_size,
                            service_ports and the defaults of harden
*/

module config

pub const version = '1.0.0'

pub const app_name = 'fwrule'

pub const exit_success = 0

pub const exit_parse_error = 1

pub const exit_file_error = 2

pub const exit_analysis_error = 3

pub const exit_usage_error = 64

pub const stdin_path = '-'

pub const read_chunk_size = 4096

pub const port_max = 65535

pub const port_ssh = 22

pub const port_dns = 53

pub const port_http = 80

pub const port_https = 443

pub const port_smtp = 25

pub const port_ntp = 123

pub const port_mysql = 3306

pub const port_postgresql = 5432

pub const port_redis = 6379

pub const port_dhcpv6_client = 546

pub const sensitive_ports = [port_ssh, port_mysql, port_postgresql, port_redis]

pub const brute_force_ports = [port_ssh]

pub const high_traffic_ports = [port_http, port_https, port_dns]

pub const leading_rules = 3

pub const cidr_max_v4 = 32

pub const cidr_max_v6 = 128

pub const private_ranges = [
	'10.0.0.0/8',
	'172.16.0.0/12',
	'192.168.0.0/16',
]

pub const loopback_v4 = '127.0.0.0/8'

pub const loopback_v6 = '::1/128'

pub const link_local_v6 = 'fe80::/10'

pub const multiport_max = 15

pub const loopback_iface = 'lo'

pub const default_iface = 'eth0'

pub const default_services = ['ssh', 'http', 'https']

pub const ssh_rate_limit = '3/minute'

pub const ssh_rate_burst = 5

// Seconds a source address is remembered. This has to be longer than an empty
// bucket needs to fill up again (5 packets at 3 per minute take 100 seconds),
// or a source that waits for it to expire gets a full burst early.
pub const ssh_limit_expiry = 120

pub const ipv6_subnet_mask = 'ffff:ffff:ffff:ffff::'

pub const icmp_rate_limit = '1/second'

pub const icmp_rate_burst = 5

pub const icmpv6_accepted = ['destination-unreachable', 'packet-too-big', 'time-exceeded',
	'parameter-problem', 'mld-listener-query', 'nd-router-advert', 'nd-neighbor-solicit',
	'nd-neighbor-advert']

pub const default_limit_rate = '3/hour'

pub const default_limit_burst = 5

pub const limit_units = ['second', 'minute', 'hour', 'day']

pub const log_prefix_dropped = 'DROPPED: '

pub const log_prefix_rejected = 'REJECTED: '

pub const log_levels = ['emerg', 'alert', 'crit', 'err', 'warn', 'notice', 'info', 'debug']

pub const default_log_level = 'warn'

pub const default_reject_reason = 'port-unreachable'

pub const default_queue = '0'

pub const builtin_chains = {
	'filter':   ['INPUT', 'FORWARD', 'OUTPUT']
	'nat':      ['PREROUTING', 'INPUT', 'OUTPUT', 'POSTROUTING']
	'mangle':   ['PREROUTING', 'INPUT', 'FORWARD', 'OUTPUT', 'POSTROUTING']
	'raw':      ['PREROUTING', 'OUTPUT']
	'security': ['INPUT', 'FORWARD', 'OUTPUT']
}

pub const table_priorities = {
	'raw':      -300
	'mangle':   -150
	'filter':   0
	'security': 50
}

pub const nat_priorities = {
	'PREROUTING':  -100
	'OUTPUT':      -100
	'INPUT':       100
	'POSTROUTING': 100
}

pub const nft_priorities = {
	'raw':      -300
	'mangle':   -150
	'dstnat':   -100
	'filter':   0
	'security': 50
	'srcnat':   100
}

pub const nft_bridge_priorities = {
	'dstnat': -300
	'filter': -200
	'out':    100
	'srcnat': 300
}

pub const iptables_modules = ['tcp', 'udp', 'sctp', 'icmp', 'icmp6', 'conntrack', 'state',
	'multiport', 'limit', 'comment']

pub const nft_families = ['inet', 'ip', 'ip6', 'arp', 'bridge', 'netdev']

pub const ipv4_families = ['', 'ip', 'inet', 'netdev']

pub const ipv4_statements = ['ip ', 'icmp ', 'reject with icmp ', 'dnat ip ', 'snat ip ']

pub const ipv6_statements = ['ip6 ', 'icmpv6 ', 'reject with icmpv6 ', 'dnat ip6 ', 'snat ip6 ']

pub const nft_resets = ['flush', 'delete', 'destroy']

pub const nft_unfollowed = ['include', 'define', 'redefine', 'undefine']

pub const nft_transports = ['tcp', 'udp', 'sctp', 'icmp', 'icmpv6']

pub const nft_separators = ['\n', ';']

pub const nft_statements = ['accept', 'drop', 'reject', 'return', 'continue', 'jump', 'goto', 'queue',
	'log', 'limit', 'counter', 'comment', 'snat', 'dnat', 'masquerade', 'redirect']

pub const nft_order_sensitive = ['limit', 'log']

pub const nft_comment_max = 128

pub const iptables_name_max = 28

pub const icmp_type_max = 255

pub const icmp_type_names = {
	'0':  'echo-reply'
	'3':  'destination-unreachable'
	'4':  'source-quench'
	'5':  'redirect'
	'8':  'echo-request'
	'9':  'router-advertisement'
	'10': 'router-solicitation'
	'11': 'time-exceeded'
	'12': 'parameter-problem'
	'13': 'timestamp-request'
	'14': 'timestamp-reply'
	'17': 'address-mask-request'
	'18': 'address-mask-reply'
}

pub const icmpv6_type_names = {
	'1':   'destination-unreachable'
	'2':   'packet-too-big'
	'3':   'time-exceeded'
	'4':   'parameter-problem'
	'128': 'echo-request'
	'129': 'echo-reply'
	'130': 'mld-listener-query'
	'131': 'mld-listener-report'
	'132': 'mld-listener-done'
	'133': 'nd-router-solicit'
	'134': 'nd-router-advert'
	'135': 'nd-neighbor-solicit'
	'136': 'nd-neighbor-advert'
	'137': 'nd-redirect'
	'143': 'mld2-listener-report'
}

pub const source_conditions = ['-s ', 'src', 'source', 'saddr']

pub const limit_conditions = ['hashlimit', 'connlimit', 'hitcount', 'limit rate', 'ct count']

pub const excess_conditions = ['hashlimit-above', 'connlimit-above', 'hitcount', 'rate over',
	'count over']

pub const reject_reasons = {
	'icmp type net-unreachable':    'icmp-net-unreachable'
	'icmp type host-unreachable':   'icmp-host-unreachable'
	'icmp type port-unreachable':   'icmp-port-unreachable'
	'icmp type prot-unreachable':   'icmp-proto-unreachable'
	'icmp type net-prohibited':     'icmp-net-prohibited'
	'icmp type host-prohibited':    'icmp-host-prohibited'
	'icmp type admin-prohibited':   'icmp-admin-prohibited'
	'icmpv6 type no-route':         'icmp6-no-route'
	'icmpv6 type addr-unreachable': 'icmp6-addr-unreachable'
	'icmpv6 type port-unreachable': 'icmp6-port-unreachable'
	'icmpv6 type admin-prohibited': 'icmp6-adm-prohibited'
	'tcp reset':                    'tcp-reset'
}

pub const icmpx_answers = {
	'ip':  {
		'with icmpx type no-route':         'with icmp type net-unreachable'
		'with icmpx type host-unreachable': 'with icmp type host-unreachable'
		'with icmpx type admin-prohibited': 'with icmp type admin-prohibited'
	}
	'ip6': {
		'with icmpx type no-route':         'with icmpv6 type no-route'
		'with icmpx type host-unreachable': 'with icmpv6 type addr-unreachable'
		'with icmpx type admin-prohibited': 'with icmpv6 type admin-prohibited'
	}
}

pub const col_num = 5

pub const col_chain = 18

pub const col_proto = 8

pub const col_source = 22

pub const col_dest = 22

pub const col_ports = 16

pub const col_action = 12

pub const sym_check = '\u2713'

pub const sym_cross = '\u2717'

pub const sym_warn = '\u26A0'

pub const sym_arrow = '\u2192'

pub const sym_bullet = '\u2022'

pub const no_color_variable = 'NO_COLOR'

pub const service_ports = {
	'ssh':   22
	'dns':   53
	'http':  80
	'https': 443
	'smtp':  25
	'ntp':   123
	'ftp':   21
	'mysql': 3306
	'pg':    5432
	'redis': 6379
}

pub const service_names = {
	'ftp-data':      20
	'ftp':           21
	'ssh':           22
	'telnet':        23
	'smtp':          25
	'domain':        53
	'bootps':        67
	'bootpc':        68
	'tftp':          69
	'http':          80
	'www':           80
	'kerberos':      88
	'pop3':          110
	'sunrpc':        111
	'ntp':           123
	'netbios-ns':    137
	'netbios-dgm':   138
	'netbios-ssn':   139
	'imap':          143
	'imap2':         143
	'snmp':          161
	'snmp-trap':     162
	'bgp':           179
	'ldap':          389
	'https':         443
	'microsoft-ds':  445
	'submissions':   465
	'isakmp':        500
	'syslog':        514
	'submission':    587
	'ldaps':         636
	'domain-s':      853
	'rsync':         873
	'imaps':         993
	'pop3s':         995
	'openvpn':       1194
	'ms-sql-s':      1433
	'radius':        1812
	'nfs':           2049
	'mysql':         3306
	'ms-wbt-server': 3389
	'ipsec-nat-t':   4500
	'sip':           5060
	'mdns':          5353
	'postgresql':    5432
	'redis':         6379
	'http-alt':      8080
}
