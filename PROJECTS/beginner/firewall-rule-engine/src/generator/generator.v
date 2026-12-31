/*
©AngelaMos | 2026
generator.v

Hardened ruleset generation

generate_hardened builds a complete firewall ruleset from scratch using
these defaults: default-deny INPUT/FORWARD, loopback acceptance,
conntrack early in the chain, RFC 1918 anti-spoofing, rate-limited ICMP
and SSH, and a LOG rule before the final drop. SSH is limited per source
address (per /64 network for IPv6), because one limit for everybody lets
any stranger use it up and lock the administrator out. Services are
resolved through config.service_ports. A name that is not in there is an
error, because the ruleset would block that service without saying so.
The map only holds ports, so the protocol is decided here: DNS gets dual
tcp/udp rules, NTP gets udp-only, and any other service gets tcp. The
nftables form filters IPv6 as well, so it accepts the ICMPv6 and DHCPv6
messages a host needs to stay reachable, and it starts by deleting its
own table, because nft would otherwise add the rules to the ones already
loaded.

Key exports:
  generate_hardened - Builds a hardened ruleset string for given services and format

Connects to:
  config/config.v     - reads service_ports, private_ranges, rate-limit strings, ssh_limit_expiry,
                         ipv6_subnet_mask, icmpv6_accepted, link_local_v6, log_prefix_dropped
  models/models.v     - imports RuleSource
  generator/export.v  - sibling file, converts parsed rulesets instead of building one
  main.v              - called from cmd_harden
*/

module generator

import src.config
import src.models { RuleSource }

pub fn generate_hardened(services []string, iface string, fmt RuleSource) !string {
	unknown := services.filter(it !in config.service_ports)
	if unknown.len > 0 {
		return error('unknown service: ${unknown.join(', ')} (use ${config.service_ports.keys().join(', ')})')
	}
	return match fmt {
		.iptables { generate_iptables_hardened(services, iface) }
		.nftables { generate_nftables_hardened(services, iface) }
	}
}

fn generate_iptables_hardened(services []string, iface string) string {
	mut lines := []string{}
	lines << '*filter'
	lines << ':INPUT DROP [0:0]'
	lines << ':FORWARD DROP [0:0]'
	lines << ':OUTPUT ACCEPT [0:0]'
	lines << ''
	lines << '-A INPUT -i lo -j ACCEPT'
	lines << '-A OUTPUT -o lo -j ACCEPT'
	lines << ''
	lines << '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT'
	lines << '-A INPUT -m conntrack --ctstate INVALID -j DROP'
	lines << ''
	for cidr in config.private_ranges {
		lines << '-A INPUT -i ${iface} -s ${cidr} -j DROP'
	}
	lines << ''
	lines << '-A INPUT -p icmp --icmp-type echo-request -m limit --limit ${config.icmp_rate_limit} --limit-burst ${config.icmp_rate_burst} -j ACCEPT'
	lines << '-A INPUT -p icmp --icmp-type echo-reply -j ACCEPT'
	lines << '-A INPUT -p icmp --icmp-type destination-unreachable -j ACCEPT'
	lines << '-A INPUT -p icmp --icmp-type time-exceeded -j ACCEPT'
	lines << ''
	for svc in services {
		port := config.service_ports[svc]
		if svc == 'ssh' {
			lines << '-A INPUT -p tcp --dport ${port} -m conntrack --ctstate NEW -m hashlimit --hashlimit-upto ${config.ssh_rate_limit} --hashlimit-burst ${config.ssh_rate_burst} --hashlimit-mode srcip --hashlimit-htable-expire ${config.ssh_limit_expiry * 1000} --hashlimit-name ssh -j ACCEPT'
		} else if svc == 'dns' {
			lines << '-A INPUT -p tcp --dport ${port} -j ACCEPT'
			lines << '-A INPUT -p udp --dport ${port} -j ACCEPT'
		} else if svc == 'ntp' {
			lines << '-A INPUT -p udp --dport ${port} -j ACCEPT'
		} else {
			lines << '-A INPUT -p tcp --dport ${port} -j ACCEPT'
		}
	}
	lines << ''
	lines << '-A INPUT -m limit --limit 5/minute -j LOG --log-prefix "${config.log_prefix_dropped}"'
	lines << '-A INPUT -j DROP'
	lines << ''
	lines << 'COMMIT'
	return lines.join('\n')
}

fn generate_nftables_hardened(services []string, iface string) string {
	mut lines := []string{}
	lines << 'table inet filter'
	lines << 'delete table inet filter'
	lines << ''
	lines << 'table inet filter {'
	if 'ssh' in services {
		lines << source_set('ssh_v4', 'ipv4_addr')
		lines << source_set('ssh_v6', 'ipv6_addr')
	}
	lines << '    chain input {'
	lines << '        type filter hook input priority 0; policy drop;'
	lines << ''
	lines << '        iifname "lo" accept'
	lines << ''
	lines << '        ct state established,related accept'
	lines << '        ct state invalid drop'
	lines << ''
	for cidr in config.private_ranges {
		lines << '        iifname "${iface}" ip saddr ${cidr} drop'
	}
	lines << ''
	lines << '        icmp type echo-request limit rate ${config.icmp_rate_limit} burst ${config.icmp_rate_burst} packets accept'
	lines << '        icmp type { echo-reply, destination-unreachable, time-exceeded } accept'
	lines << ''
	lines << '        icmpv6 type echo-request limit rate ${config.icmp_rate_limit} burst ${config.icmp_rate_burst} packets accept'
	lines << '        icmpv6 type { ${config.icmpv6_accepted.join(', ')} } accept'
	lines << '        ip6 saddr ${config.link_local_v6} udp dport ${config.port_dhcpv6_client} accept'
	lines << ''
	for svc in services {
		port := config.service_ports[svc]
		if svc == 'ssh' {
			limit := 'limit rate ${config.ssh_rate_limit} burst ${config.ssh_rate_burst} packets'
			lines << '        tcp dport ${port} ct state new update @ssh_v4 { ip saddr ${limit} } accept'
			lines << '        tcp dport ${port} ct state new update @ssh_v6 { ip6 saddr & ${config.ipv6_subnet_mask} ${limit} } accept'
		} else if svc == 'dns' {
			lines << '        tcp dport ${port} accept'
			lines << '        udp dport ${port} accept'
		} else if svc == 'ntp' {
			lines << '        udp dport ${port} accept'
		} else {
			lines << '        tcp dport ${port} accept'
		}
	}
	lines << ''
	lines << '        limit rate 5/minute log prefix "${config.log_prefix_dropped}"'
	lines << '        drop'
	lines << '    }'
	lines << ''
	lines << '    chain forward {'
	lines << '        type filter hook forward priority 0; policy drop;'
	lines << '    }'
	lines << ''
	lines << '    chain output {'
	lines << '        type filter hook output priority 0; policy accept;'
	lines << '    }'
	lines << '}'
	return lines.join('\n')
}

fn source_set(name string, address_type string) []string {
	return [
		'    set ${name} {',
		'        type ${address_type}',
		'        flags dynamic',
		'        timeout ${config.ssh_limit_expiry}s',
		'    }',
		'',
	]
}
