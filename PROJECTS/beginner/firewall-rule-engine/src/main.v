/*
©AngelaMos | 2026
main.v

CLI entry point with command dispatch and ruleset loading

Parses the first positional argument as a subcommand and fans out to the
appropriate handler. Every command that takes a ruleset reads it through
load_ruleset, from a file or from standard input, and parse_ruleset picks the
parser after parser.detect_format has looked at the text. harden and export use
V's flag module for option parsing (--services, --iface, --format). They print
the ruleset and nothing else on stdout, so it can be saved to a file and loaded.
The commands load, analyze, optimize and diff print through the display module
so output formatting is consistent. The exit code tells a script what happened:
require_args ends the program when an argument is missing or left over,
load_ruleset when the input cannot be read or is not a ruleset, analyze when it
has found a CRITICAL conflict, and export when it refuses a rule.

Key exports:
  main          - Entry point, dispatches to cmd_* handlers
  load_ruleset  - Reads and parses a ruleset, or ends the program with the fitting exit code
  parse_ruleset - Auto-detects the format of a text and returns a Ruleset

Connects to:
  config/config.v       - exit codes, app_name, version, stdin_path, read_chunk_size, service_ports,
                           default_services, default_iface
  models/models.v       - Ruleset, RuleSource for format selection in harden/export
  parser/common.v       - detect_format for auto-detection
  parser/iptables.v     - parse_iptables for iptables input
  parser/nftables.v     - parse_nftables for nftables input
  analyzer/conflict.v   - analyze_conflicts for the analyze command
  analyzer/optimizer.v  - suggest_optimizations for analyze/optimize commands
  generator/generator.v - generate_hardened
  generator/export.v    - export_ruleset, export_notes
  display/display.v     - print_banner, print_heading, print_warnings, print_summary, print_rule_table,
                           print_findings, print_diff
*/

module main

import os
import flag
import src.config
import src.models
import src.parser
import src.analyzer
import src.generator
import src.display

fn main() {
	if os.args.len < 2 {
		cmd_help()
		exit(config.exit_usage_error)
	}
	command := os.args[1]
	remaining := if os.args.len > 2 { os.args[2..] } else { []string{} }

	match command {
		'load', 'display' {
			cmd_load(remaining)
		}
		'analyze' {
			cmd_analyze(remaining)
		}
		'optimize' {
			cmd_optimize(remaining)
		}
		'harden' {
			cmd_harden(remaining)
		}
		'export' {
			cmd_export(remaining)
		}
		'diff' {
			cmd_diff(remaining)
		}
		'version', '--version', '-v' {
			cmd_version()
		}
		'help', '--help', '-h' {
			cmd_help()
		}
		else {
			eprintln('unknown command: ${command}')
			eprintln('Run "${config.app_name} help" for usage')
			exit(config.exit_usage_error)
		}
	}
}

fn require_args(args []string, count int, usage string) {
	if args.len > count {
		eprintln('unexpected argument: ${args[count..].join(' ')}')
	}
	if args.len != count {
		eprintln('usage: ${config.app_name} ${usage}')
		exit(config.exit_usage_error)
	}
}

fn cmd_load(args []string) {
	require_args(args, 1, 'load <file>')
	rs := load_ruleset(args[0])
	display.print_warnings(rs)
	display.print_banner()
	display.print_summary(rs)
	display.print_rule_table(rs)
}

fn cmd_analyze(args []string) {
	require_args(args, 1, 'analyze <file>')
	rs := load_ruleset(args[0])
	display.print_warnings(rs)
	display.print_banner()
	display.print_summary(rs)

	display.print_heading('Conflict Analysis')
	conflicts := analyzer.analyze_conflicts(rs)
	display.print_findings(conflicts)

	display.print_heading('Optimization Suggestions')
	optimizations := analyzer.suggest_optimizations(rs)
	display.print_findings(optimizations)

	if conflicts.any(it.severity == .critical) {
		exit(config.exit_analysis_error)
	}
}

fn cmd_optimize(args []string) {
	require_args(args, 1, 'optimize <file>')
	rs := load_ruleset(args[0])
	display.print_warnings(rs)
	display.print_banner()

	display.print_heading('Optimization Suggestions')
	findings := analyzer.suggest_optimizations(rs)
	display.print_findings(findings)
}

fn write_ruleset(output string) {
	mut out := os.stdout()
	out.writeln(output) or {
		eprintln('cannot write ruleset: ${err}')
		exit(config.exit_file_error)
	}
	if C.fflush(C.stdout) != 0 {
		eprintln('cannot write ruleset: ${os.last_error()}')
		exit(config.exit_file_error)
	}
}

fn cmd_harden(args []string) {
	mut fp := flag.new_flag_parser(args)
	fp.application(config.app_name)
	fp.description('Generate a hardened firewall ruleset')
	services_str := fp.string('services', `s`, config.default_services.join(','), 'comma-separated list of services to allow')
	iface := fp.string('iface', `i`, config.default_iface, 'public-facing network interface')
	format_str := fp.string('format', `f`, 'iptables', 'output format (iptables or nftables)')
	remaining := fp.finalize() or {
		eprintln('${err}')
		exit(config.exit_usage_error)
		[]string{}
	}
	require_args(remaining, 0, 'harden [--services <name,name,...>] [--iface <name>] [--format <iptables|nftables>]')

	services := services_str.to_lower().split(',').map(it.trim_space()).filter(it.len > 0)
	out_format := match format_str.to_lower() {
		'iptables' {
			models.RuleSource.iptables
		}
		'nftables' {
			models.RuleSource.nftables
		}
		else {
			eprintln('invalid format: ${format_str} (use iptables or nftables)')
			exit(config.exit_usage_error)
			models.RuleSource.iptables
		}
	}

	output := generator.generate_hardened(services, iface, out_format) or {
		eprintln('${err}')
		exit(config.exit_usage_error)
	}
	write_ruleset(output)
}

fn cmd_export(args []string) {
	mut fp := flag.new_flag_parser(args)
	fp.application(config.app_name)
	fp.description('Export ruleset in a different format')
	format_str := fp.string('format', `f`, 'nftables', 'output format (iptables or nftables)')
	remaining := fp.finalize() or {
		eprintln('${err}')
		exit(config.exit_usage_error)
		[]string{}
	}

	require_args(remaining, 1, 'export <file> --format <iptables|nftables>')

	rs := load_ruleset(remaining[0])

	out_format := match format_str.to_lower() {
		'nftables' {
			models.RuleSource.nftables
		}
		'iptables' {
			models.RuleSource.iptables
		}
		else {
			eprintln('invalid format: ${format_str}')
			exit(config.exit_usage_error)
			models.RuleSource.iptables
		}
	}

	output := generator.export_ruleset(rs, out_format) or {
		eprintln('cannot export ${remaining[0]} as ${out_format} without changing what it does:')
		eprintln('${err}')
		exit(config.exit_analysis_error)
	}
	for note in generator.export_notes(rs, out_format) {
		eprintln('note: ${note}')
	}
	write_ruleset(output)
}

fn cmd_diff(args []string) {
	require_args(args, 2, 'diff <file1> <file2>')
	left := load_ruleset(args[0])
	right := load_ruleset(args[1])
	display.print_warnings(left)
	display.print_warnings(right)
	display.print_banner()
	display.print_diff(left, right)
}

fn cmd_version() {
	println('${config.app_name} v${config.version}')
}

fn cmd_help() {
	println('${config.app_name} v${config.version} - Firewall Rule Engine')
	println('')
	println('USAGE:')
	println('  ${config.app_name} <command> [options]')
	println('')
	println('COMMANDS:')
	println('  load <file>        Load and display a ruleset')
	println('  analyze <file>     Run conflict detection and optimization analysis')
	println('  optimize <file>    Show optimization suggestions')
	println('  harden             Generate a hardened ruleset')
	println('  export <file>      Convert ruleset between iptables/nftables formats')
	println('  diff <f1> <f2>     Compare two rulesets')
	println('  version            Show version')
	println('  help               Show this help')
	println('')
	println('  Use ${config.stdin_path} as the file to read a ruleset from standard input.')
	println('')
	println('HARDEN OPTIONS:')
	println('  -s, --services     Services to allow (default: ssh,http,https)')
	println('                     Known: ${config.service_ports.keys().join(', ')}')
	println('  -i, --iface        Public interface (default: eth0)')
	println('  -f, --format       Output format: iptables or nftables (default: iptables)')
	println('')
	println('EXPORT OPTIONS:')
	println('  -f, --format       Target format: iptables or nftables (default: nftables)')
	println('')
	println('EXIT CODES:')
	println('  ${config.exit_success:-2}                 Done')
	println('  ${config.exit_parse_error:-2}                 The input is not a ruleset ${config.app_name} can parse')
	println('  ${config.exit_file_error:-2}                 The input cannot be read')
	println('  ${config.exit_analysis_error:-2}                 analyze found a CRITICAL conflict, or export refused a rule')
	println('  ${config.exit_usage_error:-2}                 Wrong usage')
	println('')
	println('EXAMPLES:')
	println('  ${config.app_name} load rules.txt')
	println('  ${config.app_name} analyze /etc/iptables.rules')
	println('  iptables-save | ${config.app_name} analyze ${config.stdin_path}')
	println('  ${config.app_name} harden -s ssh,http,https -f nftables')
	println('  ${config.app_name} export rules.txt -f nftables')
	println('  ${config.app_name} diff old.rules new.rules')
}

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

fn read_input(path string) !string {
	if path == config.stdin_path {
		return read_to_end(os.stdin())
	}
	if !os.exists(path) {
		return error('file not found')
	}
	mut file := os.open(path) or { return os.last_error() }
	defer {
		file.close()
	}
	return read_to_end(file)
}

fn read_to_end(file os.File) !string {
	mut content := []u8{}
	mut chunk := []u8{len: config.read_chunk_size}
	for {
		count := file.read(mut chunk) or {
			if err is os.Eof {
				break
			}
			return os.last_error()
		}
		content << chunk[..count]
	}
	return content.bytestr()
}

fn parse_ruleset(content string) !models.Ruleset {
	return match parser.detect_format(content)! {
		.iptables { parser.parse_iptables(content)! }
		.nftables { parser.parse_nftables(content)! }
	}
}
