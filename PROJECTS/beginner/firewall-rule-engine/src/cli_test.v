/*
©AngelaMos | 2026
cli_test.v

Tests that run the compiled program

Builds fwrule once and starts it from a shell, the way a user does. The
other test files call functions and never see what a command writes to
stdout or which exit code it returns, which matters as soon as a script
runs it, redirects its output, or feeds it from a pipe.

Connects to:
  main.v            - tests every command that reads a ruleset, and harden
  display/display.v - tests what print_diff and print_rule_table show, and
                       when paint adds color
  testdata/         - reads the basic, complex and conflicts fixtures
*/

module main

import os

const program = os.join_path(os.vtmp_dir(), 'fwrule_cli_test_${os.getpid()}')

const saved_rules = program + '.rules'

const other_rules = program + '.other.rules'

fn testsuite_begin() {
	os.unsetenv('VCOLORS')
	os.unsetenv('NO_COLOR')
	source := os.join_path(@VMODROOT, 'src')
	build := os.execute('${os.quoted_path(@VEXE)} -o ${os.quoted_path(program)} ${os.quoted_path(source)}')
	assert build.exit_code == 0, build.output
}

fn testsuite_end() {
	for path in [program, saved_rules, other_rules] {
		os.rm(path) or {}
	}
}

fn run(arguments string) os.Result {
	return os.execute('${os.quoted_path(program)} ${arguments}')
}

fn pipe_into(arguments string, text string) !os.Result {
	return os.execute('cat ${save(text)!} | ${os.quoted_path(program)} ${arguments}')
}

fn save(text string) !string {
	os.write_file(saved_rules, text)!
	return os.quoted_path(saved_rules)
}

fn fixture_path(name string) string {
	return os.quoted_path(os.join_path(@VMODROOT, 'testdata', '${name}.rules'))
}

fn diff(left string, right string) !string {
	os.write_file(other_rules, right)!
	return run('diff ${save(left)!} ${os.quoted_path(other_rules)}').output
}

fn input_rules(policy string, rules []string) string {
	return '*filter\n:INPUT ${policy} [0:0]\n${rules.join('\n')}\nCOMMIT\n'
}

fn test_harden_prints_nothing_but_the_ruleset() {
	for format, first_line in {
		'iptables': '*filter'
		'nftables': 'table inet filter'
	} {
		output := run('harden -f ${format}').output
		assert output.all_before('\n') == first_line, format
	}
}

fn test_saved_hardened_ruleset_can_be_analyzed() {
	for format in ['iptables', 'nftables'] {
		assert run('harden -f ${format} > ${os.quoted_path(saved_rules)}').exit_code == 0
		report := run('analyze ${os.quoted_path(saved_rules)}')
		assert report.exit_code == 0, report.output
		assert report.output.contains(format), report.output
		assert !report.output.contains('warning: '), report.output
	}
}

fn test_harden_prints_no_ruleset_for_a_service_it_does_not_know() {
	for format in ['iptables', 'nftables'] {
		result := run('harden -s ssh,postgres,htps -f ${format}')
		assert result.exit_code == 64, format
		assert result.output.contains('postgres, htps'), result.output
		assert !result.output.contains('dport'), result.output
	}
}

fn test_harden_accepts_a_service_name_in_upper_case() {
	output := run('harden -s SSH').output
	assert output.contains('--dport 22'), output
	assert output == run('harden -s ssh').output
}

fn test_help_names_every_service_harden_knows() {
	help := run('help').output
	assert help.contains('ssh, dns, http, https, smtp, ntp, ftp, mysql, pg, redis'), help
}

fn test_ruleset_can_come_from_a_pipe() {
	rules := []string{len: 500, init: '-A INPUT -p tcp -m tcp --dport ${index + 1} -j ACCEPT'}
	text := input_rules('DROP', rules)
	from_file := run('load ${save(text)!}').output
	assert from_file.contains('INPUT: 500 rules'), from_file
	for source in ['-', '/dev/stdin'] {
		piped := pipe_into('load ${source}', text)!
		assert piped.exit_code == 0, piped.output
		assert piped.output == from_file, source
	}
}

fn test_input_that_cannot_be_read_exits_with_2() {
	missing := os.quoted_path(program + '.missing')
	for arguments in ['load ${missing}', 'analyze ${missing}', 'optimize ${missing}',
		'export ${missing}', 'diff ${missing} ${missing}'] {
		result := run(arguments)
		assert result.exit_code == 2, arguments
		assert result.output.contains('file not found'), result.output
	}
	directory := run('load ${os.quoted_path(@VMODROOT)}')
	assert directory.exit_code == 2
	assert directory.output.contains('Is a directory'), directory.output
}

fn test_text_that_is_no_ruleset_exits_with_1() {
	for text in ['', 'hello world\n', '*filter\n:INPUT BOGUS [0:0]\n', 'table inet filter {\n'] {
		assert run('load ${save(text)!}').exit_code == 1, text
		assert pipe_into('load -', text)!.exit_code == 1, text
	}
}

fn test_analyze_exits_with_3_only_for_a_critical_finding() {
	web := '-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT'
	shadowed := run('analyze ${save(input_rules('DROP', ['-A INPUT -p tcp -j DROP', web]))!}')
	assert shadowed.exit_code == 3
	assert shadowed.output.contains('[CRITICAL]'), shadowed.output
	assert shadowed.output.contains('Optimization Suggestions'), shadowed.output
	warnings := run('analyze ${fixture_path('iptables_conflicts')}')
	assert warnings.exit_code == 0
	assert warnings.output.contains('[WARNING]'), warnings.output
}

fn test_refused_export_exits_with_3() {
	result := run('export ${save(input_rules('DROP', ['-A INPUT -m socket -j ACCEPT']))!}')
	assert result.exit_code == 3, result.output
	assert result.output.contains('-m socket'), result.output
}

fn test_wrong_usage_exits_with_64() {
	for arguments in ['', 'nosuchcommand', 'load', 'analyze', 'optimize', 'export', 'diff one',
		'harden -f nosuchformat', 'harden --nosuchflag'] {
		assert run(arguments).exit_code == 64, arguments
	}
}

fn test_argument_a_command_does_not_take_exits_with_64() {
	file := fixture_path('iptables_basic')
	for arguments, extra in {
		'harden -s http ssh':               'ssh'
		'harden -s ssh, http, https':       'http, https'
		'harden nftables':                  'nftables'
		'load ${file} other.rules':         'other.rules'
		'analyze ${file} other.rules':      'other.rules'
		'optimize ${file} other.rules':     'other.rules'
		'export ${file} -f iptables more':  'more'
		'diff ${file} ${file} other.rules': 'other.rules'
	} {
		result := run(arguments)
		assert result.exit_code == 64, arguments
		assert result.output.contains('unexpected argument: ${extra}\n'), result.output
		assert result.output.contains('usage: fwrule ${arguments.all_before(' ')} '), result.output
		assert !result.output.contains('INPUT'), result.output
	}
}

fn test_colors_are_left_out_of_redirected_output() {
	arguments := 'analyze ${fixture_path('iptables_conflicts')}'
	redirected := run(arguments).output
	os.setenv('VCOLORS', 'always', true)
	forced := run(arguments).output
	os.setenv('NO_COLOR', '1', true)
	declined := run(arguments).output
	os.unsetenv('NO_COLOR')
	os.unsetenv('VCOLORS')
	assert forced.contains('\x1b'), forced
	assert !redirected.contains('\x1b'), redirected
	assert declined == redirected
}

fn test_diff_tells_a_closed_firewall_from_an_open_one() {
	closed := input_rules('DROP', ['-A INPUT -i lo -j ACCEPT',
		'-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT'])
	output := diff(closed, input_rules('ACCEPT', ['-A INPUT -j ACCEPT']))!
	assert !output.contains('equivalent'), output
	assert output.contains('policy DROP'), output
	assert output.contains('in lo'), output
	assert output.contains('state ESTABLISHED,RELATED'), output
}

fn test_diff_tells_two_orders_of_the_same_rules_apart() {
	block := '-A INPUT -s 10.0.0.5/32 -p tcp -m tcp --dport 22 -j DROP'
	allow := '-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT'
	output := diff(input_rules('DROP', [block, allow]), input_rules('DROP', [allow, block]))!
	assert !output.contains('equivalent'), output
	assert output.contains('Same rules in a different order: INPUT'), output
}

fn test_diff_shows_a_changed_policy_and_a_changed_nat_target() {
	assert !diff(input_rules('DROP', []), input_rules('ACCEPT', []))!.contains('equivalent')
	nat := '*nat\n:PREROUTING ACCEPT [0:0]\n-A PREROUTING -p tcp -m tcp --dport 443 -j DNAT --to-destination 10.0.1.5:443\nCOMMIT\n'
	output := diff(nat, nat.replace('10.0.1.5', '203.0.113.66'))!
	assert output.contains('- nat PREROUTING\ttcp\t*\t*\t443\tDNAT to 10.0.1.5:443'), output
	assert output.contains('+ nat PREROUTING\ttcp\t*\t*\t443\tDNAT to 203.0.113.66:443'), output
}

fn test_diff_of_a_ruleset_in_both_formats_is_empty() {
	output := run('diff ${fixture_path('iptables_basic')} ${fixture_path('nftables_basic')}').output
	assert output.contains('Rulesets are equivalent'), output
}

fn test_load_shows_every_condition_of_a_rule() {
	output := run('load ${fixture_path('iptables_complex')}').output
	for expected in ['ACCEPT      in lo', 'state ESTABLISHED,RELATED', 'in eth0',
		'state NEW  limit 3/minute burst 5', 'type echo-request  limit 1/second burst 5', 'out eth0'] {
		assert output.contains(expected), expected
	}
}

fn test_a_failed_ruleset_write_exits_with_2() {
	if !os.exists('/dev/full') {
		return
	}
	input := fixture_path('iptables_basic')
	for args in ['harden -s ssh,https -f nftables', 'export ${input} -f nftables'] {
		result := run('${args} > /dev/full')
		assert result.exit_code == 2, result.output
		assert result.output.contains('cannot write'), result.output
	}
}
