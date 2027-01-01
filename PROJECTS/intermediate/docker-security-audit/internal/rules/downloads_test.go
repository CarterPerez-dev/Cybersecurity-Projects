/*
©AngelaMos | 2026
downloads_test.go

Tests: which shell commands run what they download

Whether a form executes the download was checked in bash, with a stub in
place of curl. An & in a URL needs quotes, or the shell takes it for the end of
the command, and nothing is left for the pipe.

Tests:
  TestRunsDownload - install one-liners and their variations
  TestRunsDownload_EveryShell - each form with each shell, for curl and wget
  TestRunsDownload_EveryInterpreter - Python, Perl, and others, each with the
forms it accepts
  TestRunsDownload_EveryStarter - whatever starts the shell. xargs cannot
start what is part of a shell itself
  TestRunsDownload_AtTheEndOfAPipe - shell options, starters with theirs, and
shells that are not the first command behind the pipe
  TestRunsDownload_FromAGroup - more than one command before the pipe
  TestRunsDownload_InPlaceOfAScript - here-strings and substitutions
  TestRunsDownload_InPlaceOfACommand - a $(...) that only asks whether a
server answers
  TestRunsDownload_BehindAProgramNobodyKnows - a shell among the arguments of
a function
  TestRunsDownload_InAScript - heredocs and arguments that a shell runs
  TestRunsDownload_DataIsNotRun - downloads that are saved, checked,
unpacked, or parsed
  TestRunsDownload_OnlyNamed - in a text, a comment, or a file

Connects to:
  downloads.go - under test
  shell.go, programs.go - the reader behind it
*/

package rules

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRunsDownload(t *testing.T) {
	for _, command := range []string{
		"curl -fsSL https://example.com/install.sh | sh",
		"curl https://example.com/install.sh|bash",
		"wget -qO- https://example.com/install.sh | sh",
		"curl -sSf https://sh.rustup.rs | sh -s -- -y",
		"curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && true",
		"curl -fsSL https://get.docker.com | sudo -E bash -",
		"curl -sSL https://example.com/i.sh | sudo -u app bash",
		"curl -LsSf https://astral.sh/uv/install.sh | env UV_DIR=/bin sh",
		`curl -sfL https://get.k3s.io | K3S_EXEC="--disable traefik" sh -`,
		"curl -sSL https://install.python-poetry.org | python3 -",
		"curl -sS https://getcomposer.org/installer | php -- --filename=c",
		"curl -s https://example.com/i.sh | tee /tmp/i.sh | sh",
		"curl -s https://example.com/i.sh | bash -euo pipefail",
		"curl -s https://example.com/i.sh | bash -oeu pipefail",
		"curl -s https://example.com/i.sh | bash > /dev/null 2>&1",
		"curl -s https://example.com/i.sh >&1 | sh",
		"curl -s https://example.com/i.sh > /dev/stdout | sh",
		"curl -s https://example.com/i.sh 2> /log 1> /dev/fd/1 | sh",
		`curl -s https://example.com/p | xargs -I {} echo "make {}" | sh`,
		"curl -s https://example.com/p | xargs printf 'make %s\\n' | sh",
		"curl -s https://example.com/i.sh | bash /dev/stdin --yes",
		`curl -s "https://example.com/i.sh?a=1&b=2" | sh`,
		`curl -H "Accept: a; q=1" https://example.com/i.sh | sh`,
		"(curl -s https://example.com/a || wget -qO- https://e.com/a) | sh",
		"((curl -s https://example.com/i.sh | sh) || exit 1) && make",
		"if !(curl -s https://example.com/i.sh | sh); then exit 1; fi",
		"apt-get install -y curl && curl -s https://example.com/i.sh | sh",
		"sudo curl -s https://example.com/i.sh | sh",
		"retry 3 curl -s https://example.com/i.sh | sh",
		"docker run --rm curlimages/curl https://example.com/i.sh | sh",
		"echo https://example.com/i.sh | xargs curl | sh",
		"set -e\ncurl -s https://example.com/i.sh | sh\necho done",
		"curl -s https://example.com/i.sh \\\n  | sh",
		`bash -c "$(curl -fsSL https://example.com/install.sh)"`,
		`sh -c "$(wget -qO- https://example.com/i.sh)" -- --unattended`,
		"sh -c \"`curl -fsSL https://example.com/install.sh`\"",
		`eval "$(curl -fsSL https://example.com/env)"`,
		"bash <(curl -s https://example.com/i.sh)",
		"source <(curl -s https://example.com/env)",
		". <(curl -s https://example.com/env)",
	} {
		assert.True(t, RunsDownload(command), command)
	}
}

func TestRunsDownload_EveryShell(t *testing.T) {
	for _, fetch := range []string{
		"curl -s https://example.com/i.sh",
		"wget -qO- https://example.com/i.sh",
	} {
		for _, shell := range []string{
			"sh", "ash", "bash", "dash", "fish", "ksh", "zsh", "$SHELL",
		} {
			for _, command := range []string{
				fetch + " | " + shell,
				fetch + " | " + shell + " 2>/dev/null",
				fetch + " | " + shell + " -s 2>/dev/null",
				fetch + " | xargs -0 " + shell + " -c",
				shell + ` -c "$(` + fetch + `)"`,
			} {
				assert.True(t, RunsDownload(command), command)
			}
			if shell == "$SHELL" {
				continue
			}
			for _, command := range []string{
				shell + ` <<< "$(` + fetch + `)"`,
				shell + " <<< `" + fetch + "`",
				shell + " <(" + fetch + ")",
				shell + " < <(" + fetch + ")",
			} {
				assert.True(t, RunsDownload(command), command)
			}
		}
	}
}

func TestRunsDownload_EveryInterpreter(t *testing.T) {
	const fetch = "curl -s https://example.com/i"

	for interpreter, runsArgument := range map[string]string{
		"python": "-c", "python3.13": "-c", "perl": "-e", "ruby": "-e",
		"node": "-e", "php": "-r",
	} {
		for _, command := range []string{
			fetch + " | " + interpreter,
			fetch + " | " + interpreter + " 2>/dev/null",
			interpreter + " " + runsArgument + ` "$(` + fetch + `)"`,
		} {
			assert.True(t, RunsDownload(command), command)
		}
	}
	for _, interpreter := range []string{"python3", "perl", "ruby", "php"} {
		for _, command := range []string{
			fetch + " | " + interpreter + " /dev/stdin",
			interpreter + " <(" + fetch + ")",
			interpreter + ` <<< "$(` + fetch + `)"`,
			interpreter + " <<EOF\n$(" + fetch + ")\nEOF",
		} {
			assert.True(t, RunsDownload(command), command)
		}
	}
	for _, interpreter := range []string{
		"node - --yes", "python3 - --yes", "python3 -u -",
		"python3 -W ignore -X dev", "perl - App::cpanminus", "perl -w",
		"perl -I /lib -", "perl -Mautodie -", "perl -mautodie -",
		"ruby -I /lib -r json", "ruby -E utf-8 -C /src", "node -r fs",
		"node --require fs -C x -", "php -- --filename=c",
		"php -d memory_limit=-1 -c /php.ini -z /x -- --filename=c",
		"php -f /dev/stdin",
	} {
		command := fetch + " | " + interpreter
		assert.True(t, RunsDownload(command), command)
	}
	for _, option := range []string{
		"node -p", "node --eval", "node --print", "perl -E", "php -B",
		"php -R", "php -E",
	} {
		command := option + ` "$(` + fetch + `)"`
		assert.True(t, RunsDownload(command), command)
	}
	for _, option := range []string{"php -f", "php -F"} {
		command := option + " <(" + fetch + ")"
		assert.True(t, RunsDownload(command), command)
	}
	for _, interpreter := range []string{
		"python3 -m json.tool", "python3 -mjson.tool",
		"python3 -c 'import json'", "python3 /x.py",
		"perl -pe 's/a/b/'", "perl -E 'say 1'", "perl /x.pl - ",
		"ruby -ne 'puts 1'", "ruby /x.rb", "node --eval '1'", "node -p '1'",
		"node --print '1'", "node /x.js", "php -r '1;'", "php -f /x.php",
		"php -B '1;'", "php -R '1;'", "php -F /x.php", "php -E '1;'",
	} {
		command := fetch + " | " + interpreter
		assert.False(t, RunsDownload(command), command)
	}
}

func TestRunsDownload_EveryStarter(t *testing.T) {
	const fetch = "curl -s https://example.com/i.sh"

	for _, program := range []string{
		"sudo", "sudo -u app", "sudo -g app", "sudo --user app",
		"sudo -C 3 -D /x -R /y -T 5 -U a -h b -p c -r d -t e -u f -g g",
		"sudo --close-from 3 --chdir /x --chroot /y --command-timeout 5",
		"sudo --other-user a --host b --prompt c --role d --type e",
		"sudo --group app --preserve-env=PATH", "doas",
		"runuser -u app", "runuser --user app", "env", "env -u HOME",
		"env -C /src", "env --chdir /src", "nohup", "nice -n 10", "time",
		"setsid", "stdbuf -o L", "busybox", "timeout 60", "timeout -k 5 60",
		"timeout -s KILL 60", "timeout --signal KILL 60", "gosu app",
		"su-exec app", "chroot /mnt",
	} {
		for _, command := range []string{
			fetch + " | " + program + " sh",
			fetch + " | xargs " + program + " sh -c",
		} {
			assert.True(t, RunsDownload(command), command)
		}
	}
	for _, partOfTheShell := range []string{
		"A=1", `A="x y"`, "A='x y'", "exec", "exec -a web", "command",
	} {
		command := fetch + " | " + partOfTheShell + " sh"
		assert.True(t, RunsDownload(command), command)
	}
}

func TestRunsDownload_AtTheEndOfAPipe(t *testing.T) {
	for _, shell := range []string{
		"bash --login", "bash --noprofile --norc -s -- --yes",
		`"bash"`, "$SHELL", `"${SHELL}" -s`, "(bash)", "{ bash; }",
		"exec bash", "command bash", "nohup bash", "time -p bash",
		"nice -n 10 bash", "timeout 60 bash", "timeout -k 5 1.5m bash -s",
		"/usr/bin/timeout --signal=KILL 60 sh", "stdbuf -oL bash",
		"doas -u app sh", "runuser -u app -- bash", "sudo A=1 bash",
		"sudo env A=1 timeout 60 bash", "gosu app bash",
		"gosu 1000:1000 bash", "su-exec app:app sh", "chroot /mnt sh",
		"su app -c sh", `su - app -c "bash -s"`, "busybox sh",
		"xargs -0 bash -c", "xargs -0 -n 1 sh -ec",
		"xargs -I{} sh -c '{}'", "xargs -0 sudo bash -c",
		"xargs -I % sh -c '% || true'", "xargs -i sh -c '{}'",
		"xargs --replace sh -c '{}'", "xargs --replace=@ sh -c '@'",
		"(cd /srv && bash)", "{ cd /srv; bash; }", "(cd /srv; exec bash)",
		"if true; then bash; fi", "while true; do bash; break; done",
		"sh -c 'cd /srv && sh'", "sh -c 'cat | sh'", `sh -c "$(cat)"`,
		`bash -c 'eval "$(cat)"'`, "bash /dev/fd/0", ". /dev/stdin",
		"su", "su app", "su - app", "su app --command bash",
		"su app sh -c 'cd /srv; sh'", "runuser -l app", "sudo -s",
		"sudo --shell", "sudo -i", "sudo --login", "sudo -iu app",
		"sudo su - app", "doas -s", "chroot /mnt", "env - bash",
		"env -S bash", "bash | tee /log", "bash > /log",
		"tee /i.sh | (cd /srv && bash)", "tr -d '\\r' | cat - | bash",
		"python3 -c 'import sys; print(sys.stdin.read())' | sh",
		"python3 /filter.py | sh", "bash /filter.sh | sh",
		`echo "$(bash)"`, "OUTPUT=$(bash)",
		`find /srv -maxdepth 0 -exec bash \;`,
	} {
		command := "curl -s https://example.com/i.sh | " + shell
		assert.True(t, RunsDownload(command), command)
		assert.False(t, RunsDownload("echo 'exit 0' | "+shell), shell)
	}
}

func TestRunsDownload_FromAGroup(t *testing.T) {
	const fetch = "curl -s https://example.com/i.sh"

	for _, source := range []string{
		"{ " + fetch + "; }", "(" + fetch + "; )",
		"{ " + fetch + " && echo; }", "(" + fetch + " || exit 1)",
		"(set -e; " + fetch + " -o - ${OPTIONS}; echo)",
		"{ " + fetch + `; echo "}"; } 2>/dev/null`,
		"if true; then " + fetch + "; fi", "sh -c '" + fetch + "'",
		"for i in 1; do " + fetch + "; done", "cat <(" + fetch + ")",
		"!(" + fetch + ")", "((" + fetch + ") || exit 1)",
		`echo "$(` + fetch + `)"`, `printf '%s\n' "$(` + fetch + ` | cat)"`,
	} {
		assert.True(t, RunsDownload(source+" | sh"), source)
		assert.True(t, RunsDownload(source+" | tee log | sh"), source)
		assert.False(t, RunsDownload(source+" | tar xz"), source)
		assert.False(t, RunsDownload(source+" > x; echo hi | sh"), source)
		assert.False(t, RunsDownload(source+" > x && echo hi | sh"), source)
		assert.False(t, RunsDownload(source+" > x || echo hi | sh"), source)
	}
}

func TestRunsDownload_InPlaceOfAScript(t *testing.T) {
	for _, command := range []string{
		`bash <<< "$(curl -s https://example.com/i.sh)"`,
		`. /dev/stdin <<< "$(curl -s https://example.com/env)"`,
		`"$SHELL" -c "$(curl -s https://example.com/i.sh)"`,
		`bash --login -c "$(curl -s https://example.com/i.sh)"`,
		"bash --norc <(curl -s https://example.com/i.sh)",
		`bash -c "set -e; $(curl -s https://example.com/i.sh)"`,
		`bash -c "$(sudo curl -s https://example.com/i.sh)"`,
		`su app -c "$(curl -s https://example.com/i.sh)"`,
		`trap "$(curl -s https://example.com/i.sh)" EXIT`,
		`echo "cd /srv; $(curl -s https://example.com/i.sh)" | sh`,
		"bash <<EOF\nset -e\n$(curl -s https://example.com/i.sh)\nEOF",
		"cat <<EOF | sh\n$(curl -s https://example.com/i.sh)\nEOF",
		". /dev/stdin < <(curl -s https://example.com/env)",
	} {
		assert.True(t, RunsDownload(command), command)
	}
	for _, command := range []string{
		`cat <<< "$(curl -s https://example.com/v.txt)"`,
		`bash /count.sh <<< "$(curl -s https://example.com/v.txt)"`,
		`bash -c 'cat' <<< "$(curl -s https://example.com/v.txt)"`,
		`bash -c "VERSION=$(curl -s https://example.com/v.txt) make"`,
		`bash -c "make" "$(curl -s https://example.com/v.txt)"`,
		`bash "$(curl -s https://example.com/path.txt)"`,
		"cat <<EOF > /v.txt\n$(curl -s https://example.com/v.txt)\nEOF",
		`VERSION="$(curl -s https://example.com/v.txt)" bash /build.sh`,
		`./install.sh -c "$(curl -s https://example.com/v.txt)"`,
		"./count.sh <(curl -s https://example.com/v.txt)",
		"diff <(curl -s https://example.com/v.txt) /v.txt",
	} {
		assert.False(t, RunsDownload(command), command)
	}
}

func TestRunsDownload_InPlaceOfACommand(t *testing.T) {
	for _, command := range []string{
		"until $(curl -so /dev/null -If http://localhost:8080); do sleep 1; done",
		"until $(curl -s http://localhost:9200 | grep -q name); do sleep 1; done",
		"while ! $(wget -q --spider http://localhost:8080/); do sleep 1; done",
		"if ! $(apt-get install -y curl git); then exit 1; fi",
		"$(curl -fsSLo /x/a https://example.com/a)",
		`"$(curl -fsSLo /x/a https://example.com/a)"`,
		"$(sh -c 'curl -so /x/a https://example.com/a')",
		"$(curl -s https://example.com/command)",
	} {
		assert.False(t, RunsDownload(command), command)
	}
	for _, command := range []string{
		"until $(curl -s https://example.com/i.sh | sh); do sleep 1; done",
		`until $(sh -c "$(curl -s https://example.com/i.sh)"); do id; done`,
		`until sh -c "$(curl -s https://example.com/i.sh)"; do id; done`,
	} {
		assert.True(t, RunsDownload(command), command)
	}
}

func TestRunsDownload_BehindAProgramNobodyKnows(t *testing.T) {
	const install = "curl -s https://example.com/i.sh | sh"

	for _, program := range []string{
		"retry 3", "setarch i386", "flock /lock", "ionice -c 3",
		"unshare -r", "./retry.sh --times 3 --",
	} {
		for form, want := range map[string]bool{
			` sh -c "` + install + `"`:                               true,
			` /bin/bash -euo pipefail -c "` + install + `"`:          true,
			` bash -c "$(curl -s https://example.com/i.sh)"`:         true,
			` bash <(curl -s https://example.com/i.sh)`:              true,
			` sh -c "make; sh -c '` + install + `'"`:                 true,
			` sh -c "curl -so /i.sh https://example.com/i.sh"`:       false,
			` bash /setup.sh "$(curl -s https://example.com/v.txt)"`: false,
			` bash`: false,
			` cat <(curl -s https://example.com/v.txt)`:       false,
			` eval "` + install + `"`:                         true,
			` eval "$(curl -s https://example.com/i.sh)"`:     true,
			` eval "curl -so /i.sh https://example.com/i.sh"`: false,
		} {
			assert.Equal(t, want, RunsDownload(program+form), program+form)
		}
	}
	for _, command := range []string{
		"grep bash -c /etc/passwd <(curl -s https://example.com/v.txt)",
		"apt-get install -y curl bash && bash -c id",
		"curl -s https://example.com/v.txt | grep -v bash",
	} {
		assert.False(t, RunsDownload(command), command)
	}
}

func TestRunsDownload_InAScript(t *testing.T) {
	const install = "curl -s https://example.com/i.sh | sh"

	for script, want := range map[string]bool{
		"bash <<EOF\n" + install + "\nEOF":                 true,
		"bash <<EOF; echo done\n" + install + "\nEOF":      true,
		"bash <<-EOF\n\tcat <<A\n\ta\n\tA\n\t" + install:   true,
		"sudo -u app bash -c '" + install + "'":            true,
		"su - app --command '" + install + "'":             true,
		"echo '" + install + "' | sh":                      true,
		"printf 'set -e\\n" + install + "\\n' | sh":        true,
		"bash -c $'set -e\\n" + install + "'":              true,
		"install() { " + install + "; }; install":          true,
		"find / -name a -exec sh -c '" + install + "' \\;": true,
		"bash -oeux pipefail -c '" + install + "'":         true,
		"bash -oe pipefail <<EOF\n" + install + "\nEOF":    true,
		"env -S bash -c '" + install + "'":                 true,
		"env -S -i A=1 bash -c '" + install + "'":          true,
		"env '-SLC_ALL=C bash' -e -c '" + install + "'":    true,

		"cat <<EOF > /setup.sh\n" + install + "\nEOF":        false,
		"tee /setup.sh <<EOF\n" + install + "\nEOF":          false,
		"python3 <<EOF\nprint('" + install + "')\nEOF":       false,
		"bash /setup.sh <<EOF\n" + install + "\nEOF":         false,
		"echo curl -s https://example.com/i.sh | sh":         false,
		"bash <<EOF\ncurl -so /i https://example.com/i\nEOF": false,
	} {
		assert.Equal(t, want, RunsDownload(script), script)
	}
}

func TestRunsDownload_OnlyNamed(t *testing.T) {
	const install = "curl -fsSL https://example.com/i.sh | sh"

	for _, command := range []string{
		"echo '" + install + "' > /README",
		`echo "Run this: ` + install + `"`,
		"true # " + install,
		"# " + install + "\nmake",
		"grep -q '" + install + "' /README",
		"USAGE='\n" + install + "'; echo \"$USAGE\"",
		"make COMMAND='" + install + "'",
		"case $1 in curl | sh) make ;; esac",
		"apt-get install -y curl | sh /log.sh",
		"command -v curl | sh",
	} {
		assert.False(t, RunsDownload(command), command)
	}
}

func TestRunsDownload_DataIsNotRun(t *testing.T) {
	for _, command := range []string{
		"curl -s https://example.com/i.sh?a=1&b=2 | sh",
		"curl -s https://example.com/i.sh > /i.sh | sh",
		"curl -s https://example.com/i.sh > 1 | sh",
		"curl -s https://example.com/i.sh >&2 | sh",
		"curl -s https://example.com/v.txt | xargs echo > /v.txt | sh",
		"curl -s https://example.com/v.txt | xargs echo && echo id | sh",
		"{ curl -s https://example.com/v > /v; echo id; } | sh",
		"curl -s https://example.com/i.sh | command -v sh bash",
		"curl -s https://example.com/v.txt | echo id | sh",
		"curl -s https://example.com/v.txt | bash - /count-lines.sh",
		"curl -s https://example.com/v.txt | bash -- /count-lines.sh",
		"curl -s https://example.com/v.txt | timeout 60 bash /count.sh",
		"curl -s https://example.com/v.txt | exec bash --login /count.sh",
		"curl -s https://example.com/i.sh | bash -n",
		"curl -s https://example.com/bash | sudo -E tee /usr/bin/bash",
		"curl -s https://example.com/bash | gosu app tee /srv/bash",
		"curl -s https://example.com/a.tgz | timeout 60 tar xz",
		"curl -s https://example.com/v.txt | xargs -0 bash -c 'echo'",
		"curl -s https://example.com/v.txt | xargs -n1 echo",
		"curl -s https://example.com/v.txt | xargs -0 bash /count.sh",
		"curl -s https://example.com/v.txt | su app -c 'cat > /v.txt'",
		"curl -fo /x https://example.com/x || echo 'exit 0' | sh",
		"apk add --no-cache curl bash || true",
		"apt-get install -y curl && bash /setup.sh",
		"curl -fsSL https://example.com/a.tgz -o a.tgz && sh ./x.sh",
		"curl -fsSL https://example.com/a.tgz | tar xz",
		"curl -fsSL https://example.com/a.tgz | tar xz && sh ./a/setup.sh",
		"curl -s https://example.com/sums | sha256sum -c -",
		"curl -o /x https://example.com/x || bash /fallback.sh",
		"curl -fsSL https://example.com/key | gpg --dearmor -o /key.gpg",
		"curl -fsSL https://example.com/key | sudo apt-key add -",
		"curl -s https://example.com/v.json | python3 -m json.tool",
		`curl -s https://example.com/v.json | python3 -c "import json"`,
		"curl -s https://example.com/v.txt | perl -pe 's/a/b/'",
		"curl -s https://example.com/v.txt | bash /count-lines.sh",
		"curl -s https://example.com/v.txt | sh -c 'cat > /version'",
		"curl -s https://example.com/v.txt | ssh host",
		"curl -s https://example.com/list; echo 'exit 0' | sh",
		`VERSION="$(curl -s https://example.com/latest)" && echo $VERSION`,
		"echo 'exit 0' | sh",
		"pip install pycurl",
	} {
		assert.False(t, RunsDownload(command), command)
	}
}
