/*
©AngelaMos | 2026
sudo_test.go

Tests: which shell commands run sudo

Whether a form runs the command behind it was checked in bash, with a stub
in place of sudo.

Tests:
  TestUsesSudo - wherever a command can start
  TestUsesSudo_Parentheses - two of them open an expression or two subshells,
and behind an exclamation mark one opens a subshell or a pattern
  TestUsesSudo_BehindAStarter - each program that starts another one, with
options that take a value and options that do not
  TestUsesSudo_BehindFind - in every -exec, and nowhere else
  TestUsesSudo_InAnArgument - the script in sh -c, for each shell
  TestUsesSudo_OnStandardInput - heredocs, here-strings, and pipes, if a shell
reads them
  TestUsesSudo_PrintedIntoAShell - what echo and printf make of their
arguments
  TestUsesSudo_PrintedIntoAScript - what $(...) puts into one of the above
  TestUsesSudo_NestedScripts - a dozen levels
  TestUsesSudo_HostileScripts - thousands of levels, and text that is much
longer than the script, end the search in time
  TestUsesSudo_PrintsNoMoreThanItMayRead - nor do they fill the memory
  TestUsesSudo_BrokenScripts - what is in front of a syntax error counts
  TestUsesSudo_OnlyNamed - as a package, a group, a file, or a word

Connects to:
  sudo.go - under test
  shell.go, programs.go - the reader behind it
*/

package rules

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestUsesSudo(t *testing.T) {
	for _, script := range []string{
		"sudo apt-get update",
		"sudo\tapt-get update",
		"  sudo -u app npm ci",
		"sudo",
		"/usr/bin/sudo make install",
		`"sudo" make install`,
		`\sudo make install`,
		"cd /src && sudo make install",
		"cd /src&&sudo make install",
		"make \\\n  && sudo make install",
		"apt-get install -y sudo && sudo -V",
		"apt-get install -y sudo;sudo -V",
		"true || sudo reboot",
		"curl -s https://example.com/i.sh | sudo bash -",
		"yes | sudo\tpip install x",
		"set -e\nsudo apk add curl",
		"make & sudo make install",
		"! sudo make install",
		"time sudo make install",
		"2>/dev/null sudo make install",
		"(sudo id)",
		"{ sudo id; }",
		"echo $(sudo id)",
		`NAME="$(sudo id -un)"`,
		"echo `sudo id`",
		"echo ${NAME:-$(sudo id)}",
		"cat <(sudo id)",
		"cat <<EOF > /id\n$(sudo id)\nEOF",
		"if sudo make; then rm x; fi",
		"if [ -f x ]; then rm x; elif sudo make; then rm y; fi",
		"if [ -f x ]; then sudo rm x; fi",
		"if [ -f x ]; then rm x; else sudo touch x; fi",
		"while sudo make; do sleep 1; done",
		"until sudo make; do sleep 1; done",
		"for f in *; do sudo rm $f; done",
		"case $ARCH in amd64) sudo make ;; esac",
		"case $ARCH in\n  amd64) make ;;\n  arm*|aarch64) sudo make ;;\nesac",
		"setup() { sudo make; }; setup",
		"setup(){\n  sudo make\n}",
		"function setup { sudo make; }; setup",
		"DEBIAN_FRONTEND=noninteractive sudo -E apt-get update",
		`A="x y" B=1 sudo id`,
		`echo it\'s; sudo make; echo it\'s`,
		`echo \"x\" > /f && sudo make && echo "done"`,
		`echo $'it\'s'; sudo make; echo 'done'`,
	} {
		assert.True(t, UsesSudo(script), script)
	}
}

func TestUsesSudo_Parentheses(t *testing.T) {
	for script, want := range map[string]bool{
		"((make && make test) || exit 1) && sudo make install":  true,
		"((./configure && make) || exit 1); sudo make install":  true,
		"((echo $((3 * (1 + 2))); sudo make) || exit 1)":        true,
		"((((id a) && sudo make) && id) || exit 1)":             true,
		"X=$((sudo make) 2>&1)":                                 true,
		"echo $((3 * (1 + 2))); ((id a) || id); sudo make":      true,
		"for ((i = 0; i < 3; i++)); do ((id) && sudo id); done": true,
		"OP=+; echo $((1 $OP 2)); sudo make":                    true,
		"((1 $OP 2)) || sudo make":                              true,
		"declare -A V=([1.2.3]=a); echo ${V[1.2.3]}; sudo make": true,
		"declare -A V; V[a b]=1; echo ${V[a b]}; sudo make":     true,
		"X=0x1; [[ $X =~ ^((0x)?[0-9]+)$ ]] && sudo make":       true,
		"if !(sudo make install); then exit 1; fi":              true,
		"!(cd /src && sudo make)":                               true,
		"!(cd /src && bash) <<EOF\nsudo make\nEOF":              true,
		"!(echo ')'; sudo make)":                                true,
		"!(case $X in a) id ;; *) sudo id ;; esac)":             true,

		"shopt -s extglob\n((id a) || id); ls !(x); sudo make": true,

		"echo $((sudo + 1)); ((sudo++)); ((id a) || id)": false,
		"((sudo = 1 $OP 2)); make":                       false,
		"rm -r !(sudo) && make":                          false,
		"((id a) || id); ls !(sudo)":                     false,
		"!(sudo make) x":                                 false,
		"@(sudo make)":                                   false,
	} {
		assert.Equal(t, want, UsesSudo(script), script)
	}
}

func TestUsesSudo_BehindAStarter(t *testing.T) {
	for _, starter := range []string{
		"builtin command", "busybox", "chroot /mnt",
		"chroot --userspec 1:1 --groups 1 /mnt", "chroot --userspec=1:1 /mnt",
		"command", "command -p", "doas", "doas -n -C /conf -u app -a x",
		"env", "/usr/bin/env -i A=1 B=2", "env -", "env -S",
		"env -u HOME -C /src -a x", "env --unset HOME --chdir /src",
		"env --argv0 x --split-string", "exec",
		"exec -a web", "gosu app", "nice", "nice -5", "nice -n 10",
		"nice --adjustment 5", "nohup", "runuser -u app",
		"runuser --user app --", "setsid --wait", "stdbuf -oL",
		"stdbuf -i 0 -o L -e 0", "stdbuf --input 0 --output L --error 0",
		"su-exec app", "/usr/bin/time -f %e -o /log",
		"/usr/bin/time --format %e --output /log", "timeout 60",
		"timeout -k 5 60", "timeout -s KILL 60", "timeout --foreground 60",
		"timeout --kill-after 5 --signal KILL 60", "xargs", "xargs --null",
		"xargs -0r", "xargs -n1", "xargs -I{}", "xargs -I {}", "xargs -0rI {}",
		"xargs -P 4 -n 1 -s 99", "xargs -L 1 -d , -E end -a /list",
		"xargs --max-procs 4 --max-args 1 --max-chars 99",
		"xargs --delimiter , --arg-file /list --process-slot-var N",
		"nice /usr/bin/env A=1 timeout 60",
	} {
		script := "make; " + starter + " sudo make install"
		assert.True(t, UsesSudo(script), script)
		script = "make; " + starter + " apt-get install sudo"
		assert.False(t, UsesSudo(script), script)
	}
}

func TestUsesSudo_NotInTheCommentOfAnAccount(t *testing.T) {
	for _, script := range []string{
		`useradd -m -s /bin/bash -c "sudo user" app`,
		`useradd --create-home --shell /bin/bash -c "sudo user" -G sudo app`,
		`usermod -s /bin/bash -c "sudo admin" root`,
		`adduser --shell /bin/bash --gecos "sudo user" app`,
		`chsh -s /bin/bash app`,
	} {
		assert.False(t, UsesSudo(script), script)
		assert.True(t, UsesSudo(script+" && sudo id"), script)
	}
}

func TestUsesSudo_BehindFind(t *testing.T) {
	for _, script := range []string{
		`find /srv -user root -exec sudo chown app {} \;`,
		"find /srv -user root -exec sudo chown app {} +",
		"find /srv -execdir sudo rm {} ';'",
		`yes | find /srv -ok sudo rm {} \; -okdir ls \;`,
		`yes | find /srv -okdir sudo rm {} \;`,
		`find /srv -name a -exec rm {} \; -o -exec sudo rm {} \;`,
		`find /srv -exec env A=1 sudo rm {} \;`,
		`find /srv -exec sh -c 'sudo rm "$1"' _ {} \;`,
		`find /srv -maxdepth 0 -exec echo sudo make \; | sh`,
	} {
		assert.True(t, UsesSudo(script), script)
	}

	for _, script := range []string{
		"find / -name sudo",
		`find / -exec echo sudo \;`,
		`find / -exec echo -exec sudo \;`,
		`find / -exec env \; -name sudo`,
		`echo -exec sudo make \;`,
	} {
		assert.False(t, UsesSudo(script), script)
	}
}

func TestUsesSudo_InAnArgument(t *testing.T) {
	for _, shell := range []string{
		"sh", "ash", "bash", "dash", "fish", "ksh", "zsh", "/bin/sh",
		"bash -euo pipefail", "bash -oeu pipefail", "bash -eou pipefail",
		"bash --norc +x", "bash -O extglob", "env -S bash", "env -S -i bash",
		"env -u A -S 'A=1 bash' -e", "retry 3 bash", "setarch i386 sh",
		"bash --rcfile /rc", "bash --init-file /rc", "env A=1 bash",
		"su app", "su - app", "su -s /bin/bash app",
		"su -g app -G ci -w TERM app",
		"su --shell /bin/bash --group app --supp-group ci app",
	} {
		for _, script := range []string{
			shell + ` -c "sudo make install"`,
			shell + ` -c 'make; sudo make install'`,
			shell + ` -c "A=1 sudo make install"`,
			shell + ` -c "echo \"done\" && sudo make install"`,
			shell + ` -c "sh -c \"sudo make install\""`,
			shell + ` -c "cd $SRC; X=\$(id); sudo make install"`,
		} {
			assert.True(t, UsesSudo(script), script)
		}
		for _, script := range []string{
			shell + ` -c "echo \"first; sudo make install\""`,
			shell + ` -c "echo" "sudo make install"`,
		} {
			assert.False(t, UsesSudo(script), script)
		}
	}

	for script, want := range map[string]bool{
		"bash -ec 'sudo make install'":             true,
		`su -c "sudo make install" app`:            true,
		"su -c'sudo make install' app":             true,
		"su app --command 'sudo make install'":     true,
		"su --command='sudo make install' app":     true,
		"su app --session-command 'sudo make'":     true,
		"su app sh -c 'sudo make install'":         true,
		"su app -- -c 'sudo make install'":         true,
		"runuser -l app -c 'sudo make install'":    true,
		"runuser -u app -- sh -c 'sudo make'":      true,
		"env -S 'bash -c \"sudo make install\"'":   true,
		`eval "make; sudo make install"`:           true,
		"eval sudo make install":                   true,
		"eval make \\; sudo make install":          true,
		"trap 'sudo rm -rf /tmp/x' EXIT":           true,
		"bash -c $'set -e\\nsudo make install'":    true,
		"bash -c $'echo \\'id\\'; sudo make'":      true,
		"bash -c \"\\`echo sudo make install\\`\"": true,
		"echo /x | xargs -I {} sh -c 'sudo rm {}'": true,

		"trap - EXIT":                          false,
		"eval echo sudo":                       false,
		"su sudo -c make":                      false,
		"su app make sudo":                     false,
		"bash -c $'echo first\\\\; sudo make'": false,
		`bash -c "echo first \; sudo make"`:    false,
		`bash -c "echo first \\; sudo make"`:   false,
		"bash -n -c 'sudo make'":               false,
		"bash /setup.sh -c 'sudo make'":        false,
		"docker-entrypoint.sh 'sudo make'":     false,
	} {
		assert.Equal(t, want, UsesSudo(script), script)
	}
}

func TestUsesSudo_OnStandardInput(t *testing.T) {
	forms := []string{
		"%s <<EOF\nset -e\nsudo make\nEOF",
		"<<EOF %s\nset -e\nsudo make\nEOF",
		"cd /src && %s <<'EOF' && echo done\nsudo make\nEOF",
		"set -e; %s <<-\"EOF\" 2>&1\n\tsudo make\n\tEOF",
		"%s <<-EOF\n\tcat <<LIST > /list\n\tcurl\n\t\tLIST\n\tsudo make\n\tEOF",
		"%s <<-'EOF'\n\tcat <<-A > /a\n\t\tb\n\t\tA\n\t\tsudo make\nEOF",
		"%s <<EOF; echo done\nsudo make\nEOF",
		"%s <<EOF & wait\nsudo make\nEOF",
		"%s <<EOF\nX=\\$(date) \\`id\\`\nsudo make\nEOF",
		"%s <<< 'sudo make'",
		"cat <<EOF | %s\nsudo make\nEOF",
		"cat <<EOF | tee /log | %s\nsudo make\nEOF",
		"{ cat <<EOF; echo; } |& %s\nsudo make\nEOF",
		"cat <<EOF | { cd /src; %s; }\nsudo make\nEOF",
		"(cd /src && %s) <<EOF\nsudo make\nEOF",
		"echo 'cd /src; sudo make' | %s",
		"printf 'sudo make' | %s",
		"cat <<ONE > /log && %s <<TWO\nmade\nONE\nsudo make\nTWO",
	}

	for _, shell := range []string{
		"bash", "/bin/sh -e", "bash -euxo pipefail", "bash -s one two",
		"bash -", "bash /dev/stdin", "bash /dev/fd/0",
		"bash /proc/self/fd/0", "$SHELL", `"${SHELL}"`, "env bash",
		"env -S bash", "timeout 60 bash", "chroot /mnt", "doas -s", "su",
		"su app", "su - app", "su -s /bin/bash -g a -G b -w C app",
		"su --shell /bin/bash --group a --supp-group b app",
		"su --whitelist-environment C app", "runuser -l app",
		". /dev/stdin", "source /dev/stdin",
	} {
		for _, form := range forms {
			script := fmt.Sprintf(form, shell)
			assert.True(t, UsesSudo(script), script)
		}
	}
	for _, program := range []string{
		"cat", "tee /setup.sh", "python3 -", "sha256sum", "./install.sh",
		"xargs apt-get install", "bash /setup.sh", "bash -c id", "bash -n",
		"bash -x /setup.sh -s", "su app /setup.sh", "source /setup.sh",
		"su app -c cat", "chroot /mnt cat", "doas -u app cat", "$TOOL", "",
	} {
		for _, form := range forms {
			script := fmt.Sprintf(form, program)
			assert.False(t, UsesSudo(script), script)
		}
	}

	for script, want := range map[string]bool{
		"bash <<EOF\necho \"\\$(sudo id)\"\nEOF":             true,
		"bash <<'EOF'\necho \"\\$(sudo id)\"\nEOF":           false,
		"bash <<\\EOF\necho \"\\$(sudo id)\"\nEOF":           false,
		"bash <<EOF\n\\`echo sudo make\\`\nEOF":              true,
		"bash <<EOF\necho first \\\\; sudo make\nEOF":        false,
		"bash <<EOF\ncat <<A > /a\n\tA\nsudo make\nA\nEOF":   false,
		"bash < /dev/null <<EOF\nsudo make\nEOF":             true,
		"bash <<EOF < /dev/null\nsudo make\nEOF":             false,
		"bash <<ONE <<TWO\nid\nONE\nsudo make\nTWO":          true,
		"bash <<ONE <<TWO\nsudo make\nONE\nid\nTWO":          false,
		"bash <<EOF 3< /dev/null\nsudo make\nEOF":            true,
		"cat <<EOF | bash 0< /dev/null\nsudo make\nEOF":      false,
		"cat <<EOF | (bash) > /dev/null\nsudo make\nEOF":     true,
		"cat <<EOF > /dev/null; bash\nsudo make\nEOF":        false,
		"sed s/a/b/ <<EOF | bash\nsudo make\nEOF":            true,
		"bash | cat <<EOF\nsudo make\nEOF":                   false,
		"while read -r x; do :; done <<EOF\nsudo make\nEOF":  false,
		"(bash <<ONE) <<TWO\nid\nONE\nsudo make\nTWO":        false,
		"(bash <<ONE; bash) <<TWO\nid\nONE\nsudo make\nTWO":  true,
		"{ cat <<ONE; cat; } <<TWO | sh\nid\nONE\nsudo\nTWO": true,
	} {
		assert.Equal(t, want, UsesSudo(script), script)
	}
}

func TestUsesSudo_PrintedIntoAShell(t *testing.T) {
	for printer, want := range map[string]bool{
		`echo sudo make`:                         true,
		`/bin/echo sudo make`:                    true,
		`echo 'set -e\nsudo make'`:               true,
		`echo -e 'set -e\nsudo make'`:            true,
		`echo -e 'sudo make'`:                    true,
		`echo -E 'sudo make'`:                    true,
		`echo -n 'sudo make'`:                    true,
		`echo -n -e 'sudo\tmake'`:                true,
		`printf 'set -e\nsudo make install\n'`:   true,
		`printf -- 'sudo make'`:                  true,
		`printf 'sudo make' a b`:                 true,
		`printf '%s\n' 'sudo make'`:              true,
		`printf '%s\n' 'set -e' 'sudo make'`:     true,
		`printf '%s %s\n' id app sudo make`:      true,
		`printf 'sudo %s\n' make`:                true,
		`printf '%b' 'set -e\nsudo make'`:        true,
		`printf 'sleep %.1f; sudo make' 1`:       true,
		`printf 'set -e\nsudo make' | tee /log`:  true,
		`echo make sudo`:                         false,
		`echo -next sudo make`:                   false,
		`echo -e 'echo "first\nsudo make"'`:      false,
		`echo 'sudo make' 2> /log`:               true,
		`echo 'sudo make' >&1`:                   true,
		`echo 'sudo make' > /dev/stdout`:         true,
		`echo 'sudo make' < 1`:                   true,
		`echo 'sudo make' | xargs echo`:          true,
		`echo 'sudo make' | xargs -I {} echo {}`: true,
		`echo 'sudo make' > 1`:                   false,
		`echo 'sudo make' > /setup.sh; echo id`:  false,
		`echo 'sudo make' 1>> /setup.sh; id`:     false,
		`echo 'sudo make' >| /setup.sh`:          false,
		`echo 'sudo make' &> /setup.sh`:          false,
		`echo 'sudo make' &>> /setup.sh`:         false,
		`echo 'sudo make' >&2`:                   false,
		`printf 'make sudo\n'`:                   false,
		`printf '%s' sudo make`:                  false,
		`printf 'echo %s\n' sudo`:                false,
		`printf -v COMMAND 'sudo make'`:          false,
		`printf`:                                 false,
		`printf 'id\n' && printf '%s' sudo make`: false,
	} {
		assert.Equal(t, want, UsesSudo("("+printer+") | sh"), printer)
		assert.False(t, UsesSudo(printer), printer)
		assert.False(t, UsesSudo(printer+" | tee /setup.sh"), printer)
	}
}

func TestUsesSudo_PrintedIntoAScript(t *testing.T) {
	const printed = "$(cat <<'EOF'\nsudo make\nEOF\n)"

	for script, want := range map[string]bool{
		`bash -c "` + printed + `"`:              true,
		`bash -c "set -e; ` + printed + `"`:      true,
		`su app -c "$(echo sudo make)"`:          true,
		`eval "$(printf 'sudo make')"`:           true,
		"$(echo sudo make)":                      true,
		"source <(echo sudo make)":               true,
		"bash < <(echo sudo make)":               true,
		"cat <(echo sudo make) | bash":           true,
		`bash <<< "` + printed + `"`:             true,
		"bash <<END\n" + printed + "\nEND":       true,
		`bash /setup.sh "` + printed + `"`:       false,
		`echo "` + printed + `"`:                 false,
		`X="` + printed + `" make`:               false,
		`bash -c "X=$(echo sudo make) make"`:     false,
		"cat <(echo sudo make)":                  false,
		"bash /setup.sh <(echo sudo make)":       false,
		`eval "$(ssh-agent)"; echo sudo make`:    false,
		"cat <<END > /x\n" + printed + "\nEND":   false,
		`bash -c "id" && echo "` + printed + `"`: false,
	} {
		assert.Equal(t, want, UsesSudo(script), script)
	}
}

func nestedHeredocs(levels int) string {
	var script strings.Builder
	for i := range levels {
		fmt.Fprintf(&script, "bash <<'END%d'\n", i)
	}
	script.WriteString("sudo make\n")
	for i := range levels {
		fmt.Fprintf(&script, "END%d\n", levels-1-i)
	}
	return script.String()
}

func TestUsesSudo_NestedScripts(t *testing.T) {
	const (
		levels        = 12
		substitutions = 100
	)

	for name, script := range map[string]string{
		"heredocs": nestedHeredocs(levels),
		"starters": strings.Repeat("nice ", levels) + "sudo make",
		"substitutions": "echo " + strings.Repeat("$(echo ", substitutions) +
			strings.Repeat(")", substitutions) + " | sh; sudo make",
	} {
		assert.True(t, UsesSudo(script), name)
	}
}

func TestUsesSudo_HostileScripts(t *testing.T) {
	const (
		count = 10_000
		limit = 10 * time.Second
	)

	for name, script := range map[string]string{
		"heredocs": nestedHeredocs(count),
		"starters": strings.Repeat("nice ", count) + "sudo make",
		"widths": "{ " + strings.Repeat("printf %9999999s; ", count) +
			"} | sh",
	} {
		isFound := make(chan bool, 1)
		go func() { isFound <- UsesSudo(script) }()
		select {
		case found := <-isFound:
			assert.False(t, found, name)
		case <-time.After(limit):
			t.Fatalf("no result for %s after %s", name, limit)
		}
	}
}

func TestUsesSudo_PrintsNoMoreThanItMayRead(t *testing.T) {
	const (
		formatLength = 10_000
		values       = 50_000
		maxAllocated = formatLength * values / 5
	)
	script := "printf ': " + strings.Repeat("x", formatLength) + ` %s\n'` +
		strings.Repeat(" a", values) + " | sh"
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	assert.False(t, UsesSudo(script))

	runtime.ReadMemStats(&after)
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(maxAllocated))
}

func TestUsesSudo_BrokenScripts(t *testing.T) {
	for script, want := range map[string]bool{
		"sudo make\nif true; then":                    true,
		"((id a) || id)\nsudo make\nif true; then":    true,
		"[[ a =~ \\((b)\\) ]]\nsudo make\nif a; then": true,
		"echo caf\xe9; sudo make":                     true,
		"bash <<EOF\nsudo make":                       true,

		"xargs -P":         false,
		"xargs -I":         false,
		"bash -o":          false,
		"bash -c":          false,
		"su app -c":        false,
		"env -S":           false,
		"timeout":          false,
		"find / -exec \\;": false,
		"if true; then":    false,
		"'sudo make":       false,
		")":                false,
		"\x00":             false,
		"":                 false,
	} {
		assert.Equal(t, want, UsesSudo(script), "%q", script)
	}
}

func TestUsesSudo_OnlyNamed(t *testing.T) {
	for _, script := range []string{
		"apt-get install -y sudo curl",
		"apt-get install -y curl sudo && rm -rf /var/lib/apt/lists/*",
		"apt-get install -y \\\n    sudo \\\n    curl",
		"apt-get install -y $(cat packages.txt) sudo curl",
		"apk add --no-cache sudo\tbash",
		"apt-get purge -y sudo || true",
		"PACKAGES=(sudo curl); apt-get install -y \"${PACKAGES[@]}\"",
		"PACKAGES=(\n  curl\n  sudo\n)",
		"usermod -aG sudo app",
		"adduser app sudo",
		"useradd -m -G sudo app && passwd -l app",
		"case $GROUP in root|sudo) id ;; esac",
		"case $GROUP in\n  root |\n  sudo) id ;;\nesac",
		"[[ $GROUP =~ ^(sudo|wheel)$ ]] && id",
		"command -v sudo > /dev/null",
		"command -V sudo",
		"which sudo || apt-get install -y sudo",
		`if [ ! -x "$(command -v sudo)" ]; then echo missing; fi`,
		"chmod u-s /usr/bin/sudo",
		"rm -f /usr/bin/sudo /usr/bin/su",
		"for p in sudo curl; do apt-get install -y $p; done",
		`echo "app ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers`,
		"for p in $(cat list) sudo; do apt-get install -y $p; done",
		`echo "sudo is not installed; sudo -V fails"`,
		`echo "$HOME; sudo make"`,
		`echo "$(date); sudo make"`,
		"echo ${NAME:-first; sudo make}",
		`echo first \; sudo make`,
		`echo "a 5\" disk; sudo make"`,
		`echo "first; sudo \"make\""`,
		"echo 'first; sudo make'",
		`sed -i 's/^%sudo .*/%sudo ALL=(ALL) ALL/' /etc/sudoers`,
		"apt-get update # then run; sudo make",
		"# first; sudo make\napt-get update",
		`grep -c "sudo make" /build.log`,
		"npm install -g sudo-prompt",
		"sudo-rs --version",
		"echo sudo",
		"echo > sudo",
		"sudo=1",
		"gosu app make",
		"nice ./a=b sudo",
	} {
		assert.False(t, UsesSudo(script), script)
	}
}
