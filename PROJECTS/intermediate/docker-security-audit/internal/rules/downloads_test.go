/*
©AngelaMos | 2026
downloads_test.go

Tests: which shell commands run what they download

Whether a form executes the download was checked in bash, with a stub in
place of curl. One of them does not, but is meant to: an & in a URL needs
quotes, or the shell takes it for the end of the command.

Tests:
  TestRunsDownload - install one-liners and their variations
  TestRunsDownload_AtTheEndOfAPipe - shell options, and programs that start
the shell
  TestRunsDownload_FromAGroup - more than one command before the pipe
  TestRunsDownload_InPlaceOfAScript - here-strings and substitutions
  TestRunsDownload_DataIsNotRun - downloads that are saved, checked,
unpacked, or parsed

Connects to:
  downloads.go - under test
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
		"curl -s https://example.com/i.sh | bash > /dev/null 2>&1",
		"curl -s https://example.com/i.sh | bash /dev/stdin --yes",
		`curl -s "https://example.com/i.sh?a=1&b=2" | sh`,
		"curl -s https://example.com/i.sh?a=1&b=2 | sh",
		`curl -H "Accept: a; q=1" https://example.com/i.sh | sh`,
		"(curl -s https://example.com/a || wget -qO- https://e.com/a) | sh",
		"apt-get install -y curl && curl -s https://example.com/i.sh | sh",
		`["sh", "-c", "curl -s https://example.com/i.sh | sh"]`,
		`["bash", "-c", "bash -c \"curl -s https://example.com/i | sh\""]`,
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
	} {
		assert.True(t, RunsDownload(command), command)
	}
	for _, command := range []string{
		`cat <<< "$(curl -s https://example.com/v.txt)"`,
		`bash /count.sh <<< "$(curl -s https://example.com/v.txt)"`,
		`VERSION="$(curl -s https://example.com/v.txt)" bash /build.sh`,
		`./install.sh -c "$(curl -s https://example.com/v.txt)"`,
		"./count.sh <(curl -s https://example.com/v.txt)",
		"diff <(curl -s https://example.com/v.txt) /v.txt",
	} {
		assert.False(t, RunsDownload(command), command)
	}
}

func TestRunsDownload_DataIsNotRun(t *testing.T) {
	for _, command := range []string{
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
