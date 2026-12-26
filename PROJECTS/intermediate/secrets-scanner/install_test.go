/*
©AngelaMos | 2026
install_test.go

Tests for install.sh

Runs the real script with a PATH that holds only the tools it needs, a curl
that answers from the test, and a go that writes down what it was asked to
install. Nothing is downloaded, and everything lands in a temporary directory.

Tests:
  A release archive is installed when there is one, also for a version that is
    pinned without its leading v
  Without an archive the script builds the pinned version, or the latest one,
    and exits 0
  Without Go it exits 1 and names the version to install
  The temporary directory is removed every time
*/

package portia

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	fakeCurl = `#!/bin/bash
case "$2" in
    https://api.github.com/repos/CarterPerez-dev/portia/releases/latest)
        [ -n "$LATEST" ] || exit 22
        printf '  "tag_name": "%s",\n' "$LATEST" ;;
    https://github.com/CarterPerez-dev/portia/releases/download/v1.2.3/portia_1.2.3_linux_amd64.tar.gz)
        cp "$ROOT/release.tar.gz" "$4" ;;
    *) exit 22 ;;
esac
`
	fakeGo = `#!/bin/bash
if [ "$1" = version ]; then echo "go version go1.26.0 linux/amd64"; exit; fi
echo "$*" >> "$ROOT/go-calls"
mkdir -p "$GOBIN" && cp "$ROOT/portia" "$GOBIN/portia"
`
	fakeUname = `#!/bin/bash
if [ "$1" = -s ]; then echo Linux; else echo x86_64; fi
`
	module = "github.com/CarterPerez-dev/portia/cmd/portia"
)

func TestInstaller(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		latest    string
		pinned    string
		withoutGo bool
		built     string
		code      int
		output    string
	}{
		"latest release": {
			latest: "v1.2.3", withoutGo: true,
			output: "installed successfully",
		},
		"pinned release": {
			pinned: "v1.2.3", withoutGo: true,
			output: "installed successfully",
		},
		"pinned release without the v": {
			pinned: "1.2.3", withoutGo: true,
			output: "installed successfully",
		},
		"no release": {
			built: "latest", output: "installed successfully",
		},
		"no archive for the latest release": {
			latest: "v2.0.0", built: "v2.0.0",
			output: "installed successfully",
		},
		"no archive for the pinned version": {
			latest: "v1.2.3", pinned: "v0.9.0", built: "v0.9.0",
			output: "installed successfully",
		},
		"no archive for the pinned version without the v": {
			pinned: "0.9.0", built: "v0.9.0",
			output: "installed successfully",
		},
		"pinned to latest": {
			pinned: "latest", built: "latest",
			output: "installed successfully",
		},
		"no release and no Go": {
			withoutGo: true, code: 1, output: module + "@latest",
		},
		"no archive for the pinned version and no Go": {
			pinned: "0.9.0", withoutGo: true, code: 1,
			output: module + "@v0.9.0",
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := installerRoot(t)
			if tc.withoutGo {
				require.NoError(t, os.Remove(filepath.Join(root, "bin", "go")))
			}

			cmd := exec.Command(
				filepath.Join(root, "bin", "bash"), "install.sh",
			)
			cmd.Env = []string{
				"PATH=" + filepath.Join(root, "bin"),
				"HOME=" + filepath.Join(root, "home"),
				"TMPDIR=" + filepath.Join(root, "tmp"),
				"SHELL=/bin/bash",
				"ROOT=" + root,
				"LATEST=" + tc.latest,
				"PORTIA_VERSION=" + tc.pinned,
			}
			output, err := cmd.CombinedOutput()
			if exit := (*exec.ExitError)(nil); !errors.As(err, &exit) {
				require.NoError(t, err)
			}

			assert.Equal(t, tc.code, cmd.ProcessState.ExitCode(), "%s", output)
			assert.Contains(t, string(output), tc.output)

			calls, err := os.ReadFile(filepath.Join(root, "go-calls"))
			if tc.built == "" {
				require.ErrorIs(t, err, os.ErrNotExist)
			} else {
				require.NoError(t, err)
				assert.Equal(t,
					"install "+module+"@"+tc.built,
					strings.TrimSpace(string(calls)))
			}

			installed := filepath.Join(root, "home", ".portia", "bin", "portia")
			if tc.code == 0 {
				require.NoError(t, exec.Command(installed).Run())
			} else {
				assert.NoFileExists(t, installed)
			}
			left, err := os.ReadDir(filepath.Join(root, "tmp"))
			require.NoError(t, err)
			assert.Empty(t, left)
		})
	}
}

func installerRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"bin", "home", "tmp"} {
		require.NoError(t, os.Mkdir(filepath.Join(root, dir), 0o755))
	}
	for _, tool := range []string{
		"awk", "basename", "bash", "chmod", "cp", "grep", "gzip", "mkdir",
		"mktemp", "mv", "rm", "sed", "sh", "tar",
	} {
		path, err := exec.LookPath(tool)
		require.NoError(t, err)
		require.NoError(t, os.Symlink(path, filepath.Join(root, "bin", tool)))
	}
	for path, script := range map[string]string{
		"bin/curl": fakeCurl, "bin/go": fakeGo, "bin/uname": fakeUname,
		"portia": "#!/bin/sh\n",
	} {
		require.NoError(t, os.WriteFile(
			filepath.Join(root, path), []byte(script), 0o755,
		))
	}
	require.NoError(t, exec.Command("tar", "-czf",
		filepath.Join(root, "release.tar.gz"), "-C", root, "portia").Run())
	return root
}
