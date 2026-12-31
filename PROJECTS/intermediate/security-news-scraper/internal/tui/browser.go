/*
©AngelaMos | 2026
browser.go

Opens a story in the default browser

The address comes from a feed, and for other schemes the system could start
another program, so only http and https are allowed. Variables that are named
like an API key are left out of the environment of the browser. openURL does not
wait for the opener, so nobody notices if that fails after it was started.

Connects to:
  model.go - the o key calls openURL
  credentials.go - NonSecretEnviron leaves out the keys
*/

package tui

import (
	"fmt"
	"net/url"
	"os/exec"
	"runtime"

	"github.com/CarterPerez-dev/nadezhda/internal/setup"
)

func openURL(target string) error {
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("refusing to open non-http url: %q", target)
	}
	name, args := openerCommand(target)
	cmd := exec.Command(name, args...)
	cmd.Env = setup.NonSecretEnviron()
	return cmd.Start()
}

func openerCommand(target string) (string, []string) {
	switch runtime.GOOS {
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", target}
	case "darwin":
		return "open", []string{target}
	default:
		return "xdg-open", []string{target}
	}
}
