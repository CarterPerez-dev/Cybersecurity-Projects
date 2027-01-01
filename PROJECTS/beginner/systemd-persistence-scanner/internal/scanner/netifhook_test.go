/*
©AngelaMos | 2026
netifhook_test.go

Tests for the network hook scanner

World-writable hooks are tested in scanner_test.go.

Tests:
  A hook that only calls ethtool gives no finding
  A download piped into sh is found in each of the seven directories

Connects to:
  netifhook.go - the code under test
  helpers_test.go - assertFixture() plants the hooks from testdata
*/

package scanner

import "testing"

func TestNetIfHookScanner_CleanHook(t *testing.T) {
	assertFixture(
		t, &NetIfHookScanner{}, "/etc/network/if-up.d/ethtool",
		"netifhook/clean-hook",
	)
}

func TestNetIfHookScanner_MaliciousHook(t *testing.T) {
	for _, dir := range []string{
		"/etc/NetworkManager/dispatcher.d",
		"/etc/NetworkManager/dispatcher.d/pre-up.d",
		"/etc/NetworkManager/dispatcher.d/pre-down.d",
		"/etc/network/if-up.d",
		"/etc/network/if-down.d",
		"/etc/network/if-pre-up.d",
		"/etc/network/if-post-down.d",
	} {
		t.Run(dir, func(t *testing.T) {
			assertFixture(
				t, &NetIfHookScanner{}, dir+"/callback",
				"netifhook/malicious-hook",
				"HIGH download-and-execute chain",
			)
		})
	}
}
