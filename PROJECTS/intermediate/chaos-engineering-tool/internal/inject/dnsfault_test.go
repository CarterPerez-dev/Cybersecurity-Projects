/*
©AngelaMos | 2026
dnsfault_test.go

Tests for which faults are registered, and which of them inject may offer

daemonKinds is written by hand on purpose. A tier that forgets its Prefix method
looks right in every list that is made from the registry, and `khaos inject`
would then offer a fault that it cannot apply.

Tests:
  `khaos inject` offers pausing and disconnecting, and nothing else
  Every DNS fault is registered, also the two that Docker hides
  NeedsResolver goes by the registry and not by the spelling of a kind

Connects to:
  registry.go, dnsfault.go - the code under test
  trap.go (dnsrv) - has the list of DNS faults
*/

package inject

import (
	"slices"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
)

var daemonKinds = []string{KindPause, KindDisconnect}

func TestDirectKindsIsExactlyTheDaemonKinds(t *testing.T) {
	direct := DirectKinds()

	for _, kind := range direct {
		if !slices.Contains(daemonKinds, kind) {
			t.Errorf(
				"`khaos inject` offers %s, which is not a mutation the daemon "+
					"can be told about; either it belongs in daemonKinds or its "+
					"tier never declared Prefix()",
				kind,
			)
		}
	}

	for _, kind := range daemonKinds {
		if !slices.Contains(direct, kind) {
			t.Errorf("`khaos inject` no longer offers %s", kind)
		}
	}
}

func TestEveryDNSFaultIsRegistered(t *testing.T) {
	for _, name := range dnsrv.Kinds() {
		kind := DNSKind(dnsrv.Kind(name))

		if _, err := Lookup(kind); err != nil {
			t.Errorf("the engine cannot resolve %s: %v", kind, err)
		}

		if _, ok := registry[kind]; !ok {
			t.Errorf("no mutation is registered for DNS fault %s", name)
		}

		if !NeedsResolver(kind) {
			t.Errorf("%s does not ask the run for a resolver", kind)
		}

		if IsDirect(kind) {
			t.Errorf("`khaos inject` offers %s, which needs a resolver it "+
				"never starts", kind)
		}
	}
}

func TestNeedsResolverIsDerivedFromTheRegistry(t *testing.T) {
	if NeedsResolver(KindDNSPrefix + "not-a-real-fault") {
		t.Error("NeedsResolver answered yes for a kind no mutation is " +
			"registered under, so it is reading the name rather than the registry")
	}

	for _, kind := range Kinds() {
		if strings.HasPrefix(kind, KindDNSPrefix) != NeedsResolver(kind) {
			t.Errorf("%s: NeedsResolver reports %v", kind, NeedsResolver(kind))
		}
	}
}
