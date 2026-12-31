/*
©AngelaMos | 2026
namespace_test.go

Test for finding the containers that use the network of another one

Tests:
  Only a running one without consent counts, whether it names the other by name,
    by ID or by a short ID

Connects to:
  discover.go - has namespacePeersOf(), the code under test
  refuse_test.go - has acceptableID and peerID
*/

package dockerx

import (
	"testing"

	"github.com/moby/moby/api/types/container"
)

func TestNamespacePeersRequireRunningUnconsentingSharers(t *testing.T) {
	owner := container.Summary{ID: acceptableID, Names: []string{"/owner"}}
	for _, reference := range []string{"owner", acceptableID, acceptableID[:12]} {
		for _, consent := range []string{"", "false", "true"} {
			for _, running := range []bool{false, true} {
				peer := container.Summary{
					ID: peerID, Names: []string{"/sidecar"},
					Labels: map[string]string{LabelConsent: consent},
					State:  container.StateExited,
				}
				if running {
					peer.State = container.StateRunning
				}
				peer.HostConfig.NetworkMode = NetworkModeContainerPfx + reference
				got := namespacePeersOf([]container.Summary{owner, peer})
				want := running && consent != ConsentValue
				if (len(got[acceptableID]) == 1) != want {
					t.Fatalf(
						"reference=%s consent=%s running=%v: peers=%v",
						reference, consent, running, got,
					)
				}
			}
		}
	}
}
