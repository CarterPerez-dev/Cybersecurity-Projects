// ©AngelaMos | 2026
// listing_test.go

package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"

	"github.com/CarterPerez-dev/khaos/internal/dockertest"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/experiment"
	"github.com/CarterPerez-dev/khaos/internal/rangelab"
)

// Somebody reads a name off a list to type it into the next command.
func TestEveryNameInAListIsPrintedWhole(t *testing.T) {
	const (
		project = "chaos-engineering-tool-staging"
		service = project + "-authorization-gateway-1"
	)
	in := func(project string) func(*container.InspectResponse) {
		return func(c *container.InspectResponse) {
			c.Config.Labels[dockerx.LabelComposeProject] = project
		}
	}

	daemon := &dockertest.Daemon{}
	daemon.Add(
		dockertest.Container(
			dockertest.ContainerID("a"), service, in(project),
		),
		dockertest.Container(
			dockertest.ContainerID("b"), rangelab.AuthzGatewayName,
			in(rangelab.ProjectName),
		),
		dockertest.Container(
			dockertest.ContainerID("c"), rangelab.VerifierGatewayName,
			in(rangelab.ProjectName),
		),
	)
	onDaemon(t, daemon)

	for _, each := range []struct{ args, names []string }{
		{[]string{"catalog"}, experiment.Names()},
		{[]string{"targets"}, []string{service, project}},
		{[]string{"range", "status"}, []string{
			rangelab.AuthzGatewayName, rangelab.VerifierGatewayName,
		}},
	} {
		t.Run(strings.Join(each.args, " "), func(t *testing.T) {
			said, err := khaos(t, append(each.args, "--"+FlagNoColor)...)
			if err != nil {
				t.Fatal(err)
			}

			printed := strings.Fields(said)
			for _, name := range each.names {
				if !slices.Contains(printed, name) {
					t.Errorf("%s is not in the list as it is", name)
				}
			}
			if t.Failed() {
				t.Log(said)
			}
		})
	}
}
