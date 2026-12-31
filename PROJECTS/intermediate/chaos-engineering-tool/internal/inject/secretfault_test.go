/*
©AngelaMos | 2026
secretfault_test.go

Tests for which secrets khaos refuses to break, and for confirming a fault

The stand-in for Docker cannot run a helper. So these tests set the size and the
mode of the secret themselves, and a revert always fails at the end.

Tests:
  A secret that is mounted as a single file is refused
  An empty or shortened secret counts only while the service can still read it
  A revert first removes the helpers of its own fault, and no others
  A secret that another running service mounts needs consent there as well
  Only a target that has to obey a mode can lose its secret to one

Connects to:
  secretfault.go - the code under test
  mutator.go, refuse_fault.go - have MountFor() and the refusals
  disconnect_test.go - has connected(), apiID and apiName
  daemon.go - stands in for Docker
*/

package inject

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"

	"github.com/CarterPerez-dev/khaos/internal/dockertest"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/secretfile"
)

const (
	secretVolume = "shop-secrets"
	secretDir    = "/run/secrets"
	secretPath   = "/run/secrets/db_password"
	serviceUser  = "10001"
)

func volumeAt(destination string) container.MountPoint {
	return container.MountPoint{
		Type: mount.TypeVolume, Name: secretVolume,
		Source:      "/var/lib/docker/volumes/" + secretVolume + "/_data",
		Destination: destination,
	}
}

func bindAt(source, destination string) container.MountPoint {
	return container.MountPoint{
		Type: mount.TypeBind, Source: source, Destination: destination,
	}
}

func holding(
	point container.MountPoint,
	edits ...func(*container.InspectResponse),
) *container.InspectResponse {
	return dockertest.Container(apiID, apiName, append(
		[]func(*container.InspectResponse){func(c *container.InspectResponse) {
			c.Config.User = serviceUser
			c.Mounts = []container.MountPoint{point}
		}},
		edits...,
	)...)
}

func secretEnv(
	t *testing.T,
	daemon *dockertest.Daemon,
	kind secretfile.Kind,
) (Env, dockerx.Target) {
	t.Helper()

	daemon.Stat(secretPath, container.PathStat{Size: 28, Mode: 0o444})
	client := connected(t, daemon)

	target, err := client.Accept(
		t.Context(), apiName, dockerx.Filter{}, dockerx.Guard{},
	)
	if err != nil {
		t.Fatal(err)
	}
	from, err := dockerx.MountFor(target, secretPath)
	if err != nil {
		t.Fatal(err)
	}

	return Env{
		Docker: client,
		SecretPlan: &SecretPlan{Mount: from, Mutation: secretfile.Mutation{
			Kind: kind, Path: secretPath,
			Aside: secretfile.AsideFor(secretPath), Bytes: 4,
		}},
	}, target
}

func planSecret(
	t *testing.T,
	kind secretfile.Kind,
	containers ...*container.InspectResponse,
) error {
	t.Helper()

	daemon := &dockertest.Daemon{}
	daemon.Add(containers...)
	env, target := secretEnv(t, daemon, kind)

	_, err := secretMutator{kind: kind}.Plan(t.Context(), env, target)

	return err
}

func TestASecretThatIsAMountPointIsRefusedByEverySecretFault(t *testing.T) {
	for _, name := range secretfile.Kinds() {
		t.Run(name, func(t *testing.T) {
			kind := secretfile.Kind(name)

			if err := planSecret(
				t, kind, holding(volumeAt(secretDir)),
			); err != nil {
				t.Fatalf("a secret inside a volume was refused: %v", err)
			}

			err := planSecret(
				t, kind, holding(bindAt("/srv/shop/db_password", secretPath)),
			)
			if !errors.Is(err, ErrSecretUnreachable) {
				t.Fatalf(
					"the only copy of this secret would be kept in a helper container that is deleted before the restore: %v",
					err,
				)
			}
		})
	}
}

func TestABrokenSecretIsConfirmedOnlyWhileTheServiceCanStillReadIt(
	t *testing.T,
) {
	for kind, left := range map[secretfile.Kind]int64{
		secretfile.Empty: 0, secretfile.Truncated: 4,
	} {
		for mode, want := range map[os.FileMode]bool{
			0o444: true, 0o600: false,
		} {
			t.Run(fmt.Sprintf("%s/%04o", kind, mode), func(t *testing.T) {
				daemon := &dockertest.Daemon{}
				daemon.Add(holding(volumeAt(secretDir)))
				env, target := secretEnv(t, daemon, kind)
				mutator := secretMutator{kind: kind}

				if _, err := mutator.Plan(
					t.Context(), env, target,
				); err != nil {
					t.Fatal(err)
				}
				daemon.Stat(
					secretPath, container.PathStat{Size: left, Mode: mode},
				)

				said, confirmed, err := mutator.Confirm(
					t.Context(), env, target,
				)
				if err != nil {
					t.Fatal(err)
				}
				if confirmed != want {
					t.Fatalf(
						"a secret that was mode 0444 and is now %04o was confirmed=%v (%q), want %v",
						mode,
						confirmed,
						said,
						want,
					)
				}
			})
		}
	}
}

func TestARevertBeginsByRemovingTheHelpersOfItsOwnFault(t *testing.T) {
	daemon := &dockertest.Daemon{}
	daemon.Add(holding(volumeAt(secretDir)))
	env, target := secretEnv(t, daemon, secretfile.Empty)
	mutator := secretMutator{kind: secretfile.Empty}
	raw, err := mutator.Plan(t.Context(), env, target)
	if err != nil {
		t.Fatal(err)
	}

	for character, owner := range map[string]string{
		"d": env.SecretPlan.Owner, "e": "another-fault",
	} {
		daemon.Add(dockertest.Container(
			dockertest.ContainerID(character), "helper-of-"+owner,
			func(c *container.InspectResponse) {
				c.Config.Labels = map[string]string{
					dockerx.MutatorOwner: owner,
				}
			},
		))
	}

	if err := mutator.Revert(
		t.Context(), Env{Docker: env.Docker}, journal.Record{Payload: raw},
	); err == nil {
		t.Fatal("no helper can have run here, and the revert says one did")
	}

	if daemon.Running("helper-of-" + env.SecretPlan.Owner) {
		t.Error("the helper of this fault is still there")
	}
	if !daemon.Running("helper-of-another-fault") {
		t.Error("the helper of another fault was removed with it")
	}
}

func TestASecretAnotherServiceReadsNeedsItsConsentToo(t *testing.T) {
	billingID := dockertest.ContainerID("c")
	unlabelled := func(c *container.InspectResponse) { c.Config.Labels = nil }

	for name, each := range map[string]struct {
		target container.MountPoint
		peer   container.MountPoint
		edit   func(*container.InspectResponse)
		refuse bool
	}{
		"the same volume": {
			target: volumeAt(secretDir),
			peer:   volumeAt("/secrets"),
			edit:   unlabelled, refuse: true,
		},
		"the same directory": {
			target: bindAt("/srv/shop/secrets", secretDir),
			peer:   bindAt("/srv/shop/secrets", "/secrets"),
			edit:   unlabelled, refuse: true,
		},
		"a parent directory": {
			target: bindAt("/srv/shop/secrets", secretDir),
			peer:   bindAt("/srv/shop", "/srv"),
			edit:   unlabelled, refuse: true,
		},
		"the file on its own": {
			target: bindAt("/srv/shop/secrets", secretDir),
			peer:   bindAt("/srv/shop/secrets/db_password", "/password"),
			edit:   unlabelled, refuse: true,
		},
		"a directory the secret is not in": {
			target: bindAt("/srv/shop/secrets", secretDir),
			peer:   bindAt("/srv/shop/secrets-of-billing", "/secrets"),
			edit:   unlabelled,
		},
		"the same volume, and the other service consented": {
			target: volumeAt(secretDir),
			peer:   volumeAt("/secrets"),
			edit:   func(*container.InspectResponse) {},
		},
		"the same volume, and the other service is down": {
			target: volumeAt(secretDir),
			peer:   volumeAt("/secrets"),
			edit: func(c *container.InspectResponse) {
				unlabelled(c)
				c.State = &container.State{Status: container.StateExited}
			},
		},
	} {
		for _, kind := range secretfile.Kinds() {
			t.Run(name+"/"+kind, func(t *testing.T) {
				err := planSecret(
					t, secretfile.Kind(kind), holding(each.target),
					dockertest.Container(
						billingID, "billing",
						func(c *container.InspectResponse) {
							c.Mounts = []container.MountPoint{each.peer}
						},
						each.edit,
					),
				)

				var refusal *dockerx.Refusal
				if errors.As(err, &refusal) != each.refuse {
					t.Fatalf("refused = %v, want %v", err, each.refuse)
				}
				if each.refuse && refusal.Predicate !=
					dockerx.PredicateSharedSecret {
					t.Fatalf("refused by %s", refusal.Predicate)
				}
			})
		}
	}
}

func TestOnlyATargetThatHasToObeyAModeCanLoseASecretToOne(t *testing.T) {
	for name, each := range map[string]struct {
		user   string
		add    []string
		drop   []string
		refuse bool
	}{
		"an image with no user":   {user: "", refuse: true},
		"root by name":            {user: "root", refuse: true},
		"root by number":          {user: "0", refuse: true},
		"root with a group":       {user: "0:10001", refuse: true},
		"another user":            {user: serviceUser},
		"another user by name":    {user: "shop:shop"},
		"root without the bypass": {drop: []string{"cap_dac_override"}},
		"root without any capability": {
			user: "root", drop: []string{"ALL"},
		},
		"root given only the bypass back": {
			drop: []string{"ALL"}, add: []string{"DAC_OVERRIDE"},
			refuse: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			target := holding(
				volumeAt(secretDir),
				func(c *container.InspectResponse) {
					c.Config.User = each.user
					c.HostConfig.CapAdd = each.add
					c.HostConfig.CapDrop = each.drop
				},
			)

			err := planSecret(t, secretfile.Unreadable, target)

			var refusal *dockerx.Refusal
			if errors.As(err, &refusal) != each.refuse {
				t.Fatalf("refused = %v, want %v", err, each.refuse)
			}

			for _, kind := range slices.DeleteFunc(
				secretfile.Kinds(),
				func(k string) bool { return k == string(secretfile.Unreadable) },
			) {
				if err := planSecret(
					t, secretfile.Kind(kind), target,
				); err != nil {
					t.Fatalf("%s does not depend on the user: %v", kind, err)
				}
			}
		})
	}
}
