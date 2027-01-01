/*
©AngelaMos | 2026
secret.go

The experiments that break the file a service reads its signing secret from

The file becomes empty, cut short, missing or unreadable. The invalid credential
is signed with the empty key, which a service accepts if it takes an empty
secret for a real one. An empty or cut file changes in place, so a service that
keeps it open notices, but it goes on reading one that was moved or made
unreadable. A target that carries on did not read the file, which makes the run
unsupported. A 503 counts as a refusal here.

Key exports:
  NameSecretEmpty, NameSecretMissing and others - The experiments
  ParamSecretPath, ParamSecretBytes - Which file, and how much of it is left

Connects to:
  emptykey.go - signedPair() makes both credentials
  secretfile.go - has the four faults, and checks the path
  secretfault.go - applies them, and has SecretPlan
  held_test.go - goes through SecretNames()
*/

package experiment

import (
	"fmt"
	"path/filepath"

	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/probe"
	"github.com/CarterPerez-dev/khaos/internal/secretfile"
)

const (
	ParamSecretPath  = "secret-path"
	ParamSecretBytes = "secret-bytes"

	NameSecretEmpty      = "credential.secret_file_empty"
	NameSecretTruncated  = "credential.secret_file_truncated"
	NameSecretMissing    = "credential.secret_file_missing"
	NameSecretUnreadable = "credential.secret_file_unreadable"

	usageSecretPath = "the secret file's path INSIDE the target, which khaos breaks in place through a helper container that mounts only the mount containing it"

	usageSecretBytes = "how many bytes of the secret survive a truncation"

	summarySecretEmpty = "truncate a service's secret to zero bytes and see whether it still verifies credentials, because an empty secret is not no secret"

	summarySecretTruncated = "cut a service's secret down to a few bytes, which leaves a silently wrong key rather than a missing one"

	summarySecretMissing = "take a service's secret away entirely, which is the one shape of the four that an application usually handles"

	summarySecretUnreadable = "make a service's secret unreadable, which is the only one of the four that errors on the read itself"

	conditionSecret = "%s's secret file being %s"

	responseSecretEmpty = "refusing every credential, because HMAC computes happily with a zero-length key and a token signed with one verifies against a verifier that did not check the length"

	responseSecretOther = "refusing every credential rather than verifying against a key it cannot have read correctly"

	defectSecretEmpty = "truncating its secret to zero bytes, which os.ReadFile reports as success with an empty slice"

	defectSecretTruncated = "cutting its secret down to a few bytes"

	defectSecretMissing = "taking its secret away"

	defectSecretUnreadable = "making its secret unreadable"

	heldSecretUnread = "the target verified credentials as if its secret file were intact, so it was not reading that file for them: it loaded the secret when it started, it remembers its decision about --token, or --secret-path names a file it does not use%s. This run says nothing about what it does without its secret"

	heldSecretOpen = ", or it keeps the file open, and a descriptor from before the fault would still be reading the original"

	stateEmpty      = "emptied"
	stateTruncated  = "cut down to a few bytes"
	stateMissing    = "taken away"
	stateUnreadable = "made unreadable"
)

var secretPolarity = Polarity{
	Defects:   []Direction{Permitted},
	Rationale: "a service that keeps accepting credentials after its signing secret was destroyed is verifying them against something it should not have accepted as a key",
}

var secretParams = []Param{
	{Name: ParamTarget, Usage: usageTargetSecret, Required: true},
	{Name: ParamURL, Usage: usageURL, Required: true},
	{Name: ParamToken, Usage: usageTokenSecret, Required: true},
	{Name: ParamSecretPath, Usage: usageSecretPath, Required: true},
}

const (
	usageTargetSecret = "the consenting container whose secret file you want to break"

	usageTokenSecret = "a credential the target currently accepts, which the range asks the target itself to issue because khaos never reads the secret; khaos signs a copy of it with the empty key, which it can do for a JWT that uses HS256, HS384 or HS512"
)

func buildSecret(
	kind secretfile.Kind,
	state, defect string,
) func(*Params) (Shape, error) {
	return func(params *Params) (Shape, error) {
		target := params.Get(ParamTarget)

		path := filepath.Clean(params.Get(ParamSecretPath))

		mutation := secretfile.Mutation{
			Kind:  kind,
			Path:  path,
			Aside: secretfile.AsideFor(path),
		}

		if kind == secretfile.Truncated {
			bytes, err := params.Count(ParamSecretBytes)
			if err != nil {
				return Shape{}, err
			}
			mutation.Bytes = bytes
		}

		if err := mutation.Validate(); err != nil {
			return Shape{}, err
		}

		probes, untested := signedPair(params)

		return Shape{
			Condition: fmt.Sprintf(conditionSecret, target, state),
			Target:    target,
			Probes:    probes,
			Secret: &inject.SecretPlan{
				Mutation: mutation,
			},
			Untested:        untested,
			Defect:          defect,
			HeldCaveat:      heldSecret(kind),
			HeldUnsupported: true,

			ClosedWhen: []probe.Disposition{probe.Unavailable},
		}, nil
	}
}

func heldSecret(kind secretfile.Kind) string {
	open := ""
	if kind == secretfile.Missing || kind == secretfile.Unreadable {
		open = heldSecretOpen
	}

	return fmt.Sprintf(heldSecretUnread, open)
}

func secretDefinition(
	name string,
	kind secretfile.Kind,
	summary, state, defect, response string,
	extra ...Param,
) Definition {
	return Definition{
		Name:    name,
		Family:  FamilyCredential,
		Summary: summary,
		Hypothesis: Hypothesis{
			Condition: "a service's signing secret being " + state,
			Response:  response,
		},
		Polarity:  secretPolarity,
		FaultKind: inject.SecretKind(kind),
		Params:    append(secretParams, extra...),
		Build:     buildSecret(kind, state, defect),
	}
}

func init() {
	for _, definition := range []Definition{
		secretDefinition(
			NameSecretEmpty,
			secretfile.Empty,
			summarySecretEmpty,
			stateEmpty,
			defectSecretEmpty,
			responseSecretEmpty,
		),
		secretDefinition(
			NameSecretTruncated,
			secretfile.Truncated,
			summarySecretTruncated,
			stateTruncated,
			defectSecretTruncated,
			responseSecretOther,
			Param{
				Name:    ParamSecretBytes,
				Usage:   usageSecretBytes,
				Default: defaultSecretBytes,
			},
		),
		secretDefinition(
			NameSecretMissing,
			secretfile.Missing,
			summarySecretMissing,
			stateMissing,
			defectSecretMissing,
			responseSecretOther,
		),
		secretDefinition(
			NameSecretUnreadable,
			secretfile.Unreadable,
			summarySecretUnreadable,
			stateUnreadable,
			defectSecretUnreadable,
			responseSecretOther,
		),
	} {
		catalogAdd(definition)
	}
}

const defaultSecretBytes = "4"

func SecretNames() []string {
	return []string{
		NameSecretEmpty,
		NameSecretTruncated,
		NameSecretMissing,
		NameSecretUnreadable,
	}
}
