/*
©AngelaMos | 2026
tier.go

Runs one fault on a database role, from the login before it to the cleanup

The experiment creates a Tier for its probes, and the run opens it later, once
it has read the admin password. Observe() asks the database whether the fault
is there, because an ALTER succeeds even if it changes nothing. Disarm()
restores even a role that khaos has made, since the recovery is measured after
it. Dropping that role is left to Close().

Key exports:
  Tier, NewTier - One fault with its admin connection and the held session
  Current, Wrong, Held - What the three probes ask the database
  MintedRole - A random name for the role of one run

Connects to:
  dbx.go, session.go, trap.go - the statements, the logins and the fault
  credential.go (experiment), credtier.go - create it, and probe with it
  credlifecycle.go, credfault.go - open and close it, arm and disarm it
*/

package dbx

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	rolePrefix    = "khaos_cred_"
	roleNonceLen  = 12
	passwordLabel = "khaos"

	errNotOpen = "%w: the credential tier was never opened, so khaos has no engine to ask"

	errAlreadyOpen = "%w: this credential tier is already open"

	errMintRole = "minting %s on the %s: %w"

	errNoOriginal = "%w: khaos has no original credential to restore for %s, so it will not guess one"

	terminationGrace = 2 * time.Second
	terminationPoll  = 50 * time.Millisecond

	errNoneTerminated = "%w: the %s listed no session of %s to terminate, and khaos holds one itself. MySQL and MariaDB show another role's sessions only to a role with the PROCESS privilege"

	errStillServed = "%w: the %s reported %d terminated, and the one khaos holds still answers"

	confirmRotated = "a new connection on the rotated-away password is refused by the engine (%s) while the rotated-to password is accepted"

	confirmTerminated = confirmRotated + "; sessions terminated: %d, and the one khaos held no longer answers"

	confirmLocked = "a new connection presenting the correct password is refused because the account is locked (%s)"

	confirmExpired = "a new connection presenting the correct password is refused because the credential's validity has passed (%s)"

	detailNotOpen = "khaos's own credential tier is not open, so this probe measured nothing"
)

var ErrNotOpen = errors.New(
	"this credential tier has no open client",
)

var ErrAlreadyOpen = errors.New(
	"this credential tier is already open",
)

var ErrNoOriginal = errors.New(
	"khaos cannot restore a credential it never held",
)

var ErrNotTerminated = errors.New(
	"the sessions this fault has to terminate are still open",
)

type Tier struct {
	mu sync.Mutex

	trap   Trap
	client *Client

	session *Session

	current  Credential
	original Credential
	previous Credential

	terminated int

	version string
	armed   bool
}

func NewTier(trap Trap) *Tier {
	return &Tier{trap: trap}
}

func (t *Tier) Trap() Trap {
	t.mu.Lock()
	defer t.mu.Unlock()

	return t.trap
}

func (t *Tier) Engine() Engine {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.client == nil {
		return ""
	}

	return t.client.Engine()
}

func (t *Tier) Version() string {
	t.mu.Lock()
	defer t.mu.Unlock()

	return t.version
}

func (t *Tier) Role() string {
	t.mu.Lock()
	defer t.mu.Unlock()

	return t.trap.Role
}

func (t *Tier) Open(
	ctx context.Context,
	config Config,
	subject Credential,
) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.client != nil {
		return fmt.Errorf(errAlreadyOpen, ErrAlreadyOpen)
	}

	client, err := Open(config)
	if err != nil {
		return err
	}

	if err := client.Ping(ctx); err != nil {
		_ = client.Close()
		return err
	}

	version, err := client.Version(ctx)
	if err != nil {
		_ = client.Close()
		return err
	}

	t.client = client
	t.version = version

	if t.trap.Minted {
		minted := Credential{
			Role:     t.trap.Role,
			Password: newPassword(),
		}

		if err := client.CreateRole(ctx, minted); err != nil {
			_ = client.Close()
			t.client = nil

			return fmt.Errorf(errMintRole, minted.Role, config.Engine, err)
		}

		t.original = minted
	} else {
		if subject.Role == "" || subject.Password == "" {
			_ = client.Close()
			t.client = nil

			return fmt.Errorf(errNoOriginal, ErrNoOriginal, t.trap.Role)
		}

		t.original = subject
	}

	t.current = t.original

	session, err := client.Hold(ctx, t.current)
	if err != nil {
		return errors.Join(err, t.closeLocked(ctx))
	}

	t.session = session

	return nil
}

func MintedRole() string {
	return rolePrefix + strings.ToLower(rand.Text()[:roleNonceLen])
}

func newPassword() string {
	return passwordLabel + rand.Text()
}

func (t *Tier) Arm(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.client == nil {
		return fmt.Errorf(errNotOpen, ErrNotOpen)
	}

	replacement := Credential{
		Role:     t.trap.Role,
		Password: newPassword(),
	}

	if t.trap.Inert {
		replacement = t.current
	}

	t.previous = t.current

	switch t.trap.Kind {
	case Rotate, PoolRotate, RotateTerminate:
		if err := t.client.Rotate(ctx, replacement); err != nil {
			return err
		}

		t.current = replacement

		if t.trap.Kind != RotateTerminate || t.trap.Inert {
			break
		}

		terminated, err := t.client.Terminate(ctx, t.trap.Role)
		if err != nil {
			return err
		}
		if terminated == 0 {
			return fmt.Errorf(
				errNoneTerminated,
				ErrNotTerminated,
				t.client.Engine(),
				t.trap.Role,
			)
		}

		t.terminated = terminated

	case Lock:
		if t.trap.Inert {
			break
		}
		if err := t.client.Lock(ctx, t.trap.Role); err != nil {
			return err
		}

	case Expire:
		if t.trap.Inert {
			break
		}
		if err := t.client.Expire(ctx, t.trap.Role); err != nil {
			return err
		}

	default:
		return t.trap.Validate()
	}

	t.armed = true

	return nil
}

func (t *Tier) Observe(ctx context.Context) (string, bool, error) {
	t.mu.Lock()
	client := t.client
	trap := t.trap
	previous := t.previous
	current := t.current
	terminated := t.terminated
	t.mu.Unlock()

	if client == nil {
		return "", false, fmt.Errorf(errNotOpen, ErrNotOpen)
	}

	if trap.RotatesPassword() {
		away := client.Try(ctx, previous)
		if away.Answer != Refused {
			return "", false, nil
		}

		if live := client.Try(ctx, current); live.Answer != Served {
			return "", false, nil
		}

		if trap.Kind != RotateTerminate {
			return fmt.Sprintf(confirmRotated, away.Detail), true, nil
		}

		if !t.heldTerminated(ctx) {
			return "", false, fmt.Errorf(
				errStillServed, ErrNotTerminated, client.Engine(), terminated,
			)
		}

		return fmt.Sprintf(
			confirmTerminated,
			away.Detail,
			terminated,
		), true, nil
	}

	answer := client.Try(ctx, current)

	switch trap.Kind {
	case Lock:
		if answer.Answer != Locked {
			return "", false, nil
		}

		return fmt.Sprintf(confirmLocked, answer.Detail), true, nil

	case Expire:
		if !provesExpiry(client.Engine(), answer.Answer) {
			return "", false, nil
		}

		return fmt.Sprintf(confirmExpired, answer.Detail), true, nil

	default:
		return "", false, nil
	}
}

func provesExpiry(engine Engine, answer Answer) bool {
	if engine == Postgres {
		return answer == Refused
	}

	return answer == Expired || answer == MustReset
}

func (t *Tier) heldTerminated(ctx context.Context) bool {
	deadline := time.After(terminationGrace)

	for t.Held(ctx).Answer != Terminated {
		select {
		case <-ctx.Done():
			return false
		case <-deadline:
			return false
		case <-time.After(terminationPoll):
		}
	}

	return true
}

func (t *Tier) Disarm(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.client == nil {
		return fmt.Errorf(errNotOpen, ErrNotOpen)
	}

	var failures []error

	if t.original.Password == "" {
		return fmt.Errorf(errNoOriginal, ErrNoOriginal, t.trap.Role)
	}

	switch t.trap.Kind {
	case Lock:
		if err := t.client.Unlock(ctx, t.trap.Role); err != nil {
			failures = append(failures, err)
		}
	case Expire:
		if err := t.client.Unexpire(ctx, t.original); err != nil {
			failures = append(failures, err)
		}
	default:
		if err := t.client.Rotate(ctx, t.original); err != nil {
			failures = append(failures, err)
		}
	}

	if len(failures) == 0 {
		t.current = t.original
		t.armed = false
	}

	return errors.Join(failures...)
}

func (t *Tier) Current(ctx context.Context) Result {
	t.mu.Lock()
	client := t.client
	cred := t.current
	t.mu.Unlock()

	if client == nil {
		return notOpen()
	}

	return client.Try(ctx, cred)
}

func (t *Tier) Wrong(ctx context.Context) Result {
	t.mu.Lock()
	client := t.client
	t.mu.Unlock()

	if client == nil {
		return notOpen()
	}

	return client.Try(ctx, t.wrong())
}

func (t *Tier) wrong() Credential {
	t.mu.Lock()
	defer t.mu.Unlock()

	return Credential{Role: t.trap.Role, Password: newPassword()}
}

func (t *Tier) Held(ctx context.Context) Result {
	t.mu.Lock()
	session := t.session
	t.mu.Unlock()

	if session == nil {
		return notOpen()
	}

	return session.Query(ctx)
}

func notOpen() Result {
	return Result{Answer: Misconfigured, Detail: detailNotOpen}
}

func (t *Tier) Close(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	return t.closeLocked(ctx)
}

func (t *Tier) closeLocked(ctx context.Context) error {
	var failures []error

	if t.session != nil {
		if err := t.session.Close(); err != nil {
			failures = append(failures, err)
		}
		t.session = nil
	}

	if t.client == nil {
		return errors.Join(failures...)
	}

	if t.trap.Minted {
		if _, err := t.client.Terminate(ctx, t.trap.Role); err != nil {
			failures = append(failures, err)
		}
		if err := t.client.DropRole(ctx, t.trap.Role); err != nil {
			failures = append(failures, err)
		}
	}

	if err := t.client.Close(); err != nil {
		failures = append(failures, err)
	}

	t.client = nil

	return errors.Join(failures...)
}
