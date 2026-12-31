/*
©AngelaMos | 2026
dnsfault.go

The DNS faults, which khaos arms at its own resolver in a container

The resolver needs a container, because Docker's --dns takes no port and a
process without privileges cannot listen on port 53. So it outlives khaos. A
revert after a crash looks for it on the recorded network and disarms it. If the
resolver is gone or stopped, that counts as reverted, because the fault was only
in its memory.

Key exports:
  DNSKind, NeedsResolver - The kind of such a fault, and whether a kind is one
  ErrNoResolver, ErrResolverUnreachable - It is missing, or has no address

Connects to:
  registry.go - has the list that init() adds the faults to
  client.go, observe.go (dnsrv) - arm, disarm and confirm the fault
  resolver.go (dockerx) - finds the resolver and its nonce after a crash
  dnstier.go - builds the experiments with these faults
  experiment.go (cli) - attachResolver() connects to it before the baseline
*/

package inject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const (
	KindDNSPrefix = "dns-"

	errNoResolver = "%w: %s needs khaos's chaos resolver, and this run has none"

	errResolverUnreachable = "%w: the daemon gives none for %s on network %s"

	describeDNS = "%s, at khaos's own chaos resolver, which serves DNS inside its own container with nothing published to the host"
)

var ErrNoResolver = errors.New(
	"this mutation needs khaos's chaos resolver, which is not running",
)

var ErrResolverUnreachable = errors.New(
	"khaos's chaos resolver is running and has no address khaos can reach it on",
)

func DNSKind(kind dnsrv.Kind) string {
	return KindDNSPrefix + string(kind)
}

type dnsMutator struct {
	kind dnsrv.Kind
}

func init() {
	for _, name := range dnsrv.Kinds() {
		kind := dnsrv.Kind(name)
		registry[DNSKind(kind)] = dnsMutator{kind: kind}
	}
}

func (m dnsMutator) Describe(env Env, target dockerx.Target) string {
	trap := env.DNSTrap
	if trap.Kind != m.kind {
		trap = dnsrv.Trap{Kind: m.kind}
	}

	return fmt.Sprintf(describeDNS, trap.Describe(target.Name))
}

type dnsPayload struct {
	Trap    dnsrv.Trap `json:"trap"`
	Network string     `json:"network"`
	Address string     `json:"address"`
	Control string     `json:"control"`
}

func (m dnsMutator) Plan(
	_ context.Context,
	env Env,
	_ dockerx.Target,
) (json.RawMessage, error) {
	if env.Resolver == nil {
		return nil, fmt.Errorf(errNoResolver, ErrNoResolver, DNSKind(m.kind))
	}

	if env.DNSTrap.Kind != m.kind {
		return nil, fmt.Errorf(
			errWrongTrapKind,
			ErrTrapMismatch,
			env.DNSTrap.Kind,
			m.kind,
		)
	}

	trap := env.DNSTrap

	if err := trap.Validate(); err != nil {
		return nil, err
	}

	return journal.EncodePayload(dnsPayload{
		Trap:    trap,
		Network: env.ResolverNetwork,
		Address: env.Resolver.DNS,
		Control: env.Resolver.Control,
	})
}

func (m dnsMutator) Apply(
	ctx context.Context,
	env Env,
	_ dockerx.Target,
	raw json.RawMessage,
) error {
	if env.Resolver == nil {
		return fmt.Errorf(errNoResolver, ErrNoResolver, DNSKind(m.kind))
	}

	var payload dnsPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return err
	}

	_, err := env.Resolver.Arm(ctx, payload.Trap)

	return err
}

func (m dnsMutator) Revert(
	ctx context.Context,
	env Env,
	record journal.Record,
) error {
	client := env.Resolver

	if client == nil {
		var payload dnsPayload
		if err := record.DecodePayload(&payload); err != nil {
			return err
		}

		var err error
		client, err = reconnectResolver(ctx, env, payload)
		if err != nil {
			return err
		}
	}

	if client == nil {
		return nil
	}

	return client.Disarm(ctx)
}

func reconnectResolver(
	ctx context.Context,
	env Env,
	payload dnsPayload,
) (*dnsrv.Client, error) {
	if env.Docker == nil || payload.Network == "" {
		return nil, ErrNoResolver
	}

	resolver, err := env.Docker.FindResolver(ctx, payload.Network)
	if err != nil {
		if errors.Is(err, dockerx.ErrResolverNotFound) {
			return nil, nil
		}
		return nil, err
	}

	if !resolver.Running {
		return nil, nil
	}

	if resolver.Address == "" {
		return nil, fmt.Errorf(
			errResolverUnreachable,
			ErrResolverUnreachable,
			resolver.Name,
			payload.Network,
		)
	}

	return dnsrv.NewClient(
		resolver.Address,
		dockerx.ResolverControlURL(resolver.Address),
		resolver.Nonce,
		payload.Control,
	), nil
}

func (m dnsMutator) Confirm(
	_ context.Context,
	env Env,
	target dockerx.Target,
) (string, bool, error) {
	if env.Resolver == nil {
		return "", false, fmt.Errorf(
			errNoResolver,
			ErrNoResolver,
			DNSKind(m.kind),
		)
	}

	trap := env.DNSTrap
	if trap.Kind != m.kind {
		trap = dnsrv.Trap{Kind: m.kind, Host: target.Name}
	}

	return env.Resolver.Observe(trap)
}

func NeedsResolver(kind string) bool {
	mutator, ok := registry[kind]
	if !ok {
		return false
	}

	_, isDNS := mutator.(dnsMutator)

	return isDNS
}

func (dnsMutator) Prefix() string { return KindDNSPrefix }
