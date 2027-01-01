/*
©AngelaMos | 2026
registry.go

The registry of all faults, with the ones that need nothing but a container

Every fault is a Mutator. The session writes what Plan returns into the journal
before it calls Apply, so a killed khaos leaves behind what Revert needs.
`khaos inject` offers only pausing and disconnecting. A restart is bookkeeping
of khaos itself, and the other faults belong to an experiment. Docker calls a
paused container running, so only Plan notices one that is paused already.

Key exports:
  Env - Docker, what this run has set up, and Note for what came back changed
  Mutator - What every fault has to do, from Describe to Revert
  Lookup, DirectKinds, NeedsProxy and others - Find faults, and ask about them

Connects to:
  authzfault.go, envfault.go and others - add their faults from init()
  session.go (run) - journals, applies, confirms and reverts a Mutator
  inject.go, experiment.go (cli) - look faults up and ask what they need
  actions.go (dockerx) - pauses, disconnects and reconnects the container
*/

package inject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"github.com/moby/moby/api/types/network"

	"github.com/CarterPerez-dev/khaos/internal/authz"
	"github.com/CarterPerez-dev/khaos/internal/dbx"
	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/idp"
	"github.com/CarterPerez-dev/khaos/internal/inject/proxy"
	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/pki"
)

const (
	KindPause      = "container-pause"
	KindRestart    = "container-restart"
	KindDisconnect = "network-disconnect"

	errUnknownKind   = "%w: %q (known kinds: %s)"
	errAlreadyPaused = "%w: %s was paused before khaos was asked to pause it, so khaos has no fault to apply and will not unpause a container it did not freeze"
	errNoNetworks    = "%s is not attached to any network, so there is nothing to disconnect"

	confirmPause      = "reading the container back as paused"
	confirmDisconnect = "reading the container back as detached from every network"

	describePause      = "freeze every process in %s so it stops answering without closing its connections"
	describeRestart    = "stop %s and start it again, so it initialises without a dependency it already had"
	confirmRestart     = "%s is stopped, read back off the daemon"
	describeDisconnect = "detach %s from every network, then restore its aliases, links, gateway priority, driver options and any pinned address; Docker may allocate a new MAC when recreating an endpoint, and a new address where none was pinned"

	noteAddressMoved = "%s now has the address %s on network %s, where it had %s before the fault; nobody had pinned one, so Docker chose again"
)

var ErrAlreadyPaused = errors.New("that container is already paused")

var ErrUnknownKind = errors.New(
	"no injector is registered for this mutation kind",
)

type Env struct {
	Docker *dockerx.Client

	Note func(string)

	Proxy      *proxy.Proxy
	ProxyFault proxy.Fault
	IdP        *idp.Provider
	IdPTrap    idp.Trap

	Authority *pki.Authority
	PKITrap   pki.Trap

	Authz     *authz.Dependency
	AuthzTrap authz.Trap

	Resolver        *dnsrv.Client
	ResolverNetwork string
	DNSTrap         dnsrv.Trap

	Cred     *dbx.Tier
	CredTrap dbx.Trap
	CredPlan CredPlan

	EnvPlan *EnvPlan

	SecretPlan *SecretPlan
}

type Mutator interface {
	Describe(Env, dockerx.Target) string
	Plan(context.Context, Env, dockerx.Target) (json.RawMessage, error)
	Apply(context.Context, Env, dockerx.Target, json.RawMessage) error
	Confirm(context.Context, Env, dockerx.Target) (string, bool, error)
	Revert(context.Context, Env, journal.Record) error
}

var registry = map[string]Mutator{
	KindPause:      pauseMutator{},
	KindRestart:    restartMutator{},
	KindDisconnect: disconnectMutator{},
}

func Lookup(kind string) (Mutator, error) {
	mutator, ok := registry[kind]
	if !ok {
		return nil, fmt.Errorf(
			errUnknownKind,
			ErrUnknownKind,
			kind,
			strings.Join(DirectKinds(), ", "),
		)
	}
	return mutator, nil
}

func Kinds() []string {
	kinds := make([]string, 0, len(registry))
	for kind := range registry {
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	return kinds
}

func DirectKinds() []string {
	kinds := make([]string, 0, len(registry))
	for kind, mutator := range registry {
		if inProcess(mutator) || internal(mutator) {
			continue
		}
		kinds = append(kinds, kind)
	}
	slices.Sort(kinds)
	return kinds
}

type perRun interface {
	Prefix() string
}

func inProcess(mutator Mutator) bool {
	_, ok := mutator.(perRun)
	return ok
}

type obligation interface {
	Obligation()
}

func internal(mutator Mutator) bool {
	_, ok := mutator.(obligation)
	return ok
}

func PerRunPrefixes() []string {
	seen := map[string]bool{}

	for _, mutator := range registry {
		tier, ok := mutator.(perRun)
		if !ok {
			continue
		}
		seen[tier.Prefix()] = true
	}

	prefixes := make([]string, 0, len(seen))
	for prefix := range seen {
		prefixes = append(prefixes, prefix)
	}
	slices.Sort(prefixes)

	return prefixes
}

func ObligationKinds() []string {
	kinds := make([]string, 0, len(registry))

	for kind, mutator := range registry {
		if internal(mutator) {
			kinds = append(kinds, kind)
		}
	}

	slices.Sort(kinds)

	return kinds
}

func IsDirect(kind string) bool {
	return slices.Contains(DirectKinds(), kind)
}

func NeedsProxy(kind string) bool {
	mutator, ok := registry[kind]
	if !ok {
		return false
	}
	_, isProxy := mutator.(proxyMutator)
	return isProxy
}

func NeedsIdP(kind string) bool {
	mutator, ok := registry[kind]
	if !ok {
		return false
	}
	_, isIdP := mutator.(idpMutator)
	return isIdP
}

func NeedsPKI(kind string) bool {
	mutator, ok := registry[kind]
	if !ok {
		return false
	}

	_, isPKI := mutator.(pkiMutator)

	return isPKI
}

type pauseMutator struct{}

func (pauseMutator) Describe(_ Env, t dockerx.Target) string {
	return fmt.Sprintf(describePause, t.Name)
}

type pausePayload struct {
	AlreadyPaused bool `json:"already_paused"`
}

func (pauseMutator) Plan(
	ctx context.Context,
	env Env,
	t dockerx.Target,
) (json.RawMessage, error) {
	paused, err := env.Docker.Paused(ctx, t.ID)
	if err != nil {
		return nil, err
	}

	if paused {
		return nil, fmt.Errorf(errAlreadyPaused, ErrAlreadyPaused, t.Name)
	}

	return journal.EncodePayload(pausePayload{})
}

func (pauseMutator) Apply(
	ctx context.Context,
	env Env,
	t dockerx.Target,
	_ json.RawMessage,
) error {
	return env.Docker.Pause(ctx, t.ID)
}

func (pauseMutator) Revert(
	ctx context.Context,
	env Env,
	record journal.Record,
) error {
	var payload pausePayload
	if len(record.Payload) > 0 {
		if err := record.DecodePayload(&payload); err != nil {
			return err
		}
	}

	if payload.AlreadyPaused {
		return nil
	}

	paused, err := env.Docker.Paused(ctx, record.TargetID)
	if err != nil {
		return err
	}
	if !paused {
		return nil
	}
	return env.Docker.Unpause(ctx, record.TargetID)
}

type attachment struct {
	Network    string                      `json:"network"`
	EndpointID string                      `json:"endpoint_id,omitempty"`
	IPAMConfig *network.EndpointIPAMConfig `json:"ipam_config,omitempty"`
	Aliases    []string                    `json:"aliases,omitempty"`
	Links      []string                    `json:"links,omitempty"`
	DriverOpts map[string]string           `json:"driver_opts,omitempty"`
	MacAddress string                      `json:"mac_address,omitempty"`
	GwPriority int                         `json:"gw_priority,omitempty"`
	Address    netip.Addr                  `json:"address,omitzero"`
	IPv6       netip.Addr                  `json:"ipv6,omitzero"`
}

type disconnectPayload struct {
	Attachments []attachment `json:"attachments"`
}

func (a attachment) settings() *network.EndpointSettings {
	settings := &network.EndpointSettings{
		IPAMConfig: a.IPAMConfig,
		Aliases:    a.Aliases,
		Links:      a.Links,
		DriverOpts: a.DriverOpts,
		GwPriority: a.GwPriority,
	}
	if a.MacAddress != "" {
		var mac network.HardwareAddr
		if err := mac.UnmarshalText([]byte(a.MacAddress)); err == nil {
			settings.MacAddress = mac
		}
	}

	return settings
}

type disconnectMutator struct{}

func (disconnectMutator) Describe(_ Env, t dockerx.Target) string {
	return fmt.Sprintf(describeDisconnect, t.Name)
}

func (disconnectMutator) Plan(
	ctx context.Context,
	env Env,
	t dockerx.Target,
) (json.RawMessage, error) {
	endpoints, err := env.Docker.Endpoints(ctx, t.ID)
	if err != nil {
		return nil, err
	}

	if len(endpoints) == 0 {
		return nil, fmt.Errorf(errNoNetworks, t.Name)
	}

	names := make([]string, 0, len(endpoints))
	for name := range endpoints {
		names = append(names, name)
	}
	slices.Sort(names)

	payload := disconnectPayload{Attachments: make([]attachment, 0, len(names))}
	for _, name := range names {
		settings := endpoints[name]
		entry := attachment{Network: name}
		if settings != nil {
			entry.EndpointID = settings.EndpointID
			entry.IPAMConfig = settings.IPAMConfig
			entry.Aliases = settings.Aliases
			entry.Links = settings.Links
			entry.DriverOpts = settings.DriverOpts
			entry.GwPriority = settings.GwPriority
			if settings.IPAddress.IsValid() {
				entry.Address = settings.IPAddress
			}
			if settings.GlobalIPv6Address.IsValid() {
				entry.IPv6 = settings.GlobalIPv6Address
			}
			if mac := settings.MacAddress.String(); mac != "" {
				entry.MacAddress = mac
			}
		}
		payload.Attachments = append(payload.Attachments, entry)
	}

	return journal.EncodePayload(payload)
}

func (disconnectMutator) Apply(
	ctx context.Context,
	env Env,
	t dockerx.Target,
	raw json.RawMessage,
) error {
	var payload disconnectPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return err
	}

	for _, entry := range payload.Attachments {
		if err := env.Docker.Disconnect(ctx, entry.Network, t.ID); err != nil {
			return err
		}
	}

	return nil
}

func (disconnectMutator) Revert(
	ctx context.Context,
	env Env,
	record journal.Record,
) error {
	var payload disconnectPayload
	if err := record.DecodePayload(&payload); err != nil {
		return err
	}

	endpoints, err := env.Docker.Endpoints(ctx, record.TargetID)
	if err != nil {
		return err
	}

	var failures []error

	for _, entry := range payload.Attachments {
		if current, attached := endpoints[entry.Network]; attached {
			failures = append(
				failures, entry.restored(env, record.TargetName, current),
			)
			continue
		}
		if err := env.Docker.Connect(
			ctx,
			entry.Network,
			record.TargetID,
			entry.settings(),
		); err != nil {
			failures = append(failures, err)
			continue
		}
		current, err := env.Docker.Endpoints(ctx, record.TargetID)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		failures = append(failures, entry.restored(
			env, record.TargetName, current[entry.Network],
		))
	}

	return errors.Join(failures...)
}

func (a attachment) restored(
	env Env,
	target string,
	current *network.EndpointSettings,
) error {
	if err := a.verify(current); err != nil {
		return err
	}

	for _, address := range []struct{ before, now netip.Addr }{
		{a.Address, current.IPAddress},
		{a.IPv6, current.GlobalIPv6Address},
	} {
		if env.Note != nil && address.before.IsValid() &&
			address.now.IsValid() && address.before != address.now {
			env.Note(fmt.Sprintf(
				noteAddressMoved,
				target,
				address.now,
				a.Network,
				address.before,
			))
		}
	}

	return nil
}

func (a attachment) verify(current *network.EndpointSettings) error {
	if current == nil {
		return fmt.Errorf("network %s has no restored endpoint", a.Network)
	}

	pinned := network.EndpointIPAMConfig{}
	if a.IPAMConfig != nil {
		pinned = *a.IPAMConfig
	}

	fields := map[string]bool{
		"aliases":          sameNames(a.Aliases, current.Aliases),
		"links":            sameNames(a.Links, current.Links),
		"driver options":   maps.Equal(a.DriverOpts, current.DriverOpts),
		"gateway priority": a.GwPriority == current.GwPriority,
		"MAC address": a.MacAddress == "" || a.recreated(current) ||
			strings.EqualFold(a.MacAddress, current.MacAddress.String()),
		"IPv4 address": a.Address == current.IPAddress ||
			a.reassigned(a.Address, pinned.IPv4Address, current),
		"IPv6 address": a.IPv6 == current.GlobalIPv6Address ||
			a.reassigned(a.IPv6, pinned.IPv6Address, current),
		"IPAM": a.IPAMConfig == nil ||
			reflect.DeepEqual(a.IPAMConfig, current.IPAMConfig),
	}
	var failures []error
	for field, matches := range fields {
		if !matches {
			failures = append(failures, fmt.Errorf(
				"network %s restored with different %s; reconcile the endpoint before reclaiming",
				a.Network,
				field,
			))
		}
	}
	return errors.Join(failures...)
}

func (a attachment) recreated(current *network.EndpointSettings) bool {
	return a.EndpointID != "" && a.EndpointID != current.EndpointID
}

func (a attachment) reassigned(
	before, pinned netip.Addr,
	current *network.EndpointSettings,
) bool {
	return !before.IsValid() || a.recreated(current) &&
		(!pinned.IsValid() || current.EndpointID == "")
}

func sameNames(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

func (pauseMutator) Confirm(
	ctx context.Context,
	env Env,
	t dockerx.Target,
) (string, bool, error) {
	paused, err := env.Docker.Paused(ctx, t.ID)
	if err != nil || !paused {
		return "", false, err
	}
	return confirmPause, true, nil
}

func (disconnectMutator) Confirm(
	ctx context.Context,
	env Env,
	t dockerx.Target,
) (string, bool, error) {
	endpoints, err := env.Docker.Endpoints(ctx, t.ID)
	if err != nil {
		return "", false, err
	}
	if len(endpoints) != 0 {
		return "", false, nil
	}
	return confirmDisconnect, true, nil
}

type restartMutator struct{}

func (restartMutator) Describe(_ Env, t dockerx.Target) string {
	return fmt.Sprintf(describeRestart, t.Name)
}

type RestartPayload struct {
	WasRunning bool `json:"was_running"`
}

func (restartMutator) Plan(
	ctx context.Context,
	env Env,
	t dockerx.Target,
) (json.RawMessage, error) {
	running, err := env.Docker.Running(ctx, t.ID)
	if err != nil {
		return nil, err
	}

	return journal.EncodePayload(RestartPayload{WasRunning: running})
}

func (restartMutator) Apply(
	ctx context.Context,
	env Env,
	t dockerx.Target,
	_ json.RawMessage,
) error {
	return env.Docker.Stop(ctx, t.ID)
}

func (restartMutator) Revert(
	ctx context.Context,
	env Env,
	record journal.Record,
) error {
	var payload RestartPayload
	if len(record.Payload) > 0 {
		if err := record.DecodePayload(&payload); err != nil {
			return err
		}
	}

	if !payload.WasRunning {
		return nil
	}

	running, err := env.Docker.Running(ctx, record.TargetID)
	if err != nil {
		return err
	}

	if running {
		return nil
	}

	return env.Docker.Start(ctx, record.TargetID)
}

func (restartMutator) Confirm(
	ctx context.Context,
	env Env,
	t dockerx.Target,
) (string, bool, error) {
	running, err := env.Docker.Running(ctx, t.ID)
	if err != nil || running {
		return "", false, err
	}

	return fmt.Sprintf(confirmRestart, t.Name), true, nil
}

func (restartMutator) Obligation() {}
