/*
©AngelaMos | 2026
proxyfault.go

The network faults that khaos's own proxy causes in front of a dependency

Arming swaps one value in the proxy, so a fault is never applied or reverted
halfway. Confirm returns what a connection through the proxy showed, because
its counters only say what it tried to do. If khaos was killed, the proxy is
gone as well, and nothing is left to revert.

Key exports:
  ProxyKind - The kind of such a fault
  ErrNoProxy, ErrProxyFaultMismatch - This run has no proxy, or another fault

Connects to:
  proxy.go, observe.go (proxy) - arm, lift and confirm the fault
  network.go, identity.go, control.go (experiment) - use these faults
  experiment.go (cli) - opens the proxy and puts it into Env
*/

package inject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/inject/proxy"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const (
	KindProxyPrefix = "proxy-"

	errNoProxy    = "%w: %s needs khaos's fault proxy, and this run did not start one"
	errWrongFault = "%w: this run armed %q but the mutation is %q"

	confirmProxy = "dialling khaos's own fault proxy and asserting the observable the armed fault is"

	describeProxy = "%s, through khaos's own proxy, which holds no capabilities and cannot reach the host"
)

var ErrNoProxy = errors.New(
	"this mutation needs a fault proxy that is not running",
)

var ErrProxyFaultMismatch = errors.New(
	"the armed proxy fault does not match the mutation being applied",
)

func ProxyKind(kind proxy.Kind) string {
	return KindProxyPrefix + string(kind)
}

type proxyMutator struct {
	kind proxy.Kind
}

func init() {
	for _, name := range proxy.Kinds() {
		kind := proxy.Kind(name)
		registry[ProxyKind(kind)] = proxyMutator{kind: kind}
	}
}

func (m proxyMutator) Describe(env Env, target dockerx.Target) string {
	fault := env.ProxyFault
	if fault.Kind != m.kind {
		fault = proxy.Fault{Kind: m.kind}
	}

	return fmt.Sprintf(describeProxy, fault.Describe(target.Name))
}

func (m proxyMutator) Plan(
	_ context.Context,
	env Env,
	_ dockerx.Target,
) (json.RawMessage, error) {
	if env.Proxy == nil {
		return nil, fmt.Errorf(errNoProxy, ErrNoProxy, ProxyKind(m.kind))
	}

	if env.ProxyFault.Kind != m.kind {
		return nil, fmt.Errorf(
			errWrongFault,
			ErrProxyFaultMismatch,
			env.ProxyFault.Kind,
			m.kind,
		)
	}

	if err := env.ProxyFault.Validate(); err != nil {
		return nil, err
	}

	return journal.EncodePayload(env.ProxyFault)
}

func (m proxyMutator) Apply(
	_ context.Context,
	env Env,
	_ dockerx.Target,
	raw json.RawMessage,
) error {
	if env.Proxy == nil {
		return fmt.Errorf(errNoProxy, ErrNoProxy, ProxyKind(m.kind))
	}

	var fault proxy.Fault
	if err := json.Unmarshal(raw, &fault); err != nil {
		return err
	}

	return env.Proxy.Arm(fault)
}

func (m proxyMutator) Revert(
	_ context.Context,
	env Env,
	_ journal.Record,
) error {
	if env.Proxy == nil {
		return nil
	}

	env.Proxy.Disarm()

	return nil
}

func (m proxyMutator) Confirm(
	ctx context.Context,
	env Env,
	_ dockerx.Target,
) (string, bool, error) {
	if env.Proxy == nil {
		return "", false, fmt.Errorf(errNoProxy, ErrNoProxy, ProxyKind(m.kind))
	}

	return env.Proxy.Observe(ctx, m.kind)
}

func (proxyMutator) Prefix() string { return KindProxyPrefix }
