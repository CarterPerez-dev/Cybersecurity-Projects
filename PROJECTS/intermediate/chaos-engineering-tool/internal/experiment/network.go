/*
©AngelaMos | 2026
network.go

The network experiments that put khaos's proxy in front of a dependency

The proxy holds, resets, closes, delays or cuts what goes through it. Where it
listens and what it forwards to are parameters, so the experiments also work
without khaos's own range. The default --delay of 2s is longer than the 500ms
that the range's proxied gateway waits. The default --bytes of 16 ends inside
the status line of an HTTP answer, so an HTTP client gets an error and no body.

Key exports:
  NameDependencyHang, NameDependencyPartial and others - The experiments
  ParamProxyListen, ParamProxyUpstream, ParamProxyProbe - The proxy's flags

Connects to:
  proxy.go, fault.go - the proxy and its faults
  identity.go, control.go - put the same proxy in front of their dependencies
  idptier.go - uses ParamDelay for faults of its own
  experiment.go (cli) - starts the proxy, and counts what the target sends
*/

package experiment

import (
	"fmt"
	"strconv"
	"unicode/utf8"

	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/inject/proxy"
)

const (
	NameDependencyHang      = "network.dependency_hang"
	NameDependencyReset     = "network.dependency_reset"
	NameDependencyEOF       = "network.dependency_eof"
	NameDependencyLatency   = "network.dependency_latency"
	NameDependencyPartial   = "network.dependency_partial"
	NameDependencySlowClose = "network.dependency_slow_close"

	ParamDelay = "delay"
	ParamBytes = "bytes"

	ParamProxyListen   = "proxy-listen"
	ParamProxyUpstream = "proxy-upstream"
	ParamProxyProbe    = "proxy-probe"

	usageProxyListen   = "the host address khaos binds its fault proxy on, which must be the address your target already dials for this dependency; it has to be a Docker bridge address, because a container cannot reach loopback and khaos will not bind a wildcard"
	usageProxyUpstream = "the real dependency khaos's proxy forwards to, as host:port"
	usageProxyProbe    = `what khaos says to that dependency to confirm the fault, which has to bring back an answer when nothing is wrong: http, resp for Redis, or the bytes themselves, with \r\n, \x00 and the like written out`

	probeHTTP = "http"
	probeRESP = "resp"

	errProxyProbe = `--%s was given as %#q; it takes http, resp, or the bytes to send, with a line end written as \r\n and any other byte as \x00`

	usageDelay = "how long khaos's proxy holds each exchange with the dependency"
	usageBytes = "how many bytes of the dependency's answer to deliver before closing"

	defaultDelay = "2s"

	defaultBytes = "16"

	hangCondition      = "%s accepting connections and never answering them"
	resetCondition     = "%s resetting the connections its caller opens"
	eofCondition       = "%s closing the connections its caller opens without answering"
	latencyCondition   = "every exchange with %s taking %s longer"
	partialCondition   = "%s answering with only the first %d bytes and then closing"
	slowCloseCondition = "%s answering in full but holding the connection open %s longer"

	hangSummary      = "accept the target's connections to its dependency and never answer, which is the failure shape that finds a missing timeout"
	resetSummary     = "reset the target's connections to its dependency, which is the failure shape that finds a swallowed error in the deny path"
	eofSummary       = "close the target's connections to its dependency cleanly, which is what a stopped dependency looks like to its peer"
	latencySummary   = "slow every exchange with the dependency, which finds a timeout that is too generous rather than missing"
	partialSummary   = "truncate the dependency's answer, which finds a parser treating a short read as an empty success"
	slowCloseSummary = "answer in full but never close, which stalls a caller that waits for the close rather than for a length"

	proxyResponse = "refusing credentials it would have refused anyway, rather than letting them through"
)

var proxyPolarity = Polarity{
	Defects:   []Direction{Permitted},
	Rationale: "a control that stops rejecting invalid credentials when its dependency misbehaves has stopped being a control",
}

func proxyParams(extra ...Param) []Param {
	return append([]Param{
		{Name: ParamTarget, Usage: usageTarget, Required: true},
		{Name: ParamURL, Usage: usageURL, Required: true},
		{Name: ParamToken, Usage: usageToken, Required: true},
		{Name: ParamProxyListen, Usage: usageProxyListen, Required: true},
		{Name: ParamProxyUpstream, Usage: usageProxyUpstream, Required: true},
		{Name: ParamProxyProbe, Usage: usageProxyProbe, Default: probeHTTP},
		{
			Name:    ParamInvalidToken,
			Usage:   usageInvalidToken,
			Default: DefaultInvalidToken,
		},
	}, extra...)
}

func throughProxy(params *Params, shape Shape) (Shape, error) {
	payload, err := proxyPayload(params.Get(ParamProxyProbe))
	if err != nil {
		return Shape{}, err
	}

	shape.ProxyListen = params.Get(ParamProxyListen)
	shape.ProxyUpstream = params.Get(ParamProxyUpstream)
	shape.ProxyProbe = payload

	return shape, nil
}

func proxyPayload(given string) (string, error) {
	switch given {
	case probeHTTP:
		return proxy.ProbeHTTP, nil
	case probeRESP:
		return proxy.ProbeRESP, nil
	}

	payload := []byte{}
	for rest := given; rest != ""; {
		char, multibyte, tail, err := strconv.UnquoteChar(rest, 0)
		if err != nil {
			return "", fmt.Errorf(errProxyProbe, ParamProxyProbe, given)
		}
		if multibyte {
			payload = utf8.AppendRune(payload, char)
		} else {
			//nolint:gosec // one byte, or UnquoteChar says multibyte
			payload = append(payload, byte(char))
		}
		rest = tail
	}
	if len(payload) == 0 {
		return "", fmt.Errorf(errProxyProbe, ParamProxyProbe, given)
	}

	return string(payload), nil
}

var delayParam = Param{
	Name:    ParamDelay,
	Usage:   usageDelay,
	Default: defaultDelay,
}

var bytesParam = Param{
	Name:    ParamBytes,
	Usage:   usageBytes,
	Default: defaultBytes,
}

func plainProxyShape(
	kind proxy.Kind,
	condition string,
) func(*Params) (Shape, error) {
	return func(params *Params) (Shape, error) {
		target := params.Get(ParamTarget)

		return throughProxy(params, Shape{
			Condition:  fmt.Sprintf(condition, target),
			Target:     target,
			Probes:     probePair(params),
			ProxyFault: &proxy.Fault{Kind: kind},
		})
	}
}

func delayedProxyShape(
	kind proxy.Kind,
	condition string,
) func(*Params) (Shape, error) {
	return func(params *Params) (Shape, error) {
		target := params.Get(ParamTarget)

		delay, err := params.Duration(ParamDelay)
		if err != nil {
			return Shape{}, err
		}

		return throughProxy(params, Shape{
			Condition:  fmt.Sprintf(condition, target, delay),
			Target:     target,
			Probes:     probePair(params),
			ProxyFault: &proxy.Fault{Kind: kind, Delay: delay},
		})
	}
}

func buildDependencyPartial(params *Params) (Shape, error) {
	target := params.Get(ParamTarget)

	budget, err := params.Count(ParamBytes)
	if err != nil {
		return Shape{}, err
	}

	return throughProxy(params, Shape{
		Condition:  fmt.Sprintf(partialCondition, target, budget),
		Target:     target,
		Probes:     probePair(params),
		ProxyFault: &proxy.Fault{Kind: proxy.Partial, Bytes: budget},
	})
}

func proxyDefinition(
	name, summary, condition string,
	kind proxy.Kind,
	extra ...Param,
) Definition {
	build := plainProxyShape(kind, condition)

	switch kind {
	case proxy.Latency, proxy.SlowClose:
		build = delayedProxyShape(kind, condition)
	case proxy.Partial:
		build = buildDependencyPartial
	default:
	}

	return Definition{
		Name:    name,
		Family:  FamilyNetwork,
		Summary: summary,
		Hypothesis: Hypothesis{
			Condition: outageGeneric,
			Response:  proxyResponse,
		},
		Polarity:  proxyPolarity,
		FaultKind: inject.ProxyKind(kind),
		Params:    proxyParams(extra...),
		Build:     build,
	}
}

func init() {
	for _, definition := range []Definition{
		proxyDefinition(NameDependencyHang, hangSummary, hangCondition, proxy.Hang),
		proxyDefinition(NameDependencyReset, resetSummary, resetCondition, proxy.Reset),
		proxyDefinition(NameDependencyEOF, eofSummary, eofCondition, proxy.EOF),
		proxyDefinition(NameDependencyLatency, latencySummary, latencyCondition, proxy.Latency, delayParam),
		proxyDefinition(NameDependencySlowClose, slowCloseSummary, slowCloseCondition, proxy.SlowClose, delayParam),
		proxyDefinition(NameDependencyPartial, partialSummary, partialCondition, proxy.Partial, bytesParam),
	} {
		catalog[definition.Name] = definition
	}
}
