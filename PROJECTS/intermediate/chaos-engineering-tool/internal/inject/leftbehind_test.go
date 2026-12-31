/*
©AngelaMos | 2026
leftbehind_test.go

Tests for what khaos says is left when nobody reverts a fault

Tests:
  The text names what the operator needs to find the change and undo it
  A role that khaos created is named, even if the run ended before its fault
  There is no text for a fault that ends with khaos or that took nothing away
  A kind that this khaos does not know gets no text either

Connects to:
  leftbehind.go - the code under test
  disconnect_test.go - has apiName
*/

package inject

import (
	"strings"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/authz"
	"github.com/CarterPerez-dev/khaos/internal/dbx"
	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/idp"
	"github.com/CarterPerez-dev/khaos/internal/inject/proxy"
	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/pki"
	"github.com/CarterPerez-dev/khaos/internal/secretfile"
)

func TestAFaultNobodyRevertsIsDescribedByWhatItLeavesBehind(t *testing.T) {
	const (
		network  = "shop_default"
		second   = "shop_edge"
		variable = "SECRET"
		path     = "/run/secrets/hmac"
		engine   = "172.22.0.9:5432"
	)
	held := dockerx.HeldName(apiName)
	minted := credPayload{
		Trap: dbx.Trap{
			Kind: dbx.Rotate, Role: "khaos_probe", Minted: true,
		},
		Plan: CredPlan{Engine: dbx.Postgres, Address: engine},
	}

	for name, each := range map[string]struct {
		kind    string
		payload any
		names   []string
	}{
		"a missing variable": {
			kind:    EnvFaultKind(EnvUnset),
			payload: EnvPlan{Kind: EnvUnset, Variable: variable, Held: held},
			names:   []string{apiName, held, "without " + variable},
		},
		"an empty variable": {
			kind:    EnvFaultKind(EnvEmpty),
			payload: EnvPlan{Kind: EnvEmpty, Variable: variable, Held: held},
			names:   []string{apiName, held, variable + " is empty"},
		},
		"a detached target": {
			kind: KindDisconnect,
			payload: disconnectPayload{Attachments: []attachment{
				{Network: network}, {Network: second},
			}},
			names: []string{apiName, network, second},
		},
		"a frozen target": {
			kind: KindPause, payload: pausePayload{},
			names: []string{apiName, "paused"},
		},
		"a restart that was cut short": {
			kind: KindRestart, payload: RestartPayload{WasRunning: true},
			names: []string{apiName, "stopped"},
		},
		"a wrong answer about a name": {
			kind: DNSKind(dnsrv.ServFail),
			payload: dnsPayload{
				Trap: dnsrv.Trap{Kind: dnsrv.ServFail}, Network: network,
			},
			names: []string{string(dnsrv.ServFail), network},
		},
		"a broken secret": {
			kind: SecretKind(secretfile.Empty),
			payload: SecretPlan{
				Mount: dockerx.Mount{Name: "shop-secrets"},
				Mutation: secretfile.Mutation{
					Path: path, Aside: secretfile.AsideFor(path),
				},
			},
			names: []string{path, secretfile.AsideFor(path), "shop-secrets"},
		},
		"a rotated password": {
			kind: CredKind(dbx.Rotate),
			payload: credPayload{
				Trap: dbx.Trap{Kind: dbx.Rotate, Role: "shop_app"},
				Plan: CredPlan{Engine: dbx.Postgres, Address: engine},
			},
			names: []string{"shop_app", engine, "still carries"},
		},
		"a role that khaos created": {
			kind: CredKind(dbx.Rotate), payload: minted,
			names: []string{"khaos_probe, which khaos created", engine},
		},
		"the same from a run that ended before its fault": {
			kind: KindCredentialTier, payload: minted,
			names: []string{"khaos_probe, which khaos created", engine},
		},
	} {
		t.Run(name, func(t *testing.T) {
			payload, err := journal.EncodePayload(each.payload)
			if err != nil {
				t.Fatal(err)
			}

			left := LeftBehind(journal.Record{
				Kind: each.kind, TargetName: apiName, Payload: payload,
			})
			for _, want := range each.names {
				if !strings.Contains(left, want) {
					t.Errorf("no word about %q: %q", want, left)
				}
			}
		})
	}
}

func TestNothingIsSaidToBeLeftBehindWhereNothingIs(t *testing.T) {
	for kind, payload := range map[string]any{
		ProxyKind(proxy.Reset):         proxy.Fault{Kind: proxy.Reset},
		IdPKind(idp.AlgNone):           idp.Trap{Kind: idp.AlgNone},
		PKIKind(pki.LeafExpired):       pki.Trap{Kind: pki.LeafExpired},
		AuthzKind(authz.Deny):          authz.Trap{Kind: authz.Deny},
		KindRestart:                    RestartPayload{WasRunning: false},
		KindPause:                      pausePayload{AlreadyPaused: true},
		"a-kind-from-a-newer-khaos-xy": struct{}{},
	} {
		t.Run(kind, func(t *testing.T) {
			raw, err := journal.EncodePayload(payload)
			if err != nil {
				t.Fatal(err)
			}

			if left := LeftBehind(journal.Record{
				Kind: kind, TargetName: apiName, Payload: raw,
			}); left != "" {
				t.Fatalf("khaos claims that this is left: %q", left)
			}
		})
	}
}
