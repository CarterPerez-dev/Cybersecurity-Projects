/*
©AngelaMos | 2026
network_test.go

Tests for --proxy-probe, which says what khaos sends to confirm a proxy fault

Only the operator knows which protocol the dependency speaks, so every
experiment that goes through khaos's proxy takes the flag and is tested here.

Tests:
  http, resp and raw bytes with escapes such as \x00 become the right request
  The default is HTTP, and a Redis PING for control.ratelimit_store_down
  An empty value or a broken escape is refused, and the error names the flag

Connects to:
  network.go, control.go, identity.go - the code under test
  proxy.go - has ProbeHTTP and ProbeRESP
  registry.go - NeedsProxy() picks the experiments
  params_test.go - has fill()
*/

package experiment

import (
	"strings"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/inject/proxy"
)

func TestEveryFaultOnTheWayToADependencyCanSpeakItsProtocol(t *testing.T) {
	proxied := 0

	for _, definition := range Catalog() {
		if !inject.NeedsProxy(definition.FaultKind) {
			continue
		}
		proxied++

		byDefault := proxy.ProbeHTTP
		if definition.Name == NameRatelimitStoreDown {
			byDefault = proxy.ProbeRESP
		}

		t.Run(definition.Name, func(t *testing.T) {
			for given, want := range map[string]string{
				"":              byDefault,
				"http":          proxy.ProbeHTTP,
				"resp":          proxy.ProbeRESP,
				`version\r\n`:   "version\r\n",
				`{"op":"up"}\n`: "{\"op\":\"up\"}\n",
				`\x00\x00\x00\x08\x04\xd2\x16\x2f`: "\x00\x00\x00\x08\x04" +
					"\xd2\x16\x2f",
			} {
				params := fill(definition.Params)
				delete(params, ParamProxyProbe)
				if given != "" {
					params[ParamProxyProbe] = given
				}

				spec, err := Build(definition.Name, params, Timing{})
				if err != nil {
					t.Fatalf("%q was refused: %v", given, err)
				}
				if spec.ProxyProbe != want {
					t.Errorf(
						"%q makes khaos say %q, want %q",
						given, spec.ProxyProbe, want,
					)
				}
			}

			for _, given := range []string{"", `ping\q`} {
				params := fill(definition.Params)
				params[ParamProxyProbe] = given

				if _, err := Build(
					definition.Name, params, Timing{},
				); err == nil ||
					!strings.Contains(err.Error(), "--"+ParamProxyProbe) {
					t.Errorf("%q: err = %v, want a refusal", given, err)
				}
			}
		})
	}

	if proxied == 0 {
		t.Fatal("no experiment goes through the fault proxy")
	}
}
