// ©AngelaMos | 2026
// network_test.go

package experiment

import (
	"strings"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/inject/proxy"
)

// khaos confirms a fault in front of a dependency by talking to it, and which
// protocol that takes is something only the operator knows.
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
