/*
©AngelaMos | 2026
discovery_test.go

Tests for reading a running range back from Docker

tieredReader has ports and variables of its own for each container. fakeReader
in rangelab_test.go answers the same for all, so it cannot tell gateways apart.

Tests:
  The first three gateways are found, each with a URL of its own on loopback
  A gateway that is missing hides no other one
  One that does not say where it connects to is refused by its name
  khaos's provider listens on the Docker bridge, and its issuer stays the same
    except for a slash at the end
  Five of the ports for a new range are high and all different

Connects to:
  rangelab.go - has Discover(), IdPEndpoint() and FreePorts(), which are tested
*/

package rangelab

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
)

const (
	directID   = "direct-id"
	proxiedID  = "proxied-id"
	verifierID = "verifier-id"
	idpID      = "idp-id"

	directPort   = 41001
	proxiedPort  = 41002
	proxyPort    = 41003
	verifierPort = 41004
	idpPort      = 41005

	bridgeIP = "10.0.0.1"
	idpIP    = "172.20.0.5"

	testIssuer = "http://host.docker.internal:41005"
)

type tieredReader struct {
	targets []dockerx.Target
	ports   map[string]int
	environ map[string]map[string]string
	bridge  string
	address string
}

func (r tieredReader) Targets(
	context.Context,
	dockerx.Filter,
) ([]dockerx.Target, error) {
	return r.targets, nil
}

func (r tieredReader) PublishedPort(
	_ context.Context,
	id string,
	_ int,
) (int, error) {
	port, ok := r.ports[id]
	if !ok {
		return 0, errors.New("no published port for " + id)
	}
	return port, nil
}

func (r tieredReader) ContainerEnv(
	_ context.Context,
	id string,
) (map[string]string, error) {
	return r.environ[id], nil
}

func (r tieredReader) NetworkAddress(
	context.Context,
	string,
	string,
) (string, error) {
	return r.address, nil
}

func (r tieredReader) BridgeGateway(context.Context) (string, error) {
	return r.bridge, nil
}

func container(id, name string) dockerx.Target {
	return dockerx.Target{
		ID:        id,
		Name:      name,
		Project:   ProjectName,
		Running:   true,
		Inspected: true,
	}
}

func fullRange() tieredReader {
	return tieredReader{
		targets: []dockerx.Target{
			container(idpID, IDPName),
			container(directID, GatewayName),
			container(proxiedID, ProxiedGatewayName),
			container(verifierID, VerifierGatewayName),
		},
		ports: map[string]int{
			directID:   directPort,
			proxiedID:  proxiedPort,
			verifierID: verifierPort,
		},
		environ: map[string]map[string]string{
			proxiedID: {
				EnvUpstream: "http://host.docker.internal:" + strconv.Itoa(
					proxyPort,
				),
			},
			verifierID: {EnvIssuer: testIssuer},
		},
		bridge:  bridgeIP,
		address: idpIP,
	}
}

func TestDiscoverFindsAllThreeTiers(t *testing.T) {
	lab, err := Discover(context.Background(), fullRange())
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	for _, each := range []struct {
		what string
		got  int
		want int
	}{
		{"the direct gateway's port", lab.Port, directPort},
		{"the proxied gateway's port", lab.ProxiedPort, proxiedPort},
		{"the port the proxied gateway dials khaos's proxy on", lab.ProxyPort, proxyPort},
		{"the verifier gateway's port", lab.VerifierPort, verifierPort},
		{"the port the verifier gateway dials khaos's provider on", lab.IdPPort, idpPort},
	} {
		if each.got != each.want {
			t.Errorf("%s = %d, want %d", each.what, each.got, each.want)
		}
	}

	if lab.Issuer != testIssuer {
		t.Errorf("issuer = %q, want %q", lab.Issuer, testIssuer)
	}
}

func TestDiscoveryDoesNotDependOnEarlierOptionalTiers(t *testing.T) {
	for _, missing := range []string{ProxiedGatewayName, VerifierGatewayName} {
		t.Run(missing, func(t *testing.T) {
			reader := fullRange()
			var targets []dockerx.Target
			for _, target := range reader.targets {
				if target.Name != missing {
					targets = append(targets, target)
				}
			}
			targets = append(targets,
				container("secret-id", SecretGatewayName),
				container("control-id", ControlGatewayName))
			reader.targets = targets
			reader.ports["secret-id"] = 42001
			reader.ports["control-id"] = 42002
			reader.environ["control-id"] = map[string]string{
				EnvLimitStore: "redis:6379",
			}
			lab, err := Discover(context.Background(), reader)
			if err != nil {
				t.Fatal(err)
			}
			if lab.SecretPort != 42001 || lab.ControlPort != 42002 ||
				lab.ControlStoreAddr != "redis:6379" {
				t.Fatalf("independent tiers missing: %+v", lab)
			}
			if missing == ProxiedGatewayName &&
				lab.VerifierPort != verifierPort {
				t.Fatal("verifier hidden by missing proxy")
			}
		})
	}
}

func TestTheThreeTiersResolveToThreeDistinctURLs(t *testing.T) {
	lab, err := Discover(context.Background(), fullRange())
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	urls := map[string]string{
		"docker-native": lab.ProtectedURL(),
		"proxy":         lab.ProxiedProtectedURL(),
		"identity":      lab.VerifierProtectedURL(),
	}

	seen := map[string]string{}

	for tier, url := range urls {
		if other, clash := seen[url]; clash {
			t.Fatalf("the %s and %s tiers both resolve to %q", tier, other, url)
		}
		seen[url] = tier

		if !strings.HasPrefix(url, "http://127.0.0.1:") {
			t.Errorf("the %s tier is reachable off loopback at %q", tier, url)
		}
	}
}

func TestAMissingVerifierGatewayIsNotFatal(t *testing.T) {
	reader := fullRange()
	reader.targets = reader.targets[:3]

	lab, err := Discover(context.Background(), reader)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	if lab.Port != directPort || lab.ProxyPort != proxyPort {
		t.Fatalf(
			"the first two tiers did not survive: port=%d proxy=%d",
			lab.Port,
			lab.ProxyPort,
		)
	}

	if lab.VerifierPort != 0 || lab.IdPPort != 0 || lab.Issuer != "" {
		t.Fatalf(
			"khaos invented an identity tier that is not running: port=%d idp=%d issuer=%q",
			lab.VerifierPort,
			lab.IdPPort,
			lab.Issuer,
		)
	}

	if _, _, err := lab.IdPEndpoint(
		context.Background(),
		reader,
	); !errors.Is(
		err,
		ErrRangeIncomplete,
	) {
		t.Fatalf(
			"IdPEndpoint returned %v, want ErrRangeIncomplete so the refusal names the missing container",
			err,
		)
	}
}

func TestAVerifierGatewayWithNoUsableIssuerIsRefusedByName(t *testing.T) {
	cases := map[string]map[string]string{
		"no issuer at all":   {},
		"an empty issuer":    {EnvIssuer: ""},
		"an unparseable URL": {EnvIssuer: "ht tp://nope"},
		"a URL with no port": {EnvIssuer: "http://host.docker.internal"},
		"a non-numeric port": {EnvIssuer: "http://host.docker.internal:abc"},
		"a zero port":        {EnvIssuer: "http://host.docker.internal:0"},
	}

	for name, environ := range cases {
		t.Run(name, func(t *testing.T) {
			reader := fullRange()
			reader.environ[verifierID] = environ

			_, err := Discover(context.Background(), reader)

			if !errors.Is(err, ErrRangeIncomplete) {
				t.Fatalf("got %v, want ErrRangeIncomplete", err)
			}

			if !strings.Contains(err.Error(), VerifierGatewayName) {
				t.Fatalf(
					"the refusal does not name the container at fault: %v",
					err,
				)
			}
		})
	}
}

func TestAProxiedGatewayWithNoUsableUpstreamIsRefusedByName(t *testing.T) {
	cases := map[string]map[string]string{
		"no upstream at all": {},
		"an unparseable URL": {EnvUpstream: "ht tp://nope"},
		"a URL with no port": {EnvUpstream: "http://host.docker.internal"},
	}

	for name, environ := range cases {
		t.Run(name, func(t *testing.T) {
			reader := fullRange()
			reader.environ[proxiedID] = environ

			_, err := Discover(context.Background(), reader)

			if !errors.Is(err, ErrRangeIncomplete) {
				t.Fatalf("got %v, want ErrRangeIncomplete", err)
			}

			if !strings.Contains(err.Error(), ProxiedGatewayName) {
				t.Fatalf(
					"the refusal does not name the container at fault: %v",
					err,
				)
			}
		})
	}
}

func TestIdPEndpointBindsTheBridgeAndKeepsTheIssuerVerbatim(t *testing.T) {
	reader := fullRange()

	lab, err := Discover(context.Background(), reader)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	listen, issuer, err := lab.IdPEndpoint(context.Background(), reader)
	if err != nil {
		t.Fatalf("endpoint: %v", err)
	}

	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		t.Fatalf(
			"the listen address is not a host and port: %q (%v)",
			listen,
			err,
		)
	}

	if host != bridgeIP {
		t.Errorf(
			"khaos would bind %q; it has to bind the discovered bridge gateway %q, because a "+
				"listener anywhere else is unreachable from the container",
			host,
			bridgeIP,
		)
	}

	if port != strconv.Itoa(idpPort) {
		t.Errorf(
			"khaos would bind port %s, and the container will dial %d",
			port,
			idpPort,
		)
	}

	if issuer != testIssuer {
		t.Errorf(
			"khaos would mint under %q and the target trusts %q; one character of difference "+
				"refuses every credential khaos sends",
			issuer,
			testIssuer,
		)
	}

	if host == "127.0.0.1" || host == "0.0.0.0" || host == "" {
		t.Errorf(
			"khaos would bind %q, which is either unreachable from containers or exposed off "+
				"the host; a deliberately-wrong identity provider must be neither",
			host,
		)
	}
}

func TestTheIssuerIsNormalisedTheSameWayTheTargetNormalisesIt(t *testing.T) {
	reader := fullRange()
	reader.environ[verifierID] = map[string]string{EnvIssuer: testIssuer + "/"}

	lab, err := Discover(context.Background(), reader)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}

	if lab.Issuer != testIssuer {
		t.Fatalf(
			"issuer = %q, want %q with the trailing slash removed, because the verifier "+
				"gateway trims it too and an `iss` that differs by one character is refused",
			lab.Issuer,
			testIssuer,
		)
	}
}

func TestFreePortsAreFiveDistinctHighPorts(t *testing.T) {
	for range 20 {
		ports, err := FreePorts()
		if err != nil {
			t.Fatalf("FreePorts: %v", err)
		}

		chosen := map[string]int{
			"gateway":  ports.Gateway,
			"proxied":  ports.Proxied,
			"proxy":    ports.Proxy,
			"verifier": ports.Verifier,
			"idp":      ports.IdP,
		}

		seen := map[int]string{}

		for name, port := range chosen {
			if port < portFloor || port >= portCeil {
				t.Fatalf(
					"%s got port %d, outside the %d-%d range khaos picks from; a conventional "+
						"port is the one most likely already taken",
					name,
					port,
					portFloor,
					portCeil,
				)
			}

			if other, clash := seen[port]; clash {
				t.Fatalf("%s and %s were both given port %d", name, other, port)
			}

			seen[port] = name
		}
	}
}
