/*
©AngelaMos | 2026
bindguard.go

Two checks that keep khaos's servers on loopback or on a Docker bridge

They break things on purpose, and the authorization service lets in everybody it
was not told to refuse, so the LAN must not reach them. Check() accepts every
bridge, because Linux marks them all alike, and one can hold the LAN address of
this machine. So khaos also calls Managed(), which takes only loopback and the
gateways of Docker's networks. Managed() does not look at the port.

Key exports:
  Check - Accepts loopback and any bridge, but no port from 1 to 1023
  Managed - Accepts loopback and the gateways in the list that it gets
  ErrUnsafeBind - The error that every refusal wraps
  SysClassNet, BridgeMarker - Where Linux says that an interface is a bridge

Connects to:
  proxy.go, provider.go, server.go, authz.go - call Check() before they listen
  experiment.go (cli) - calls Managed() with the gateways of all Docker networks
  proxy_test.go - finds a bridge with the two constants, and not with Check()
*/

package bindguard

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
)

const (
	lowestUnprivilegedPort = 1024
	ephemeralPort          = 0

	SysClassNet  = "/sys/class/net"
	BridgeMarker = "bridge"

	errWildcard = "%w: %q binds every address on this host, and %s must not be reachable off it; bind the Docker bridge gateway instead"

	errPrivileged = "%w: %q is a privileged port"

	errBadAddr = "%w: %q is not a host and port (%v)"

	errOffBox = "%w: %q is not on loopback or on a Docker bridge, so it is reachable from outside this host and a container cannot reach it anyway; bind the bridge gateway the daemon reports"

	errUnmanaged = "%w: %q is not a gateway of any network the Docker daemon manages, and %s must not be reachable from anything but the target under test. khaos checked %d network gateway(s). A kernel bridge is not enough: a CNI pod bridge, a swarm gateway bridge and a host interface enslaved to a bridge all look like one, and the last of those is the host's own routable address"
)

var ErrUnsafeBind = errors.New("khaos will not bind there")

func Check(listenAddr, subject string) error {
	host, portText, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf(errBadAddr, ErrUnsafeBind, listenAddr, err)
	}

	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return fmt.Errorf(errWildcard, ErrUnsafeBind, listenAddr, subject)
	}

	port, err := strconv.Atoi(portText)
	if err != nil {
		return fmt.Errorf(errBadAddr, ErrUnsafeBind, listenAddr, err)
	}

	if port != ephemeralPort && port < lowestUnprivilegedPort {
		return fmt.Errorf(errPrivileged, ErrUnsafeBind, listenAddr)
	}

	if ip.IsLoopback() {
		return nil
	}

	onBridge, err := bridgeHosts(ip)
	if err != nil {
		return fmt.Errorf(errBadAddr, ErrUnsafeBind, listenAddr, err)
	}

	if !onBridge {
		return fmt.Errorf(errOffBox, ErrUnsafeBind, listenAddr)
	}

	return nil
}

func Managed(listenAddr, subject string, gateways []string) error {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf(errBadAddr, ErrUnsafeBind, listenAddr, err)
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf(errWildcard, ErrUnsafeBind, listenAddr, subject)
	}

	if ip.IsLoopback() {
		return nil
	}

	for _, gateway := range gateways {
		if managed := net.ParseIP(gateway); managed != nil &&
			managed.Equal(ip) {
			return nil
		}
	}

	return fmt.Errorf(
		errUnmanaged,
		ErrUnsafeBind,
		listenAddr,
		subject,
		len(gateways),
	)
}

func bridgeHosts(ip net.IP) (bool, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return false, err
	}

	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}

		for _, addr := range addrs {
			network, ok := addr.(*net.IPNet)
			if !ok || !network.IP.Equal(ip) {
				continue
			}

			_, err := os.Stat(
				filepath.Join(SysClassNet, iface.Name, BridgeMarker),
			)

			return err == nil, nil
		}
	}

	return false, nil
}
