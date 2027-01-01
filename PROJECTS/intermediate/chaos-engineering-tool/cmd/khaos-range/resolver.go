/*
©AngelaMos | 2026
resolver.go

Runs khaos's DNS resolver as a service of the range, for the role resolver

Outside the range khaos starts the same resolver from its own binary. Each
--zone gives it a name with an address, and --control says which of these names
no fault ever changes. The nonce that has to come with every fault is read from
the environment and has no flag, because every user of the host can read the
command line of a process in a container.

Connects to:
  main.go - calls serveResolver() instead of starting an HTTP server
  resolver.go, control.go (dnsrv) - answer the queries, and take the faults
  resolver.go (dockerx) - has the name of the variable for the nonce
  compose.yml - sets the zone, the control name and the nonce
  resolvercmd.go - does the same in khaos itself
*/

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
)

const (
	flagControl = "control"
	flagZone    = "zone"

	usageControl = "the zone name no fault ever touches"
	usageZone    = "a name this resolver answers authoritatively, as name=address; repeatable"

	errZoneEntry = "%w: %q (expected name=address)"
	errNoZone    = "%w: pass --zone name=address at least once"
)

var errZoneFormat = errors.New("a --zone entry must be name=address")

var errZoneMissing = errors.New(
	"a chaos resolver needs at least one zone entry",
)

func serveResolver(args []string) error {
	flags := flag.NewFlagSet(roleResolver, flag.ContinueOnError)

	control := flags.String(flagControl, "", usageControl)

	var entries zoneEntries
	flags.Var(&entries, flagZone, usageZone)

	if err := flags.Parse(args); err != nil {
		return err
	}

	zone, err := entries.parse()
	if err != nil {
		return err
	}

	resolver, err := dnsrv.New(dnsrv.Config{
		Nonce:   os.Getenv(dockerx.EnvResolverNonce),
		Control: *control,
		Zone:    zone,
	})
	if err != nil {
		return err
	}

	if err := resolver.Serve(); err != nil {
		return err
	}

	if err := resolver.ServeControl(""); err != nil {
		_ = resolver.Shutdown()
		return err
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	<-ctx.Done()

	return resolver.Shutdown()
}

type zoneEntries []string

func (z *zoneEntries) String() string {
	return strings.Join(*z, ",")
}

func (z *zoneEntries) Set(value string) error {
	*z = append(*z, value)
	return nil
}

func (z *zoneEntries) parse() (map[string]string, error) {
	if len(*z) == 0 {
		return nil, fmt.Errorf(errNoZone, errZoneMissing)
	}

	zone := make(map[string]string, len(*z))

	for _, entry := range *z {
		name, address, found := strings.Cut(entry, "=")
		if !found || name == "" || address == "" {
			return nil, fmt.Errorf(errZoneEntry, errZoneFormat, entry)
		}
		zone[name] = address
	}

	return zone, nil
}
