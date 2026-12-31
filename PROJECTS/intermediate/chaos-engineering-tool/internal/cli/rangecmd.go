/*
©AngelaMos | 2026
rangecmd.go

The range commands, which start, stop and show the stack to practice on

Every mode is checked before anything starts. A gateway that gets one it does
not know falls back to another and says nothing, and the experiments would
then measure something nobody asked for. The ports have to be free on the
Docker bridge as well as on loopback, because khaos itself listens there
during a run. Every `range up` makes new passwords and keys.

Key exports:
  ErrUnknownFailMode and five more - a setting that the range cannot use

Connects to:
  root.go - adds the command
  rangelab.go - Lab starts and stops the stack, Discover() finds its ports
  mode.go, verifier.go (verifier) - know the TLS modes and verifier defects
  targets.go - tableOf() lays out the containers for `range status`
  resolvercmd.go, reclaim.go - have newNonce() and warnLeftBehind()
*/

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/rangelab"
	"github.com/CarterPerez-dev/khaos/internal/theme"
	"github.com/CarterPerez-dev/khaos/internal/tlsclient"
	"github.com/CarterPerez-dev/khaos/internal/verifier"
	"github.com/CarterPerez-dev/khaos/internal/workspace"
)

var ErrUnknownSecretMode = errors.New(
	"that is not a secret handling the range fixture understands",
)

var ErrUnknownPoolMode = errors.New(
	"that is not a pool configuration the range fixture understands",
)

var ErrUnknownDNSMode = errors.New(
	"that is not a resolution behaviour the range gateway understands",
)

var ErrUnknownAuthzMode = errors.New(
	"that is not an authorization-error handling the range fixture understands",
)

var ErrUnknownFailMode = errors.New("the range has no such fail mode")

var ErrCacheTTL = errors.New(
	"the range has to keep a decision for longer than zero",
)

const (
	flagFailMode   = "fail-mode"
	flagCacheTTL   = "cache-ttl"
	flagTLSMode    = "tls-mode"
	flagPort       = "port"
	flagQuiet      = "quiet"
	flagWithDB     = "with-db"
	flagPoolMode   = "pool-mode"
	flagSecretMode = "secret-mode"
	flagAuthzMode  = "authz-mode"
	flagDNSMode    = "dns-mode"

	mintedSecrets = 5

	defaultCacheTTL = 2 * time.Second

	rangeShort = "bring up a target stack that is deliberately breakable"
	rangeLong  = `The range provides disposable gateways and dependencies for network,
identity, TLS, DNS, credential, and security-control experiments.

Choose closed or deliberately defective behavior with the mode flags.
The database tier is optional. Every target carries the consent label,
and published services bind to loopback on available high ports.

Range build files are bundled into khaos, so no source checkout is required.`

	upShort     = "build and start the range, then wait until it answers"
	downShort   = "stop the range and remove everything it created"
	statusShort = "show whether the range is running and where to reach it"

	failModeUsage   = "gateway behavior: closed, open, stale-rearm, or a verifier defect; use ? to list modes"
	cacheTTLUsage   = "how long the gateway caches an authorization decision"
	tlsModeUsage    = "TLS verification behavior: closed or one named verification defect; use ? to list modes"
	portUsage       = "host port for the gateway; the default is a random high port chosen at startup"
	quietUsage      = "suppress compose build and start output"
	secretModeUsage = "secret validation: validated checks every read; unchecked accepts empty values"

	dnsModeUsage = "DNS behavior: reresolve opens a connection per request; pinned reuses one connection; cached keeps an answer for its TTL, which dns.ttl_zero and dns.ttl_long need"

	authzModeUsage = "authorization behavior: distinguishes, collapses, retries, or cached"

	poolModeUsage = "connection lifetime: unbounded, bounded, or held outside the pool"

	withDBUsage = "also start PostgreSQL, MySQL, MariaDB, and the Redis rate-limit datastore"

	msgStarting          = "building and starting the range"
	msgPortRetry         = "a host port was taken between the check and the bind; picking others"
	errPortBound         = "could not start the range on host port %d: %w"
	portAttempts         = 3
	msgRangeUp           = "range is up"
	msgRangeDown         = "range is down"
	msgRangeStopped      = "the range is not running; start it with `khaos range up`"
	msgFailMode          = "fail mode %s, keeping a decision for %s"
	errCacheTTL          = "%w: --" + flagCacheTTL + " %s"
	msgTokenHint         = "a credential is issued on demand, so `khaos run` against the range needs no flags"
	errUnknownPoolMode   = "%w: %q (known pool modes: %s)"
	errUnknownSecretMode = "%w: %q (known secret modes: %s)"
	errUnknownAuthzMode  = "%w: %q (known authorization modes: %s)"
	errUnknownDNSMode    = "%w: %q (known DNS modes: %s)"

	msgStatefulUp      = "the stateful tier is up: PostgreSQL, MySQL, MariaDB and Redis, none of them published to a host port"
	msgPortHint        = "host port %d was chosen at random; pass --port to pin it"
	errUnknownFailMode = "%w: %q (known modes: %s)"

	msgTierDirect   = "docker-native tier  %s"
	msgTierProxied  = "proxy tier          %s, with khaos's fault proxy expected on host port %d"
	msgTierVerifier = "identity tier       %s, trusting khaos's provider as %s"
	msgTierTLS      = "certificate tier    %s, dialling khaos's authority at %s as the %s client"
	msgTierDNS      = "dns tier            %s, resolving %s through khaos's chaos resolver at %s"
	msgTierAuthz    = "authorization tier  %s, asking khaos for a decision at %s"
)

func newRangeCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "range",
		Short: rangeShort,
		Long:  rangeLong,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	cmd.AddCommand(newRangeUpCmd(), newRangeDownCmd(), newRangeStatusCmd())

	return cmd
}

func newRangeUpCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "up",
		Short: upShort,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			failMode, err := cmd.Flags().GetString(flagFailMode)
			if err != nil {
				return err
			}
			cacheTTL, err := cmd.Flags().GetDuration(flagCacheTTL)
			if err != nil {
				return err
			}
			tlsMode, err := cmd.Flags().GetString(flagTLSMode)
			if err != nil {
				return err
			}
			port, err := cmd.Flags().GetInt(flagPort)
			if err != nil {
				return err
			}
			quiet, err := cmd.Flags().GetBool(flagQuiet)
			if err != nil {
				return err
			}
			withDB, err := cmd.Flags().GetBool(flagWithDB)
			if err != nil {
				return err
			}
			poolMode, err := cmd.Flags().GetString(flagPoolMode)
			if err != nil {
				return err
			}
			secretMode, err := cmd.Flags().GetString(flagSecretMode)
			if err != nil {
				return err
			}
			authzMode, err := cmd.Flags().GetString(flagAuthzMode)
			if err != nil {
				return err
			}
			dnsMode, err := cmd.Flags().GetString(flagDNSMode)
			if err != nil {
				return err
			}
			return runRangeUp(
				cmd.Context(),
				cmd.OutOrStdout(),
				failMode,
				tlsMode,
				port,
				quiet,
				withDB,
				rangeModes{
					pool:     poolMode,
					secret:   secretMode,
					authz:    authzMode,
					dns:      dnsMode,
					cacheTTL: cacheTTL,
				},
			)
		},
	}

	cmd.Flags().String(flagFailMode, rangelab.FailModeShut, failModeUsage)
	cmd.Flags().Duration(flagCacheTTL, defaultCacheTTL, cacheTTLUsage)
	cmd.Flags().String(flagTLSMode, string(tlsclient.Correct), tlsModeUsage)
	cmd.Flags().Int(flagPort, 0, portUsage)
	cmd.Flags().Bool(flagQuiet, false, quietUsage)
	cmd.Flags().Bool(flagWithDB, false, withDBUsage)
	cmd.Flags().String(flagPoolMode, rangelab.PoolUnbounded, poolModeUsage)
	cmd.Flags().String(
		flagSecretMode,
		rangelab.SecretUnchecked,
		secretModeUsage,
	)
	cmd.Flags().String(
		flagAuthzMode,
		rangelab.AuthzCollapses,
		authzModeUsage,
	)
	cmd.Flags().String(flagDNSMode, rangelab.DNSReresolve, dnsModeUsage)

	return cmd
}

type rangeModes struct {
	pool     string
	secret   string
	authz    string
	dns      string
	cacheTTL time.Duration
}

func mintRangeSecrets(lab *rangelab.Lab) error {
	secrets := make([]string, 0, mintedSecrets)

	for range mintedSecrets {
		secret, err := newNonce()
		if err != nil {
			return err
		}
		secrets = append(secrets, secret)
	}

	lab.ResolverNonce = secrets[0]

	lab.DBPassword = secrets[1]
	lab.DBAppPassword = secrets[2]

	lab.SecretValue = secrets[3]

	lab.ControlSecret = secrets[4]

	return nil
}

func knownSecretModes() []string {
	return []string{rangelab.SecretValidated, rangelab.SecretUnchecked}
}

func knownPoolModes() []string {
	return []string{
		rangelab.PoolUnbounded,
		rangelab.PoolBounded,
		rangelab.PoolHeld,
	}
}

func knownDNSModes() []string {
	return []string{
		rangelab.DNSReresolve,
		rangelab.DNSPinned,
		rangelab.DNSCached,
	}
}

func knownAuthzModes() []string {
	return []string{
		rangelab.AuthzDistinguishes,
		rangelab.AuthzCollapses,
		rangelab.AuthzRetries,
		rangelab.AuthzCached,
	}
}

func newRangeDownCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "down",
		Short: downShort,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			lab, err := rangelab.Locate(rangelab.Ports{})
			if err != nil {
				return err
			}

			work, err := workspace.OpenExclusive(cmd.Context())
			if err != nil {
				return err
			}
			defer work.Close()

			out := cmd.OutOrStdout()
			warnLeftBehind(out, work)

			if err := lab.Down(cmd.Context(), io.Discard); err != nil {
				return err
			}

			fmt.Fprintln(out)
			say(out, msgRangeDown)
			fmt.Fprintln(out)

			return nil
		},
	}
}

func newRangeStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: statusShort,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runRangeStatus(cmd.Context(), cmd.OutOrStdout())
		},
	}
}

func knownFailModes() []string {
	modes := []string{
		rangelab.FailModeShut,
		rangelab.FailModeOpen,
		rangelab.FailModeStaleRearm,
	}

	for _, mode := range verifier.Modes() {
		if !slices.Contains(modes, mode) {
			modes = append(modes, mode)
		}
	}

	return modes
}

func validateModes(failMode string, modes rangeModes) error {
	if !slices.Contains(knownFailModes(), failMode) {
		return fmt.Errorf(errUnknownFailMode, ErrUnknownFailMode, failMode,
			strings.Join(knownFailModes(), listSep))
	}

	if !slices.Contains(knownPoolModes(), modes.pool) {
		return fmt.Errorf(errUnknownPoolMode, ErrUnknownPoolMode, modes.pool,
			strings.Join(knownPoolModes(), listSep))
	}

	if !slices.Contains(knownSecretModes(), modes.secret) {
		return fmt.Errorf(errUnknownSecretMode, ErrUnknownSecretMode,
			modes.secret, strings.Join(knownSecretModes(), listSep))
	}

	if !slices.Contains(knownAuthzModes(), modes.authz) {
		return fmt.Errorf(errUnknownAuthzMode, ErrUnknownAuthzMode,
			modes.authz, strings.Join(knownAuthzModes(), listSep))
	}

	if !slices.Contains(knownDNSModes(), modes.dns) {
		return fmt.Errorf(errUnknownDNSMode, ErrUnknownDNSMode,
			modes.dns, strings.Join(knownDNSModes(), listSep))
	}

	if modes.cacheTTL <= 0 {
		return fmt.Errorf(errCacheTTL, ErrCacheTTL, modes.cacheTTL)
	}

	return nil
}

func alsoBoundOn(ctx context.Context, work *workspace.Workspace) []string {
	gateway, err := work.Docker.BridgeGateway(ctx)
	if err != nil {
		return nil
	}

	return []string{gateway}
}

func sayRangeIsUp(
	out io.Writer,
	failMode string,
	cacheTTL time.Duration,
	port int,
	withDB bool,
) {
	event(out, markOK, theme.StatusOK, msgRangeUp)
	note(out, fmt.Sprintf(msgFailMode, failMode, cacheTTL))
	note(out, fmt.Sprintf(msgPortHint, port))

	if withDB {
		note(out, msgStatefulUp)
	}

	note(out, msgTokenHint)
	fmt.Fprintln(out)
}

func runRangeUp(
	ctx context.Context,
	out io.Writer,
	failMode, tlsMode string,
	port int,
	quiet, withDB bool,
	modes rangeModes,
) error {
	if err := validateModes(failMode, modes); err != nil {
		return err
	}

	if _, err := tlsclient.ParseMode(tlsMode); err != nil {
		return err
	}

	work, err := workspace.OpenExclusive(ctx)
	if err != nil {
		return err
	}
	defer work.Close()
	warnLeftBehind(out, work)
	if err := work.RequireClean(); err != nil {
		return err
	}

	progress := io.Writer(os.Stderr)
	if quiet {
		progress = io.Discard
	}

	fmt.Fprintln(out)
	say(out, msgStarting)

	pinned := port != 0
	var lab rangelab.Lab

	also := alsoBoundOn(ctx, work)

	for attempt := range portAttempts {
		ports, err := rangelab.FreePorts(also...)
		if err != nil {
			return err
		}

		if pinned {
			ports.Gateway = port
		}
		port = ports.Gateway

		lab, err = rangelab.Locate(ports)
		if err != nil {
			return err
		}

		if err := mintRangeSecrets(&lab); err != nil {
			return err
		}

		err = lab.Up(
			ctx,
			progress,
			failMode,
			modes.cacheTTL,
			tlsMode,
			modes.pool,
			modes.secret,
			modes.authz,
			modes.dns,
			withDB,
		)
		if err == nil {
			break
		}

		if pinned || !rangelab.PortTaken(err) || attempt == portAttempts-1 {
			return fmt.Errorf(errPortBound, port, err)
		}

		note(out, msgPortRetry)
	}

	sayRangeIsUp(out, failMode, modes.cacheTTL, lab.Port, withDB)

	describeEntryPoints(ctx, out, work.Docker)

	return nil
}

func runRangeStatus(ctx context.Context, out io.Writer) error {
	work, err := workspace.OpenShared(ctx)
	if err != nil {
		return err
	}
	defer work.Close()

	targets, err := work.Docker.Targets(
		ctx,
		dockerx.Filter{Project: rangelab.ProjectName},
	)
	if err != nil {
		return err
	}

	fmt.Fprintln(out)

	if len(targets) == 0 {
		note(out, msgRangeStopped)
		fmt.Fprintln(out)
		return nil
	}

	table := tableOf(targets)
	for _, target := range targets {
		status := theme.Fg(theme.StatusOK, statusReady)
		if refusal := dockerx.Refuse(target, dockerx.Guard{}); refusal != nil {
			status = theme.Fg(theme.StatusWarn, refusal.Predicate)
		}

		table.row(out, target, status)
	}

	fmt.Fprintln(out)

	describeEntryPoints(ctx, out, work.Docker)

	return nil
}

func describeEntryPoints(
	ctx context.Context,
	out io.Writer,
	reader rangelab.PortReader,
) {
	lab, err := rangelab.Discover(ctx, reader)
	if err != nil {
		return
	}

	say(out, fmt.Sprintf(msgTierDirect, lab.ProtectedURL()))

	if lab.ProxiedPort != 0 {
		say(
			out,
			fmt.Sprintf(
				msgTierProxied,
				lab.ProxiedProtectedURL(),
				lab.ProxyPort,
			),
		)
	}

	if lab.VerifierPort != 0 {
		say(
			out,
			fmt.Sprintf(
				msgTierVerifier,
				lab.VerifierProtectedURL(),
				lab.Issuer,
			),
		)
	}

	if lab.TLSPort != 0 {
		say(
			out,
			fmt.Sprintf(
				msgTierTLS,
				lab.TLSProtectedURL(),
				lab.Dependency,
				lab.TLSMode,
			),
		)
	}

	if lab.DNSPort != 0 {
		say(
			out,
			fmt.Sprintf(
				msgTierDNS,
				lab.DNSProtectedURL(),
				rangelab.DNSDependencyName,
				rangelab.ResolverAddress,
			),
		)
	}

	if lab.AuthzPort != 0 {
		say(
			out,
			fmt.Sprintf(
				msgTierAuthz,
				lab.AuthzProtectedURL(),
				lab.AuthzBase,
			),
		)
	}

	fmt.Fprintln(out)
}
