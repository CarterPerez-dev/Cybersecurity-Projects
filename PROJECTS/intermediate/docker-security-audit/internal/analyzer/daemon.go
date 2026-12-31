/*
©AngelaMos | 2026
daemon.go

DaemonAnalyzer inspects Docker daemon configuration for CIS Section 2
violations

Calls the Docker daemon Info endpoint and checks for insecure registries,
the default seccomp profile, user namespace remapping, live restore,
experimental mode, and logging driver. Each of these checks maps to a
specific CIS Section 2 control and produces a finding with remediation
guidance. A rootless daemon already runs in a user namespace, so it is
not asked to remap one.

A rootless daemon needs cgroup v2 and systemd to limit containers. Without
them it reports none as its cgroup driver and ignores every limit, which
no control covers.

Unless insecure-registries is set, a daemon accepts insecure registries on
its own loopback addresses, and Docker Desktop adds one under
docker.internal. The traffic to those stays on the machine, so they are
not reported.

Key exports:
  DaemonAnalyzer - implements Analyzer for the Docker daemon
  NewDaemonAnalyzer - constructor taking a docker.Client

Connects to:
  analyzer.go - implements Analyzer interface, uses CategoryDaemon
  docker/client.go - calls Info() to get daemon metadata
  benchmark/controls.go - fetches CIS Section 2 controls by ID
  finding.go - creates findings with CISControl references
*/

package analyzer

import (
	"context"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/moby/moby/api/types/registry"
	"github.com/moby/moby/client/pkg/security"

	"github.com/CarterPerez-dev/docksec/internal/benchmark"
	"github.com/CarterPerez-dev/docksec/internal/docker"
	"github.com/CarterPerez-dev/docksec/internal/finding"
)

const (
	dockerDesktopDomain = ".docker.internal"
	noCgroupDriver      = "none"
	rootlessLimitsPage  = "https://docs.docker.com/engine/security/rootless/tips/#limiting-resources"
)

type DaemonAnalyzer struct {
	client *docker.Client
}

func NewDaemonAnalyzer(client *docker.Client) *DaemonAnalyzer {
	return &DaemonAnalyzer{client: client}
}

func (a *DaemonAnalyzer) Name() string {
	return "daemon"
}

func (a *DaemonAnalyzer) Controls() []string {
	return []string{"2.5", "2.9", "2.13", "2.15", "2.17", "2.18"}
}

func (a *DaemonAnalyzer) Analyze(
	ctx context.Context,
) (finding.Collection, error) {
	info, err := a.client.Info(ctx)
	if err != nil {
		return nil, err
	}

	securityOpts := security.DecodeOptions(info.SecurityOptions)

	target := finding.Target{
		Type: finding.TargetDaemon,
		Name: "docker-daemon",
		ID:   info.ID,
	}

	var findings finding.Collection

	findings = append(
		findings,
		a.checkInsecureRegistries(target, info.RegistryConfig)...,
	)
	findings = append(
		findings,
		a.checkSeccompDefault(target, securityOpts)...,
	)
	findings = append(
		findings,
		a.checkLiveRestore(target, info.LiveRestoreEnabled)...,
	)
	findings = append(
		findings,
		a.checkExperimental(target, info.ExperimentalBuild)...,
	)
	findings = append(
		findings,
		a.checkUsernsRemap(target, securityOpts)...,
	)
	findings = append(
		findings,
		a.checkLoggingDriver(target, info.LoggingDriver)...,
	)
	findings = append(
		findings,
		a.checkCgroupDriver(target, info.CgroupDriver)...,
	)

	return findings, nil
}

func findSecurityOption(
	opts []security.Option,
	name string,
) (security.Option, bool) {
	i := slices.IndexFunc(opts, func(opt security.Option) bool {
		return opt.Name == name
	})
	if i < 0 {
		return security.Option{}, false
	}
	return opts[i], true
}

func defaultSeccompProfile(opts []security.Option) string {
	seccomp, _ := findSecurityOption(opts, "seccomp")
	for _, setting := range seccomp.Options {
		if setting.Key == "profile" {
			return setting.Value
		}
	}
	return ""
}

func (a *DaemonAnalyzer) checkInsecureRegistries(
	target finding.Target,
	registries *registry.ServiceConfig,
) finding.Collection {
	var findings finding.Collection

	control, _ := benchmark.Get("2.5")
	for _, name := range insecureRegistries(registries) {
		f := finding.New("CIS-2.5", "Insecure registry allowed: "+name, finding.SeverityHigh, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryDaemon)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func insecureRegistries(registries *registry.ServiceConfig) []string {
	if registries == nil {
		return nil
	}

	var insecure []string
	for _, network := range registries.InsecureRegistryCIDRs {
		if !network.Addr().IsLoopback() {
			insecure = append(insecure, network.String())
		}
	}
	for name, index := range registries.IndexConfigs {
		if !index.Secure && !isOnThisHost(name) {
			insecure = append(insecure, name)
		}
	}
	slices.Sort(insecure)
	return insecure
}

func isOnThisHost(registryName string) bool {
	address, err := url.Parse("//" + registryName)
	if err != nil {
		return false
	}
	host := address.Hostname()
	return host == "localhost" || net.ParseIP(host).IsLoopback() ||
		strings.HasSuffix(host, dockerDesktopDomain)
}

func (a *DaemonAnalyzer) checkSeccompDefault(
	target finding.Target,
	securityOpts []security.Option,
) finding.Collection {
	var findings finding.Collection

	control, _ := benchmark.Get("2.17")
	_, isSupported := findSecurityOption(securityOpts, "seccomp")

	if defaultSeccompProfile(securityOpts) == unconfinedProfile {
		f := finding.New("CIS-2.17", "Seccomp is unconfined by default for every container", finding.SeverityHigh, target).
			WithDescription("The daemon's default seccomp profile is unconfined, so containers that do not set their own profile run without system call filtering.").
			WithCategory(string(CategoryDaemon)).
			WithRemediation("Remove seccomp-profile: unconfined from daemon.json, or the --seccomp-profile=unconfined flag, to restore the built-in profile.").
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	if !isSupported {
		f := finding.New("CIS-2.17", "Seccomp not enabled on daemon", finding.SeverityMedium, target).
			WithDescription("The daemon reports no seccomp support, so containers run without system call filtering.").
			WithCategory(string(CategoryDaemon)).
			WithRemediation("Run the daemon on a kernel built with CONFIG_SECCOMP and CONFIG_SECCOMP_FILTER.").
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func (a *DaemonAnalyzer) checkLiveRestore(
	target finding.Target,
	enabled bool,
) finding.Collection {
	var findings finding.Collection

	if !enabled {
		control, _ := benchmark.Get("2.15")
		f := finding.New("CIS-2.15", control.Title, finding.SeverityLow, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryDaemon)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func (a *DaemonAnalyzer) checkExperimental(
	target finding.Target,
	enabled bool,
) finding.Collection {
	var findings finding.Collection

	if enabled {
		control, _ := benchmark.Get("2.18")
		f := finding.New("CIS-2.18", control.Title, finding.SeverityLow, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryDaemon)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func (a *DaemonAnalyzer) checkUsernsRemap(
	target finding.Target,
	securityOpts []security.Option,
) finding.Collection {
	var findings finding.Collection

	_, isRemapped := findSecurityOption(securityOpts, "userns")
	_, isRootless := findSecurityOption(securityOpts, "rootless")

	if !isRemapped && !isRootless {
		control, _ := benchmark.Get("2.9")
		f := finding.New("CIS-2.9", "User namespace remapping not enabled", finding.SeverityInfo, target).
			WithDescription("User namespace remapping provides additional isolation by mapping container users to unprivileged host users.").
			WithCategory(string(CategoryDaemon)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func (a *DaemonAnalyzer) checkLoggingDriver(
	target finding.Target,
	driver string,
) finding.Collection {
	var findings finding.Collection

	if driver == "" || driver == "none" {
		control, _ := benchmark.Get("2.13")
		f := finding.New("CIS-2.13", control.Title, finding.SeverityMedium, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryDaemon)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func (a *DaemonAnalyzer) checkCgroupDriver(
	target finding.Target,
	driver string,
) finding.Collection {
	var findings finding.Collection

	if driver == noCgroupDriver {
		f := finding.New("DS-CGROUP-001", "Daemon cannot limit the resources of containers", finding.SeverityMedium, target).
			WithDescription("This rootless daemon has no cgroup driver, so it ignores the memory, CPU, and PIDs limits of every container.").
			WithCategory(string(CategoryDaemon)).
			WithRemediation("Run the rootless daemon on a host with cgroup v2 and systemd.").
			WithReferences(rootlessLimitsPage)
		findings = append(findings, f)
	}

	return findings
}
