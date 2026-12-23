/*
© AngelaMos | 2026
container.go

ContainerAnalyzer inspects live running containers via the Docker API

Fetches the full inspect response for each selected container and checks
CIS Section 5 controls: privileged mode, dangerous capabilities, Docker
socket and sensitive path mounts, host network/PID/IPC/UTS namespace
sharing, seccomp and AppArmor profiles, no-new-privileges flag, and
memory/CPU/PIDs resource limits. A container that is removed between
listing and inspecting is skipped; any other inspect error is returned
next to the findings of the containers that could be read. If the user
asked for a container by name and there is none, that is an error too.

AppArmorProfile is the profile the daemon applied, docker-default
included. It is empty only when the container was never started or the
host has no AppArmor, and neither is a missing profile.

A daemon can restrict new privileges for every container it creates, and
inspect does not show that. Only /info does, so it is read once per scan.
A proxy in front of the Docker socket may refuse /info. The scan then
goes on and judges each container by its own options.

Key exports:
  ContainerAnalyzer - implements Analyzer for live containers
  NewContainerAnalyzer - constructor taking a docker.Client and the scan
options

Connects to:
  analyzer.go - implements Analyzer interface, uses Category constants
  config/config.go - container name patterns
  daemon.go - findSecurityOption reads the daemon's defaults
  docker/client.go - lists and inspects containers, calls Info()
  rules/capabilities.go - classifies cap_add entries
  rules/paths.go - identifies sensitive and socket mounts
  benchmark/controls.go - fetches CIS control metadata for each finding
  finding.go - creates findings with CISControl references
*/

package analyzer

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/containerd/errdefs"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/mount"
	"github.com/docker/docker/api/types/system"

	"github.com/CarterPerez-dev/docksec/internal/benchmark"
	"github.com/CarterPerez-dev/docksec/internal/config"
	"github.com/CarterPerez-dev/docksec/internal/docker"
	"github.com/CarterPerez-dev/docksec/internal/finding"
	"github.com/CarterPerez-dev/docksec/internal/rules"
)

const (
	unconfinedProfile = "unconfined"
	noNewPrivileges   = "no-new-privileges"
	noSuchContainer   = "--include-container %q matches none of %d containers; " +
		"a pattern has to cover the whole name, as in 'web-*'"
)

type ContainerAnalyzer struct {
	client              *docker.Client
	cfg                 *config.Config
	restrictedByDefault bool
}

func NewContainerAnalyzer(
	client *docker.Client,
	cfg *config.Config,
) *ContainerAnalyzer {
	return &ContainerAnalyzer{client: client, cfg: cfg}
}

func (a *ContainerAnalyzer) Name() string {
	return "container"
}

func (a *ContainerAnalyzer) Controls() []string {
	return []string{
		"5.2", "5.4", "5.5", "5.6", "5.10", "5.11", "5.12", "5.13",
		"5.16", "5.17", "5.21", "5.22", "5.26", "5.29", "5.32",
	}
}

func (a *ContainerAnalyzer) Analyze(
	ctx context.Context,
) (finding.Collection, error) {
	containers, err := a.client.ListContainers(ctx, true)
	if err != nil {
		return nil, err
	}
	a.restrictedByDefault = a.restrictsNewPrivileges(ctx)

	var findings finding.Collection
	failures := a.reportMissing(containers)
	for _, c := range containers {
		if !a.cfg.ShouldScanContainer(c.Names) {
			continue
		}

		info, err := a.client.InspectContainer(ctx, c.ID)
		if errdefs.IsNotFound(err) {
			continue
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}
		findings = append(findings, a.analyzeContainer(info)...)
	}

	return findings, errors.Join(failures...)
}

func (a *ContainerAnalyzer) reportMissing(
	containers []container.Summary,
) []error {
	var names []string
	for _, c := range containers {
		names = append(names, c.Names...)
	}

	var missing []error
	for _, pattern := range a.cfg.MissingContainers(names) {
		missing = append(
			missing,
			fmt.Errorf(noSuchContainer, pattern, len(containers)),
		)
	}
	return missing
}

func (a *ContainerAnalyzer) restrictsNewPrivileges(
	ctx context.Context,
) bool {
	info, err := a.client.Info(ctx)
	if err != nil {
		return false
	}
	opts, err := system.DecodeSecurityOptions(info.SecurityOptions)
	if err != nil {
		return false
	}
	_, isRestricted := findSecurityOption(opts, noNewPrivileges)
	return isRestricted
}

func (a *ContainerAnalyzer) analyzeContainer(
	info container.InspectResponse,
) finding.Collection {
	var findings finding.Collection
	target := finding.Target{
		Type: finding.TargetContainer,
		Name: strings.TrimPrefix(info.Name, "/"),
		ID:   info.ID,
	}

	if info.HostConfig == nil {
		return findings
	}

	findings = append(findings, a.checkPrivileged(target, info)...)
	findings = append(findings, a.checkCapabilities(target, info)...)
	findings = append(findings, a.checkMounts(target, info)...)
	findings = append(findings, a.checkNamespaces(target, info)...)
	findings = append(findings, a.checkSecurityOptions(target, info)...)
	findings = append(findings, a.checkResourceLimits(target, info)...)
	findings = append(findings, a.checkReadonlyRootfs(target, info)...)

	return findings
}

func (a *ContainerAnalyzer) checkPrivileged(
	target finding.Target,
	info container.InspectResponse,
) finding.Collection {
	var findings finding.Collection

	if info.HostConfig.Privileged {
		control, _ := benchmark.Get("5.5")
		f := finding.New("CIS-5.5", control.Title, finding.SeverityCritical, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func (a *ContainerAnalyzer) checkCapabilities(
	target finding.Target,
	info container.InspectResponse,
) finding.Collection {
	var findings finding.Collection

	for _, cap := range info.HostConfig.CapAdd {
		capName := strings.ToUpper(string(cap))
		capInfo, exists := rules.GetCapabilityInfo(capName)
		if !exists {
			continue
		}

		if capInfo.Severity >= finding.SeverityHigh {
			control, _ := benchmark.Get("5.4")
			title := "Dangerous capability added: " + capName
			if capInfo.Severity == finding.SeverityCritical {
				title = "Critical capability added: " + capName
			}
			f := finding.New("CIS-5.4", title, capInfo.Severity, target).
				WithDescription(capInfo.Description).
				WithCategory(string(CategoryContainerRuntime)).
				WithRemediation(control.Remediation).
				WithReferences(control.References...).
				WithCISControl(control.ToCISControl())
			findings = append(findings, f)
		}
	}

	return findings
}

func (a *ContainerAnalyzer) checkMounts(
	target finding.Target,
	info container.InspectResponse,
) finding.Collection {
	var findings finding.Collection

	for _, point := range info.Mounts {
		if point.Type != mount.TypeBind {
			continue
		}
		source := point.Source

		if rules.IsDockerSocket(source) {
			control, _ := benchmark.Get("5.32")
			pathInfo, _ := rules.GetPathInfo(source)
			f := finding.New("CIS-5.32", "Container runtime socket mounted: "+source, finding.SeverityCritical, target).
				WithDescription(pathInfo.Description).
				WithCategory(string(CategoryContainerRuntime)).
				WithRemediation(control.Remediation).
				WithReferences(control.References...).
				WithCISControl(control.ToCISControl())
			findings = append(findings, f)
			continue
		}

		if rules.IsSensitivePath(source) {
			control, _ := benchmark.Get("5.6")
			pathInfo, _ := rules.GetPathInfo(source)
			severity := rules.GetPathSeverity(source)

			description := control.Description
			if pathInfo.Description != "" {
				description = pathInfo.Description
			}

			f := finding.New("CIS-5.6", "Sensitive host path mounted: "+source, severity, target).
				WithDescription(description).
				WithCategory(string(CategoryContainerRuntime)).
				WithRemediation(control.Remediation).
				WithReferences(control.References...).
				WithCISControl(control.ToCISControl())
			findings = append(findings, f)
		}
	}

	return findings
}

func (a *ContainerAnalyzer) checkNamespaces(
	target finding.Target,
	info container.InspectResponse,
) finding.Collection {
	var findings finding.Collection

	if info.HostConfig.NetworkMode == "host" {
		control, _ := benchmark.Get("5.10")
		f := finding.New("CIS-5.10", control.Title, finding.SeverityHigh, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	if info.HostConfig.PidMode == "host" {
		control, _ := benchmark.Get("5.16")
		f := finding.New("CIS-5.16", control.Title, finding.SeverityHigh, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	if info.HostConfig.IpcMode == "host" {
		control, _ := benchmark.Get("5.17")
		f := finding.New("CIS-5.17", control.Title, finding.SeverityHigh, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	if info.HostConfig.UTSMode == "host" {
		control, _ := benchmark.Get("5.21")
		f := finding.New("CIS-5.21", control.Title, finding.SeverityMedium, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func (a *ContainerAnalyzer) checkSecurityOptions(
	target finding.Target,
	info container.InspectResponse,
) finding.Collection {
	var findings finding.Collection

	appArmorProfile := info.AppArmorProfile
	seccompProfile := ""
	hasNoNewPrivileges := a.restrictedByDefault

	for _, opt := range info.HostConfig.SecurityOpt {
		name, value := splitSecurityOption(opt)
		switch name {
		case "apparmor":
			if appArmorProfile == "" {
				appArmorProfile = value
			}
		case "seccomp":
			seccompProfile = value
		case noNewPrivileges:
			isEnabled, _ := strconv.ParseBool(value)
			hasNoNewPrivileges = isEnabled || value == ""
		}
	}

	if appArmorProfile == unconfinedProfile && !info.HostConfig.Privileged {
		control, _ := benchmark.Get("5.2")
		f := finding.New("CIS-5.2", control.Title, finding.SeverityHigh, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	if seccompProfile == unconfinedProfile {
		control, _ := benchmark.Get("5.22")
		f := finding.New("CIS-5.22", control.Title, finding.SeverityHigh, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	if seccompProfile == "" && !info.HostConfig.Privileged {
		control, _ := benchmark.Get("5.22")
		f := finding.New("CIS-5.22", "No seccomp profile set", finding.SeverityMedium, target).
			WithDescription("Container is running without an explicit seccomp profile. While Docker applies a default profile, it's recommended to explicitly set one.").
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	if !hasNoNewPrivileges {
		control, _ := benchmark.Get("5.26")
		f := finding.New("CIS-5.26", control.Title, finding.SeverityHigh, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func splitSecurityOption(opt string) (name, value string) {
	if name, value, ok := strings.Cut(opt, "="); ok {
		return name, value
	}
	name, value, _ = strings.Cut(opt, ":")
	return name, value
}

func (a *ContainerAnalyzer) checkResourceLimits(
	target finding.Target,
	info container.InspectResponse,
) finding.Collection {
	var findings finding.Collection

	if info.HostConfig.Memory == 0 {
		control, _ := benchmark.Get("5.11")
		f := finding.New("CIS-5.11", control.Title, finding.SeverityMedium, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	if info.HostConfig.NanoCPUs == 0 && info.HostConfig.CPUShares == 0 &&
		info.HostConfig.CPUQuota <= 0 {
		control, _ := benchmark.Get("5.12")
		f := finding.New("CIS-5.12", control.Title, finding.SeverityMedium, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	if info.HostConfig.PidsLimit == nil || *info.HostConfig.PidsLimit <= 0 {
		control, _ := benchmark.Get("5.29")
		f := finding.New("CIS-5.29", control.Title, finding.SeverityMedium, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func (a *ContainerAnalyzer) checkReadonlyRootfs(
	target finding.Target,
	info container.InspectResponse,
) finding.Collection {
	var findings finding.Collection

	if !info.HostConfig.ReadonlyRootfs {
		control, _ := benchmark.Get("5.13")
		f := finding.New("CIS-5.13", control.Title, finding.SeverityMedium, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryContainerRuntime)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}
