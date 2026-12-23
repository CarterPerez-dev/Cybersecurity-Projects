/*
©AngelaMos | 2026
compose.go

ComposeAnalyzer scans docker-compose files for CIS Docker Benchmark
violations

Reads compose YAML as a resolved yaml.Node tree, which keeps line
numbers, then checks each service for privileged mode, dangerous
capabilities, sensitive volume mounts, host namespace sharing, missing
resource limits, hardcoded secrets in environment variables, and
missing user or read-only configuration. Only values written in the file
count as hardcoded, inline defaults included. If a variable is part of a
value, the rest counts only when it is an address with a password.

A service can be more than its file shows: include and extends bring in
other files. Those are not read, so each one is returned as an error next
to the findings.

HOME and XDG_RUNTIME_DIR are the only variables whose value is known
well enough to judge a mount by: a home directory, and the directory of
that user's rootless Docker socket.

Key exports:
  ComposeAnalyzer - implements Analyzer for docker-compose files
  NewComposeAnalyzer - constructor taking file path

Connects to:
  analyzer.go - implements Analyzer interface, uses Category constants
  parser/composetree.go - resolves anchors, merge keys, and variables
  parser/interpolate.go - LiteralParts finds text written in the file
  parser/compose.go - ParsePorts reads both port syntaxes
  rules/capabilities.go - checks cap_add capability severity
  rules/paths.go - checks volume mount paths
  rules/secrets.go - detects secrets and sensitive variable names
  benchmark/controls.go - attachControls links CIS findings to controls
  finding.go - creates findings with line-accurate locations
*/

package analyzer

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/CarterPerez-dev/docksec/internal/benchmark"
	"github.com/CarterPerez-dev/docksec/internal/finding"
	"github.com/CarterPerez-dev/docksec/internal/parser"
	"github.com/CarterPerez-dev/docksec/internal/rules"
)

var (
	errNoServices = errors.New("no services found")
	hostDirectory = regexp.MustCompile(
		`^(?:~|\$\{HOME\}|\$\{XDG_RUNTIME_DIR\})`,
	)
	anyHostDirectory = map[string]string{
		"~":                  "/home/user",
		"${HOME}":            "/home/user",
		"${XDG_RUNTIME_DIR}": "/run/user/1000",
	}
	unlimited = regexp.MustCompile(
		`^(?:-.*|0+(?:\.0+)?\s*[a-zA-Z]*)?$`,
	)
)

type ComposeAnalyzer struct {
	path string
}

func NewComposeAnalyzer(path string) *ComposeAnalyzer {
	return &ComposeAnalyzer{path: path}
}

func (a *ComposeAnalyzer) Name() string {
	return "compose:" + a.path
}

func (a *ComposeAnalyzer) Controls() []string {
	return []string{
		"4.1", "4.10", "5.2", "5.4", "5.5", "5.6", "5.10", "5.11",
		"5.12", "5.13", "5.16", "5.17", "5.21", "5.22", "5.29", "5.32",
	}
}

func (a *ComposeAnalyzer) Analyze(
	ctx context.Context,
) (finding.Collection, error) {
	data, err := os.ReadFile(a.path)
	if err != nil {
		return nil, err
	}

	root, err := parser.ParseComposeTree(data)
	if err != nil {
		return nil, err
	}

	services := findNode(root, "services")
	unread := a.reportUnread(append(
		includedFiles(root),
		extendedFiles(services)...,
	))
	if services == nil || len(services.Content) == 0 {
		return nil, cmp.Or(unread, errNoServices)
	}

	target := finding.Target{
		Type: finding.TargetCompose,
		Name: a.path,
	}

	var findings finding.Collection

	for i := 0; i < len(services.Content); i += 2 {
		if i+1 >= len(services.Content) {
			break
		}
		serviceName := services.Content[i].Value
		serviceNode := services.Content[i+1]

		findings = append(
			findings,
			a.analyzeService(target, serviceName, serviceNode)...,
		)
	}

	attachControls(findings)
	return findings, unread
}

func includedFiles(root *yaml.Node) []string {
	include := findNode(root, "include")
	if include == nil {
		return nil
	}

	var files []string
	for _, entry := range include.Content {
		if entry.Kind == yaml.MappingNode {
			entry = findNode(entry, "path")
		}
		files = append(files, oneOrMore(entry)...)
	}
	return files
}

func oneOrMore(node *yaml.Node) []string {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.ScalarNode {
		return []string{node.Value}
	}

	var values []string
	for _, item := range node.Content {
		values = append(values, item.Value)
	}
	return values
}

func extendedFiles(services *yaml.Node) []string {
	if services == nil {
		return nil
	}

	var files []string
	for i := 1; i < len(services.Content); i += 2 {
		file := findNode(findNode(services.Content[i], "extends"), "file")
		if file != nil {
			files = append(files, file.Value)
		}
	}
	return files
}

func (a *ComposeAnalyzer) reportUnread(files []string) error {
	var unread []error
	isKnown := map[string]bool{"": true}
	for _, file := range files {
		path := filepath.Join(filepath.Dir(a.path), file)
		if isKnown[file] || path == filepath.Clean(a.path) {
			continue
		}
		isKnown[file] = true
		unread = append(unread, fmt.Errorf(
			"%s: include and extends are not followed; %s",
			file,
			parser.MergeAdvice,
		))
	}
	return errors.Join(unread...)
}

func attachControls(findings finding.Collection) {
	for _, f := range findings {
		id, isCIS := strings.CutPrefix(f.RuleID, "CIS-")
		if control, exists := benchmark.Get(id); isCIS && exists {
			f.WithReferences(control.References...).
				WithCISControl(control.ToCISControl())
		}
	}
}

func (a *ComposeAnalyzer) analyzeService(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	findings = append(
		findings,
		a.checkPrivileged(target, serviceName, node)...,
	)
	findings = append(
		findings,
		a.checkCapabilities(target, serviceName, node)...,
	)
	findings = append(findings, a.checkVolumes(target, serviceName, node)...)
	findings = append(
		findings,
		a.checkNetworkMode(target, serviceName, node)...,
	)
	findings = append(findings, a.checkPidMode(target, serviceName, node)...)
	findings = append(findings, a.checkIpcMode(target, serviceName, node)...)
	findings = append(findings, a.checkUtsMode(target, serviceName, node)...)
	findings = append(
		findings,
		a.checkSecurityOpt(target, serviceName, node)...,
	)
	findings = append(
		findings,
		a.checkResourceLimits(target, serviceName, node)...,
	)
	findings = append(
		findings,
		a.checkEnvironment(target, serviceName, node)...,
	)
	findings = append(findings, a.checkPorts(target, serviceName, node)...)
	findings = append(findings, a.checkUser(target, serviceName, node)...)
	findings = append(findings, a.checkReadOnly(target, serviceName, node)...)

	return findings
}

func (a *ComposeAnalyzer) checkPrivileged(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	privNode := findNode(node, "privileged")
	if parser.IsTrue(privNode) {
		loc := &finding.Location{Path: a.path, Line: privNode.Line}
		f := finding.New("CIS-5.5", "Service '"+serviceName+"' runs in privileged mode", finding.SeverityCritical, target).
			WithDescription("Privileged containers have full access to host devices and bypass security features.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Remove 'privileged: true' and use specific capabilities instead.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) checkCapabilities(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	capAddNode := findNode(node, "cap_add")
	if capAddNode == nil {
		return findings
	}

	for _, capNode := range capAddNode.Content {
		capName := strings.ToUpper(capNode.Value)
		capInfo, exists := rules.GetCapabilityInfo(capName)
		if !exists {
			continue
		}

		if capInfo.Severity >= finding.SeverityHigh {
			loc := &finding.Location{Path: a.path, Line: capNode.Line}
			title := "Service '" + serviceName + "' adds dangerous capability: " + capName
			if capInfo.Severity == finding.SeverityCritical {
				title = "Service '" + serviceName + "' adds critical capability: " + capName
			}
			f := finding.New("CIS-5.4", title, capInfo.Severity, target).
				WithDescription(capInfo.Description).
				WithCategory(string(CategoryCompose)).
				WithLocation(loc).
				WithRemediation("Remove unnecessary capabilities. Use --cap-drop=ALL and add only required capabilities.")
			findings = append(findings, f)
		}
	}

	return findings
}

func (a *ComposeAnalyzer) checkVolumes(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	volumesNode := findNode(node, "volumes")
	if volumesNode == nil {
		return findings
	}

	for _, volNode := range volumesNode.Content {
		hostPath := bindSource(volNode)
		if hostPath == "" {
			continue
		}
		rulePath := hostDirectory.ReplaceAllStringFunc(
			hostPath,
			func(name string) string { return anyHostDirectory[name] },
		)

		if rules.IsDockerSocket(rulePath) {
			loc := &finding.Location{Path: a.path, Line: volNode.Line}
			pathInfo, _ := rules.GetPathInfo(rulePath)
			f := finding.New("CIS-5.32", "Service '"+serviceName+"' mounts container runtime socket: "+hostPath, finding.SeverityCritical, target).
				WithDescription(pathInfo.Description).
				WithCategory(string(CategoryCompose)).
				WithLocation(loc).
				WithRemediation("Do not mount container runtime sockets (" + hostPath + ") inside containers.")
			findings = append(findings, f)
			continue
		}

		if rules.IsSensitivePath(rulePath) {
			loc := &finding.Location{Path: a.path, Line: volNode.Line}
			severity := rules.GetPathSeverity(rulePath)
			pathInfo, _ := rules.GetPathInfo(rulePath)
			description := "Mounting sensitive host paths can enable container escape."
			if pathInfo.Description != "" {
				description = pathInfo.Description
			}
			f := finding.New("CIS-5.6", "Service '"+serviceName+"' mounts sensitive path: "+hostPath, severity, target).
				WithDescription(description).
				WithCategory(string(CategoryCompose)).
				WithLocation(loc).
				WithRemediation("Do not mount sensitive host directories. Use Docker volumes instead.")
			findings = append(findings, f)
		}
	}

	return findings
}

func bindSource(volume *yaml.Node) string {
	if volume.Kind == yaml.MappingNode {
		kind := findNode(volume, "type")
		source := findNode(volume, "source")
		if source == nil || kind != nil && kind.Value != "bind" {
			return ""
		}
		return source.Value
	}

	source, _, hasTarget := strings.Cut(volume.Value, ":")
	if !hasTarget {
		return ""
	}
	return source
}

func (a *ComposeAnalyzer) checkNetworkMode(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	netNode := findNode(node, "network_mode")
	if netNode != nil && netNode.Value == "host" {
		loc := &finding.Location{Path: a.path, Line: netNode.Line}
		f := finding.New("CIS-5.10", "Service '"+serviceName+"' uses host network mode", finding.SeverityHigh, target).
			WithDescription("Host network mode allows the container to access all host network interfaces.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Use bridge networking instead of network_mode: host.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) checkPidMode(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	pidNode := findNode(node, "pid")
	if pidNode != nil && pidNode.Value == "host" {
		loc := &finding.Location{Path: a.path, Line: pidNode.Line}
		f := finding.New("CIS-5.16", "Service '"+serviceName+"' shares host PID namespace", finding.SeverityHigh, target).
			WithDescription("Sharing PID namespace allows container to see and signal host processes.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Remove 'pid: host' from the service definition.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) checkIpcMode(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	ipcNode := findNode(node, "ipc")
	if ipcNode != nil && ipcNode.Value == "host" {
		loc := &finding.Location{Path: a.path, Line: ipcNode.Line}
		f := finding.New("CIS-5.17", "Service '"+serviceName+"' shares host IPC namespace", finding.SeverityHigh, target).
			WithDescription("Sharing IPC namespace allows container to access host shared memory.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Remove 'ipc: host' from the service definition.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) checkUtsMode(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	utsNode := findNode(node, "uts")
	if utsNode != nil && utsNode.Value == "host" {
		loc := &finding.Location{Path: a.path, Line: utsNode.Line}
		f := finding.New("CIS-5.21", "Service '"+serviceName+"' shares host UTS namespace", finding.SeverityMedium, target).
			WithDescription("Sharing UTS namespace allows container to change the hostname of the host.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Remove 'uts: host' from the service definition.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) checkSecurityOpt(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	secOptNode := findNode(node, "security_opt")
	if secOptNode == nil {
		return findings
	}

	for _, optNode := range secOptNode.Content {
		opt := strings.ToLower(optNode.Value)

		if opt == "seccomp:unconfined" || opt == "seccomp=unconfined" {
			loc := &finding.Location{Path: a.path, Line: optNode.Line}
			f := finding.New("CIS-5.22", "Service '"+serviceName+"' disables seccomp profile", finding.SeverityHigh, target).
				WithDescription("Disabling seccomp removes syscall restrictions from the container.").
				WithCategory(string(CategoryCompose)).
				WithLocation(loc).
				WithRemediation("Remove 'seccomp:unconfined' and use default or custom seccomp profile.")
			findings = append(findings, f)
		}

		if opt == "apparmor:unconfined" || opt == "apparmor=unconfined" {
			loc := &finding.Location{Path: a.path, Line: optNode.Line}
			f := finding.New("CIS-5.2", "Service '"+serviceName+"' disables AppArmor profile", finding.SeverityHigh, target).
				WithDescription("Disabling AppArmor removes mandatory access control from the container.").
				WithCategory(string(CategoryCompose)).
				WithLocation(loc).
				WithRemediation("Remove 'apparmor:unconfined' and use default or custom AppArmor profile.")
			findings = append(findings, f)
		}
	}

	return findings
}

func (a *ComposeAnalyzer) checkResourceLimits(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	resourcesNode := findNode(findNode(node, "deploy"), "resources")
	limitsNode := findNode(resourcesNode, "limits")

	hasMemLimit := setsLimit(node, "mem_limit") ||
		setsLimit(limitsNode, "memory")
	hasCpuLimit := setsLimit(node, "cpus", "cpu_quota", "cpu_shares") ||
		setsLimit(limitsNode, "cpus")
	hasPidsLimit := setsLimit(node, "pids_limit") ||
		setsLimit(limitsNode, "pids")

	if !hasMemLimit {
		loc := &finding.Location{Path: a.path, Line: node.Line}
		f := finding.New("CIS-5.11", "Service '"+serviceName+"' has no memory limit", finding.SeverityMedium, target).
			WithDescription("Without memory limits, a container can exhaust all available host memory.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Set mem_limit or deploy.resources.limits.memory for the service.")
		findings = append(findings, f)
	}

	if !hasCpuLimit {
		loc := &finding.Location{Path: a.path, Line: node.Line}
		f := finding.New("CIS-5.12", "Service '"+serviceName+"' has no CPU limit", finding.SeverityMedium, target).
			WithDescription("Without CPU limits, a container can consume all available CPU resources.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Set cpus or deploy.resources.limits.cpus for the service.")
		findings = append(findings, f)
	}

	if !hasPidsLimit {
		loc := &finding.Location{Path: a.path, Line: node.Line}
		f := finding.New("CIS-5.29", "Service '"+serviceName+"' has no PIDs limit", finding.SeverityMedium, target).
			WithDescription("Without PIDs limits, a container can fork-bomb and exhaust process table.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Set pids_limit or deploy.resources.limits.pids for the service.")
		findings = append(findings, f)
	}

	return findings
}

func setsLimit(node *yaml.Node, keys ...string) bool {
	return slices.ContainsFunc(keys, func(key string) bool {
		limit := findNode(node, key)
		return limit != nil && !unlimited.MatchString(limit.Value)
	})
}

func (a *ComposeAnalyzer) checkEnvironment(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	envNode := findNode(node, "environment")
	if envNode == nil {
		return findings
	}

	switch envNode.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(envNode.Content); i += 2 {
			name, value := envNode.Content[i], envNode.Content[i+1]
			loc := &finding.Location{Path: a.path, Line: value.Line}
			findings = append(findings, a.checkVariable(
				target,
				serviceName,
				name.Value,
				value.Value,
				loc,
			)...)
		}
	case yaml.SequenceNode:
		for _, item := range envNode.Content {
			name, value, _ := strings.Cut(item.Value, "=")
			loc := &finding.Location{Path: a.path, Line: item.Line}
			findings = append(findings, a.checkVariable(
				target,
				serviceName,
				name,
				value,
				loc,
			)...)
		}
	}

	return findings
}

func (a *ComposeAnalyzer) checkVariable(
	target finding.Target,
	serviceName string,
	name string,
	value string,
	loc *finding.Location,
) finding.Collection {
	var findings finding.Collection

	literals := parser.LiteralParts(value)

	if rules.IsSensitiveEnvName(name) && isHardcoded(literals) {
		f := finding.New("CIS-4.10", "Service '"+serviceName+"' has sensitive variable '"+name+"' with hardcoded value", finding.SeverityHigh, target).
			WithDescription("Hardcoding secrets in compose files exposes them in version control.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Use environment variable substitution without a default: ${" + name + "}, or Docker secrets.")
		findings = append(findings, f)
	}

	for _, secret := range rules.DetectSecrets(literals...) {
		f := finding.New("CIS-4.10", "Service '"+serviceName+"' may contain "+secret.Description+" in variable '"+name+"'", finding.SeverityHigh, target).
			WithDescription(secret.Description + " detected in environment variable.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Remove secrets from compose file. Use Docker secrets or external secret management.")
		findings = append(findings, f)
	}

	return findings
}

func isHardcoded(literals []string) bool {
	if len(literals) == 1 {
		return rules.MayBeSecret(literals[0])
	}
	return rules.HoldsCredential(strings.Join(literals, ""))
}

func (a *ComposeAnalyzer) checkPorts(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	for _, port := range parser.ParsePorts(findNode(node, "ports")) {
		loc := &finding.Location{Path: a.path, Line: port.Line}

		if ip := net.ParseIP(port.HostIP); ip != nil && ip.IsUnspecified() {
			f := finding.New("DS-COMPOSE-BIND", "Service '"+serviceName+"' binds container port "+port.Target()+" to "+port.HostAddress(), finding.SeverityInfo, target).
				WithDescription("Binding to " + port.HostIP + " exposes the port on all network interfaces.").
				WithCategory(string(CategoryCompose)).
				WithLocation(loc).
				WithRemediation("Consider binding to 127.0.0.1 for local-only access.")
			findings = append(findings, f)
		}

		if isPrivilegedPort(port.HostPort) {
			f := finding.New("DS-COMPOSE-PRIVPORT", "Service '"+serviceName+"' exposes privileged port "+port.Published(), finding.SeverityInfo, target).
				WithDescription("Privileged ports (below 1024) typically require root privileges on the host.").
				WithCategory(string(CategoryCompose)).
				WithLocation(loc).
				WithRemediation("Consider using non-privileged ports (>1024) with port mapping.")
			findings = append(findings, f)
		}
	}

	return findings
}

func (a *ComposeAnalyzer) checkUser(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	userNode := findNode(node, "user")
	if userNode == nil || userNode.Value == "" {
		loc := &finding.Location{Path: a.path, Line: node.Line}
		f := finding.New("CIS-4.1", "Service '"+serviceName+"' does not specify user", finding.SeverityMedium, target).
			WithDescription("Without a user specification, the container may run as root.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Add 'user: \"1000:1000\"' or use the USER directive in the Dockerfile.")
		findings = append(findings, f)
	} else if isRootUser(userNode.Value) {
		loc := &finding.Location{Path: a.path, Line: userNode.Line}
		f := finding.New("CIS-4.1", "Service '"+serviceName+"' explicitly runs as root", finding.SeverityMedium, target).
			WithDescription("Running containers as root increases the risk of container escape.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Create and use a non-root user in the Dockerfile or compose file.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) checkReadOnly(
	target finding.Target,
	serviceName string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	if !parser.IsTrue(findNode(node, "read_only")) {
		loc := &finding.Location{Path: a.path, Line: node.Line}
		f := finding.New("CIS-5.13", "Service '"+serviceName+"' does not use read-only root filesystem", finding.SeverityMedium, target).
			WithDescription("A writable root filesystem allows attackers to modify container binaries.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Add 'read_only: true' and use tmpfs volumes for writable directories.")
		findings = append(findings, f)
	}

	return findings
}

func findNode(node *yaml.Node, key string) *yaml.Node {
	if node == nil {
		return nil
	}

	if node.Kind == yaml.DocumentNode && len(node.Content) > 0 {
		return findNode(node.Content[0], key)
	}

	if node.Kind != yaml.MappingNode {
		return nil
	}

	for i := 0; i < len(node.Content); i += 2 {
		if i+1 >= len(node.Content) {
			break
		}
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}

	return nil
}
