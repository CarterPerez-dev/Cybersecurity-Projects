/*
©AngelaMos | 2026
compose.go

ComposeAnalyzer scans docker-compose files for CIS Docker Benchmark
violations

Reads compose YAML as resolved yaml.Node trees, which keep line numbers,
then checks each container for privileged mode, dangerous capabilities,
sensitive volume mounts, host namespace sharing, missing resource limits,
hardcoded secrets in environment variables, and missing user or read-only
configuration. Only values written in the file count as hardcoded, inline
defaults included. If a variable is part of a value, the rest counts only
when it is an address with a password.

Containers come from services, from the pre_start steps of a service, and
from jobs. A step is an init container and has every setting of its
service that it does not declare itself, except for deploy.

What is set is reported where it is declared. A setting of a service is
therefore not reported again for each of its steps. With thousands of both,
the findings would fill the memory. What is missing can be missing in every
container, so the checks for limits, a user, and a read-only filesystem
also look at what a step inherits.

The hooks of a service are post_start, pre_stop, and exec in develop.watch.
They start no container. Compose runs their commands in the container of
the service, as docker exec does, so the controls for docker exec apply.
Compose runs exec only for the action sync+exec. With any other action its
command never starts, and only the secrets in its environment count.
Before develop was part of the specification it was called x-develop.
Compose reads both, with the watch list of x-develop first. If they are
the same list, through an alias, it counts once.

A service with a provider is run by another program, but its settings
count all the same: docker compose run starts a container with them, and
another service can take them over with extends. Without an image there is
no container that could lack a limit or a user. A service gets one from
image, from build, or from the service it extends.

A setting that an override file removes with !reset has no effect. A
password behind the tag is in the file all the same, so variables are
looked up in both trees.

A service can be more than its file shows: include and extends bring in
other files. Those are not read, so each one is returned as an error next
to the findings.

A file that declares no services or jobs is an error too, because it is
usually the wrong one. An override file that only removes some of them is
no error, because it declares them.

The type of a mount is not checked. In the merged file that Compose
prints, every source that starts with a variable has the type volume, and
the name of a real volume is never a sensitive path.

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
	"iter"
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

const watchActionExec = "sync+exec"

var (
	errNoContainers = errors.New("no services or jobs found")
	imageSources    = []string{"image", "build", "extends"}
	hookLists       = []string{"post_start", "pre_stop"}
	hostDirectory   = regexp.MustCompile(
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
		"5.12", "5.13", "5.16", "5.17", "5.21", "5.22", "5.23", "5.24",
		"5.29", "5.32",
	}
}

func (a *ComposeAnalyzer) Analyze(
	ctx context.Context,
) (finding.Collection, error) {
	data, err := os.ReadFile(a.path)
	if err != nil {
		return nil, err
	}

	tree, err := parser.ParseComposeTree(data)
	if err != nil {
		return nil, err
	}

	unread := a.reportUnread(slices.Concat(
		includedFiles(tree.Used),
		extendedFiles(findNode(tree.Used, "services")),
		extendedFiles(findNode(tree.Used, "jobs")),
	))
	used, written := processes(tree.Used), processes(tree.Written)
	if len(written) == 0 {
		return nil, cmp.Or(unread, errNoContainers)
	}

	target := finding.Target{
		Type: finding.TargetCompose,
		Name: a.path,
	}

	var findings finding.Collection

	for _, p := range used {
		if p.isHook {
			findings = append(findings, a.analyzeHook(target, p)...)
			continue
		}
		findings = append(findings, a.analyzeContainer(target, p)...)
	}
	findings = append(
		findings,
		a.checkRemovedVariables(target, used, written)...,
	)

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

func extendedFiles(workloads *yaml.Node) []string {
	var files []string
	for _, workload := range pairs(workloads) {
		file := findNode(findNode(workload, "extends"), "file")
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

type composeProcess struct {
	subject   string
	settings  *yaml.Node
	inherited map[string]*yaml.Node
	isHook    bool
	neverRuns bool
}

func (p composeProcess) setting(key string) *yaml.Node {
	return cmp.Or(findNode(p.settings, key), p.inherited[key])
}

func (p composeProcess) isSet(keys ...string) bool {
	return slices.ContainsFunc(keys, func(key string) bool {
		setting := p.setting(key)
		return setting != nil &&
			(setting.Value != "" || len(setting.Content) > 0)
	})
}

func processes(root *yaml.Node) []composeProcess {
	var found []composeProcess
	for name, service := range pairs(findNode(root, "services")) {
		found = append(found, composeProcess{
			subject:  "Service '" + name.Value + "'",
			settings: service,
		})
		found = append(found, initContainers(name.Value, service)...)
		found = append(found, hooks(name.Value, service)...)
	}
	for name, job := range pairs(findNode(root, "jobs")) {
		found = append(found, composeProcess{
			subject:  "Job '" + name.Value + "'",
			settings: job,
		})
	}
	return found
}

func initContainers(name string, service *yaml.Node) []composeProcess {
	inherited := make(map[string]*yaml.Node)
	for key, value := range pairs(service) {
		inherited[key.Value] = cmp.Or(inherited[key.Value], value)
	}

	var found []composeProcess
	for i, step := range items(inherited["pre_start"]) {
		found = append(found, composeProcess{
			subject: fmt.Sprintf(
				"Init container %d of service '%s'",
				i+1,
				name,
			),
			settings:  step,
			inherited: inherited,
		})
	}
	return found
}

func hooks(name string, service *yaml.Node) []composeProcess {
	var found []composeProcess
	add := func(list string, index int, hook *yaml.Node, neverRuns bool) {
		found = append(found, composeProcess{
			subject: fmt.Sprintf(
				"%s hook %d of service '%s'",
				list,
				index+1,
				name,
			),
			settings:  hook,
			isHook:    true,
			neverRuns: neverRuns,
		})
	}

	for _, list := range hookLists {
		for i, hook := range items(findNode(service, list)) {
			add(list, i, hook, false)
		}
	}

	var watched []*yaml.Node
	for _, list := range slices.Compact([]*yaml.Node{
		findNode(findNode(service, "x-develop"), "watch"),
		findNode(findNode(service, "develop"), "watch"),
	}) {
		watched = append(watched, items(list)...)
	}
	for i, path := range watched {
		add("watch", i, findNode(path, "exec"), !watchRunsExec(path))
	}
	return found
}

func watchRunsExec(path *yaml.Node) bool {
	action := findNode(path, "action")
	return action != nil &&
		(action.Value == watchActionExec || strings.Contains(action.Value, "$"))
}

func (a *ComposeAnalyzer) analyzeHook(
	target finding.Target,
	p composeProcess,
) finding.Collection {
	var findings finding.Collection
	subject, node := p.subject, p.settings

	if !p.neverRuns {
		findings = append(findings, a.checkExecMode(target, subject, node)...)
		findings = append(findings, a.checkExecUser(target, subject, node)...)
	}
	findings = append(findings, a.checkEnvironment(target, subject, node)...)

	return findings
}

func (a *ComposeAnalyzer) checkExecMode(
	target finding.Target,
	subject string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	privNode := findNode(node, "privileged")
	if parser.IsTrue(privNode) {
		loc := &finding.Location{Path: a.path, Line: privNode.Line}
		f := finding.New("CIS-5.23", subject+" runs in privileged mode", finding.SeverityHigh, target).
			WithDescription("Compose runs the command like docker exec --privileged. It gets every Linux capability, even those the container does not have.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Remove 'privileged: true' from the hook. If the command needs a capability, add only that one to cap_add of the service.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) checkExecUser(
	target finding.Target,
	subject string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	if userNode := explicitRoot(node); userNode != nil {
		loc := &finding.Location{Path: a.path, Line: userNode.Line}
		f := finding.New("CIS-5.24", subject+" explicitly runs as root", finding.SeverityMedium, target).
			WithDescription("Compose runs the command like docker exec --user=root. It is root in the container, even if the service runs as another user.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Remove 'user' from the hook, so that the command runs as the user of the service.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) analyzeContainer(
	target finding.Target,
	p composeProcess,
) finding.Collection {
	var findings finding.Collection
	subject, node := p.subject, p.settings

	findings = append(findings, a.checkPrivileged(target, subject, node)...)
	findings = append(findings, a.checkCapabilities(target, subject, node)...)
	findings = append(findings, a.checkVolumes(target, subject, node)...)
	findings = append(findings, a.checkAPISocket(target, subject, node)...)
	findings = append(findings, a.checkNetworkMode(target, subject, node)...)
	findings = append(findings, a.checkPidMode(target, subject, node)...)
	findings = append(findings, a.checkIpcMode(target, subject, node)...)
	findings = append(findings, a.checkUtsMode(target, subject, node)...)
	findings = append(findings, a.checkSecurityOpt(target, subject, node)...)
	findings = append(findings, a.checkEnvironment(target, subject, node)...)
	findings = append(findings, a.checkPorts(target, subject, node)...)
	findings = append(findings, a.checkRootUser(target, subject, node)...)
	if p.isSet("provider") && !p.isSet(imageSources...) {
		return findings
	}

	findings = append(findings, a.checkResourceLimits(target, p)...)
	findings = append(findings, a.checkMissingUser(target, p)...)
	findings = append(findings, a.checkReadOnly(target, p)...)

	return findings
}

func (a *ComposeAnalyzer) checkPrivileged(
	target finding.Target,
	subject string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	privNode := findNode(node, "privileged")
	if parser.IsTrue(privNode) {
		loc := &finding.Location{Path: a.path, Line: privNode.Line}
		f := finding.New("CIS-5.5", subject+" runs in privileged mode", finding.SeverityCritical, target).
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
	subject string,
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
			title := subject + " adds dangerous capability: " + capName
			if capInfo.Severity == finding.SeverityCritical {
				title = subject + " adds critical capability: " + capName
			}
			f := finding.New("CIS-5.4", title, capInfo.Severity, target).
				WithDescription(capInfo.Description).
				WithCategory(string(CategoryCompose)).
				WithLocation(loc).
				WithRemediation("Remove unnecessary capabilities. Add 'cap_drop: [ALL]' and keep only required capabilities in cap_add.")
			findings = append(findings, f)
		}
	}

	return findings
}

func (a *ComposeAnalyzer) checkVolumes(
	target finding.Target,
	subject string,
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
			f := finding.New("CIS-5.32", subject+" mounts container runtime socket: "+hostPath, finding.SeverityCritical, target).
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
			f := finding.New("CIS-5.6", subject+" mounts sensitive path: "+hostPath, severity, target).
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
		source := findNode(volume, "source")
		if source == nil {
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

func (a *ComposeAnalyzer) checkAPISocket(
	target finding.Target,
	subject string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	socketNode := findNode(node, "use_api_socket")
	if parser.IsTrue(socketNode) {
		loc := &finding.Location{Path: a.path, Line: socketNode.Line}
		f := finding.New("CIS-5.32", subject+" uses the API socket of Docker", finding.SeverityCritical, target).
			WithDescription("With use_api_socket, Compose mounts the Docker socket and your registry credentials. The container can then control the Docker daemon, which usually means root access to the host.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Remove 'use_api_socket: true'.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) checkNetworkMode(
	target finding.Target,
	subject string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	netNode := findNode(node, "network_mode")
	if netNode != nil && netNode.Value == "host" {
		loc := &finding.Location{Path: a.path, Line: netNode.Line}
		f := finding.New("CIS-5.10", subject+" uses host network mode", finding.SeverityHigh, target).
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
	subject string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	pidNode := findNode(node, "pid")
	if pidNode != nil && pidNode.Value == "host" {
		loc := &finding.Location{Path: a.path, Line: pidNode.Line}
		f := finding.New("CIS-5.16", subject+" shares host PID namespace", finding.SeverityHigh, target).
			WithDescription("Sharing PID namespace allows container to see and signal host processes.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Remove 'pid: host'.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) checkIpcMode(
	target finding.Target,
	subject string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	ipcNode := findNode(node, "ipc")
	if ipcNode != nil && ipcNode.Value == "host" {
		loc := &finding.Location{Path: a.path, Line: ipcNode.Line}
		f := finding.New("CIS-5.17", subject+" shares host IPC namespace", finding.SeverityHigh, target).
			WithDescription("Sharing IPC namespace allows container to access host shared memory.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Remove 'ipc: host'.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) checkUtsMode(
	target finding.Target,
	subject string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	utsNode := findNode(node, "uts")
	if utsNode != nil && utsNode.Value == "host" {
		loc := &finding.Location{Path: a.path, Line: utsNode.Line}
		f := finding.New("CIS-5.21", subject+" shares host UTS namespace", finding.SeverityMedium, target).
			WithDescription("Sharing UTS namespace allows container to change the hostname of the host.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Remove 'uts: host'.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) checkSecurityOpt(
	target finding.Target,
	subject string,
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
			f := finding.New("CIS-5.22", subject+" disables seccomp profile", finding.SeverityHigh, target).
				WithDescription("Disabling seccomp removes syscall restrictions from the container.").
				WithCategory(string(CategoryCompose)).
				WithLocation(loc).
				WithRemediation("Remove 'seccomp:unconfined' and use default or custom seccomp profile.")
			findings = append(findings, f)
		}

		if opt == "apparmor:unconfined" || opt == "apparmor=unconfined" {
			loc := &finding.Location{Path: a.path, Line: optNode.Line}
			f := finding.New("CIS-5.2", subject+" disables AppArmor profile", finding.SeverityHigh, target).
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
	p composeProcess,
) finding.Collection {
	var findings finding.Collection

	resourcesNode := findNode(findNode(p.settings, "deploy"), "resources")
	limitsNode := findNode(resourcesNode, "limits")

	hasMemLimit := setsLimit(
		p.setting("mem_limit"),
		findNode(limitsNode, "memory"),
	)
	hasCpuLimit := setsLimit(
		p.setting("cpus"),
		p.setting("cpu_quota"),
		p.setting("cpu_shares"),
		findNode(limitsNode, "cpus"),
	)
	hasPidsLimit := setsLimit(
		p.setting("pids_limit"),
		findNode(limitsNode, "pids"),
	)

	if !hasMemLimit {
		loc := &finding.Location{Path: a.path, Line: p.settings.Line}
		f := finding.New("CIS-5.11", p.subject+" has no memory limit", finding.SeverityMedium, target).
			WithDescription("Without memory limits, a container can exhaust all available host memory.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Set mem_limit. For services, deploy.resources.limits.memory works too.")
		findings = append(findings, f)
	}

	if !hasCpuLimit {
		loc := &finding.Location{Path: a.path, Line: p.settings.Line}
		f := finding.New("CIS-5.12", p.subject+" has no CPU limit", finding.SeverityMedium, target).
			WithDescription("Without CPU limits, a container can consume all available CPU resources.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Set cpus. For services, deploy.resources.limits.cpus works too.")
		findings = append(findings, f)
	}

	if !hasPidsLimit {
		loc := &finding.Location{Path: a.path, Line: p.settings.Line}
		f := finding.New("CIS-5.29", p.subject+" has no PIDs limit", finding.SeverityMedium, target).
			WithDescription("Without PIDs limits, a container can fork-bomb and exhaust process table.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Set pids_limit. For services, deploy.resources.limits.pids works too.")
		findings = append(findings, f)
	}

	return findings
}

func setsLimit(limits ...*yaml.Node) bool {
	return slices.ContainsFunc(limits, func(limit *yaml.Node) bool {
		return limit != nil && !unlimited.MatchString(limit.Value)
	})
}

type variable struct {
	name  string
	value string
	line  int
}

func variables(node *yaml.Node) []variable {
	envNode := findNode(node, "environment")
	if envNode == nil {
		return nil
	}

	var found []variable
	switch envNode.Kind {
	case yaml.MappingNode:
		for name, value := range pairs(envNode) {
			found = append(
				found,
				variable{name.Value, value.Value, value.Line},
			)
		}
	case yaml.SequenceNode:
		for _, item := range envNode.Content {
			name, value, _ := strings.Cut(item.Value, "=")
			found = append(found, variable{name, value, item.Line})
		}
	}
	return found
}

func (a *ComposeAnalyzer) checkEnvironment(
	target finding.Target,
	subject string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	for _, v := range variables(node) {
		findings = append(findings, a.checkVariable(target, subject, v)...)
	}

	return findings
}

func (a *ComposeAnalyzer) checkRemovedVariables(
	target finding.Target,
	used, written []composeProcess,
) finding.Collection {
	var findings finding.Collection

	isUsed := make(map[variable]bool)
	for _, p := range used {
		for _, v := range variables(p.settings) {
			isUsed[v] = true
		}
	}

	for _, p := range written {
		for _, v := range variables(p.settings) {
			if !isUsed[v] {
				findings = append(
					findings,
					a.checkVariable(target, p.subject, v)...,
				)
			}
		}
	}

	return findings
}

func (a *ComposeAnalyzer) checkVariable(
	target finding.Target,
	subject string,
	v variable,
) finding.Collection {
	var findings finding.Collection

	literals := parser.LiteralParts(v.value)
	loc := &finding.Location{Path: a.path, Line: v.line}

	if rules.IsSensitiveEnvName(v.name) && isHardcoded(literals) {
		f := finding.New("CIS-4.10", subject+" has sensitive variable '"+v.name+"' with hardcoded value", finding.SeverityHigh, target).
			WithDescription("Hardcoding secrets in compose files exposes them in version control.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Use environment variable substitution without a default: ${" + v.name + "}, or Docker secrets.")
		findings = append(findings, f)
	}

	for _, secret := range rules.DetectSecrets(literals...) {
		f := finding.New("CIS-4.10", subject+" may contain "+secret.Description+" in variable '"+v.name+"'", finding.SeverityHigh, target).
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
	subject string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	for _, port := range parser.ParsePorts(findNode(node, "ports")) {
		loc := &finding.Location{Path: a.path, Line: port.Line}

		if ip := net.ParseIP(port.HostIP); ip != nil && ip.IsUnspecified() {
			f := finding.New("DS-COMPOSE-BIND", subject+" binds container port "+port.Target()+" to "+port.HostAddress(), finding.SeverityInfo, target).
				WithDescription("Binding to " + port.HostIP + " exposes the port on all network interfaces.").
				WithCategory(string(CategoryCompose)).
				WithLocation(loc).
				WithRemediation("Consider binding to 127.0.0.1 for local-only access.")
			findings = append(findings, f)
		}

		if isPrivilegedPort(port.HostPort) {
			f := finding.New("DS-COMPOSE-PRIVPORT", subject+" exposes privileged port "+port.Published(), finding.SeverityInfo, target).
				WithDescription("Privileged ports (below 1024) typically require root privileges on the host.").
				WithCategory(string(CategoryCompose)).
				WithLocation(loc).
				WithRemediation("Consider using non-privileged ports (>1024) with port mapping.")
			findings = append(findings, f)
		}
	}

	return findings
}

func (a *ComposeAnalyzer) checkRootUser(
	target finding.Target,
	subject string,
	node *yaml.Node,
) finding.Collection {
	var findings finding.Collection

	if userNode := explicitRoot(node); userNode != nil {
		loc := &finding.Location{Path: a.path, Line: userNode.Line}
		f := finding.New("CIS-4.1", subject+" explicitly runs as root", finding.SeverityMedium, target).
			WithDescription("Running containers as root increases the risk of container escape.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Create and use a non-root user in the Dockerfile or compose file.")
		findings = append(findings, f)
	}

	return findings
}

func explicitRoot(node *yaml.Node) *yaml.Node {
	userNode := findNode(node, "user")
	if userNode == nil || userNode.Value == "" ||
		!isRootUser(userNode.Value) {
		return nil
	}
	return userNode
}

func (a *ComposeAnalyzer) checkMissingUser(
	target finding.Target,
	p composeProcess,
) finding.Collection {
	var findings finding.Collection

	if !p.isSet("user") {
		loc := &finding.Location{Path: a.path, Line: p.settings.Line}
		f := finding.New("CIS-4.1", p.subject+" does not specify user", finding.SeverityMedium, target).
			WithDescription("Without a user specification, the container may run as root.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Add 'user: \"1000:1000\"' or use the USER directive in the Dockerfile.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ComposeAnalyzer) checkReadOnly(
	target finding.Target,
	p composeProcess,
) finding.Collection {
	var findings finding.Collection

	if !parser.IsTrue(p.setting("read_only")) {
		loc := &finding.Location{Path: a.path, Line: p.settings.Line}
		f := finding.New("CIS-5.13", p.subject+" does not use read-only root filesystem", finding.SeverityMedium, target).
			WithDescription("A writable root filesystem allows attackers to modify container binaries.").
			WithCategory(string(CategoryCompose)).
			WithLocation(loc).
			WithRemediation("Add 'read_only: true' and use tmpfs volumes for writable directories.")
		findings = append(findings, f)
	}

	return findings
}

func findNode(node *yaml.Node, key string) *yaml.Node {
	if node != nil && node.Kind == yaml.DocumentNode &&
		len(node.Content) > 0 {
		return findNode(node.Content[0], key)
	}

	for name, value := range pairs(node) {
		if name.Value == key {
			return value
		}
	}
	return nil
}

func items(list *yaml.Node) []*yaml.Node {
	if list == nil {
		return nil
	}
	return list.Content
}

func pairs(mapping *yaml.Node) iter.Seq2[*yaml.Node, *yaml.Node] {
	return func(yield func(key, value *yaml.Node) bool) {
		if mapping == nil || mapping.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i+1 < len(mapping.Content); i += 2 {
			if !yield(mapping.Content[i], mapping.Content[i+1]) {
				return
			}
		}
	}
}
