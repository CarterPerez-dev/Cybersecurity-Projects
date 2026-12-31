/*
© AngelaMos | 2026
image.go

ImageAnalyzer inspects local Docker images for CIS Section 4 violations

Lists all local images via the Docker API, inspects each one, and
checks for root user configuration, missing or explicitly disabled
HEALTHCHECK, privileged port exposure, and secrets. Findings reference
CIS Section 4 controls, except for those about ports. An image that is
removed between listing and inspecting is skipped; any other error is
returned next to the findings of the images that could be read.

The history has every command an image was built with, including the
values of its build arguments and of variables that a later step
overwrote. Whoever can pull the image can read all of it. A RUN step
starts with its build arguments, as in "RUN |1 TOKEN=abc /bin/sh -c make".
They end where the shell begins. A step without a shell only has the
number to tell them from the assignments of the command itself, and that
is not exact, because the value of an argument can contain assignments.

An image without a tag is named by its ID. Up to API version 1.42 the
daemon lists it with the tag <none>:<none>.

Key exports:
  ImageAnalyzer - implements Analyzer for local Docker images
  NewImageAnalyzer - constructor taking a docker.Client

Connects to:
  analyzer.go - implements Analyzer interface, uses CategoryImage
  docker/client.go - lists and inspects images, reads their history
  rules/secrets.go - DetectSecrets, IsSensitiveEnvName, MayBeSecret
  benchmark/controls.go - fetches CIS Section 4 controls by ID
  finding.go - creates findings with CISControl references
*/

package analyzer

import (
	"cmp"
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/image"

	"github.com/CarterPerez-dev/docksec/internal/benchmark"
	"github.com/CarterPerez-dev/docksec/internal/docker"
	"github.com/CarterPerez-dev/docksec/internal/finding"
	"github.com/CarterPerez-dev/docksec/internal/rules"
)

const (
	allMatches = -1
	untagged   = "<none>:<none>"
)

var (
	variableStep = regexp.MustCompile(
		`(?s)^(?:(?:/bin/sh -c #\(nop\) +)?(?:ENV|ARG)|(?:RUN )?\|(\d+)) (.*)`,
	)
	stepShell = regexp.MustCompile(
		`\s(?:/\S*/)?(?:ba|da|a|k|z)?sh(?:\s-\S+|\s\w+)*?\s-\w*c\s`,
	)
	assignment = regexp.MustCompile(`\b\w+=\S*`)
)

type ImageAnalyzer struct {
	client *docker.Client
}

func NewImageAnalyzer(client *docker.Client) *ImageAnalyzer {
	return &ImageAnalyzer{client: client}
}

func (a *ImageAnalyzer) Name() string {
	return "image"
}

func (a *ImageAnalyzer) Controls() []string {
	return []string{"4.1", "4.6", "4.10"}
}

func (a *ImageAnalyzer) Analyze(
	ctx context.Context,
) (finding.Collection, error) {
	images, err := a.client.ListImages(ctx)
	if err != nil {
		return nil, err
	}

	var findings finding.Collection
	var failures []error
	for _, img := range images {
		info, err := a.client.InspectImage(ctx, img.ID)
		if errdefs.IsNotFound(err) {
			continue
		}
		if err != nil {
			failures = append(failures, err)
			continue
		}

		history, err := a.client.ImageHistory(ctx, img.ID)
		if err != nil && !errdefs.IsNotFound(err) {
			failures = append(failures, err)
		}

		name := finding.ShortID(img.ID)
		if len(img.RepoTags) > 0 && img.RepoTags[0] != untagged {
			name = img.RepoTags[0]
		}

		target := finding.Target{
			Type: finding.TargetImage,
			Name: name,
			ID:   img.ID,
		}

		findings = append(findings, a.analyzeImage(target, info, history)...)
	}

	return findings, errors.Join(failures...)
}

func (a *ImageAnalyzer) analyzeImage(
	target finding.Target,
	info image.InspectResponse,
	history []image.HistoryResponseItem,
) finding.Collection {
	var findings finding.Collection

	findings = append(findings, a.checkRootUser(target, info)...)
	findings = append(findings, a.checkHealthcheck(target, info)...)
	findings = append(findings, a.checkExposedPorts(target, info)...)
	findings = append(findings, a.checkSecrets(target, info, history)...)

	return findings
}

func (a *ImageAnalyzer) checkRootUser(
	target finding.Target,
	info image.InspectResponse,
) finding.Collection {
	var findings finding.Collection

	if info.Config == nil {
		return findings
	}

	if isRootUser(info.Config.User) {
		control, _ := benchmark.Get("4.1")
		f := finding.New("CIS-4.1", control.Title, finding.SeverityMedium, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryImage)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	return findings
}

func (a *ImageAnalyzer) checkHealthcheck(
	target finding.Target,
	info image.InspectResponse,
) finding.Collection {
	var findings finding.Collection

	if info.Config == nil {
		return findings
	}

	if info.Config.Healthcheck == nil ||
		len(info.Config.Healthcheck.Test) == 0 {
		control, _ := benchmark.Get("4.6")
		f := finding.New("CIS-4.6", control.Title, finding.SeverityLow, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryImage)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}

	if info.Config.Healthcheck != nil &&
		len(info.Config.Healthcheck.Test) > 0 {
		if info.Config.Healthcheck.Test[0] == "NONE" {
			control, _ := benchmark.Get("4.6")
			f := finding.New("CIS-4.6", "HEALTHCHECK explicitly disabled", finding.SeverityLow, target).
				WithDescription("Image has HEALTHCHECK set to NONE, disabling health monitoring.").
				WithCategory(string(CategoryImage)).
				WithRemediation(control.Remediation).
				WithReferences(control.References...).
				WithCISControl(control.ToCISControl())
			findings = append(findings, f)
		}
	}

	return findings
}

func (a *ImageAnalyzer) checkExposedPorts(
	target finding.Target,
	info image.InspectResponse,
) finding.Collection {
	var findings finding.Collection

	if info.Config == nil || info.Config.ExposedPorts == nil {
		return findings
	}

	var privilegedPorts []string
	for exposed := range info.Config.ExposedPorts {
		port, _, _ := strings.Cut(exposed, "/")
		if isPrivilegedPort(port) {
			privilegedPorts = append(privilegedPorts, port)
		}
	}
	slices.SortFunc(privilegedPorts, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b))
	})
	privilegedPorts = slices.Compact(privilegedPorts)

	if len(privilegedPorts) > 0 {
		f := finding.New("DS-IMG-PRIVPORT", "Image exposes privileged ports: "+strings.Join(privilegedPorts, ", "), finding.SeverityInfo, target).
			WithDescription("Image exposes ports below 1024. A container with a network of its own needs no privileges for them. With --network host, only root or a program with NET_BIND_SERVICE can use them.").
			WithCategory(string(CategoryImage)).
			WithRemediation("Consider using non-privileged ports (>1024) and mapping them at runtime if needed.")
		findings = append(findings, f)
	}

	return findings
}

func (a *ImageAnalyzer) checkSecrets(
	target finding.Target,
	info image.InspectResponse,
	history []image.HistoryResponseItem,
) finding.Collection {
	var variables, texts []string
	if info.Config != nil {
		variables = append(variables, info.Config.Env...)
		texts = append(texts, info.Config.Env...)
	}
	for _, step := range history {
		variables = append(variables, stepVariables(step.CreatedBy)...)
		texts = append(texts, step.CreatedBy)
	}

	var titles []string
	for _, variable := range variables {
		name, value, _ := strings.Cut(variable, "=")
		title := "Sensitive variable in image: " + name
		if rules.IsSensitiveEnvName(name) && rules.MayBeSecret(value) &&
			!slices.Contains(titles, title) {
			titles = append(titles, title)
		}
	}
	for _, secret := range rules.DetectSecrets(texts...) {
		titles = append(
			titles,
			"Potential "+secret.Description+" detected in image",
		)
	}

	var findings finding.Collection
	control, _ := benchmark.Get("4.10")
	for _, title := range titles {
		f := finding.New("CIS-4.10", title, finding.SeverityHigh, target).
			WithDescription(control.Description).
			WithCategory(string(CategoryImage)).
			WithRemediation(control.Remediation).
			WithReferences(control.References...).
			WithCISControl(control.ToCISControl())
		findings = append(findings, f)
	}
	return findings
}

func stepVariables(step string) []string {
	match := variableStep.FindStringSubmatch(step)
	if match == nil {
		return nil
	}
	number, text := match[1], match[2]
	if number == "" {
		return assignment.FindAllString(text, allMatches)
	}

	count, _ := strconv.Atoi(number)
	if shell := stepShell.FindStringIndex(text); shell != nil {
		arguments := assignment.FindAllString(text[:shell[0]], allMatches)
		if len(arguments) >= count {
			return arguments
		}
	}
	return assignment.FindAllString(text, count)
}
