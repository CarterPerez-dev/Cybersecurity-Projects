/*
©AngelaMos | 2026
config_test.go

Tests for reading the ignore file and applying its rules

A field that is lost on the way makes a rule match more than it says, so each
accepted form has to drop one finding and keep another. LoadIgnoreFile itself
is tested in cli_test.go, with --ignore-file.

Tests:
  Quotes, comments, tabs and CRLF line ends do not change what a rule says
  A # inside quotes belongs to the value
  A line that cannot be used is an error that names the line
  Every field of a rule has to match, and no rules means no filter

Connects to:
  config.go - the code under test
*/

package config

import (
	"slices"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

func TestParseIgnoreFile(t *testing.T) {
	data := []byte(`# Sentinel ignore file
ignore:
  - path: /etc/systemd/system/docker.service
  - scanner: kernel
    title: Kernel module loaded at boot
  - path: /etc/cron.d/certbot
`)

	list, err := parseIgnoreFile(data)
	if err != nil {
		t.Fatalf("parseIgnoreFile: %v", err)
	}

	if len(list.Rules) != 3 {
		t.Fatalf(
			"rules count = %d, want 3",
			len(list.Rules),
		)
	}

	if list.Rules[0].Path != "/etc/systemd/system/docker.service" {
		t.Errorf(
			"rule[0].Path = %q",
			list.Rules[0].Path,
		)
	}

	if list.Rules[1].Scanner != "kernel" ||
		list.Rules[1].Title != "Kernel module loaded at boot" {
		t.Errorf(
			"rule[1] = %+v",
			list.Rules[1],
		)
	}

	if list.Rules[2].Path != "/etc/cron.d/certbot" {
		t.Errorf(
			"rule[2].Path = %q",
			list.Rules[2].Path,
		)
	}
}

func TestParseIgnoreFile_AcceptedForms(t *testing.T) {
	const title = "Suspicious cron entry: download-and-execute chain"

	known := types.Finding{
		Scanner: "cron",
		Path:    "/etc/cron.d/certbot",
		Title:   title,
	}
	other := types.Finding{
		Scanner: "cron",
		Path:    "/etc/cron.d/updater",
		Title:   "Suspicious cron entry: reverse shell pattern",
	}

	tests := []struct {
		name    string
		content string
	}{
		{
			name:    "plain title with a colon in it",
			content: "ignore:\n  - title: " + title + "\n",
		},
		{
			name:    "double quotes",
			content: "ignore:\n  - title: \"" + title + "\"\n",
		},
		{
			name:    "single quotes",
			content: "ignore:\n  - path: '/etc/cron.d/certbot'\n",
		},
		{
			name: "comment after a plain value",
			content: "ignore:\n" +
				"  - path: /etc/cron.d/certbot  # renewals\n",
		},
		{
			name: "comment after a quoted value",
			content: "ignore:\n" +
				"  - path: \"/etc/cron.d/certbot\"  # renewals\n",
		},
		{
			name: "comment after the ignore key",
			content: "ignore: # known good\n" +
				"  - path: /etc/cron.d/certbot\n",
		},
		{
			name: "document marker",
			content: "---\n" +
				"ignore:\n" +
				"  - path: /etc/cron.d/certbot\n",
		},
		{
			name: "list items at the margin",
			content: "ignore:\n" +
				"- path: /etc/cron.d/certbot\n" +
				"  scanner: cron\n",
		},
		{
			name: "tab indentation",
			content: "ignore:\n" +
				"\t- path: /etc/cron.d/certbot\n" +
				"\t  scanner: cron\n",
		},
		{
			name: "windows line endings",
			content: "ignore:\r\n" +
				"  - path: /etc/cron.d/certbot\r\n" +
				"    scanner: cron\r\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list, err := parseIgnoreFile([]byte(tt.content))
			if err != nil {
				t.Fatalf("parseIgnoreFile: %v", err)
			}

			kept := list.Filter([]types.Finding{known, other})
			if len(kept) != 1 || kept[0] != other {
				t.Errorf(
					"rules %+v kept %+v, want only %+v",
					list.Rules, kept, other,
				)
			}
		})
	}
}

func TestParseIgnoreFile_QuotedValueKeepsHashSign(t *testing.T) {
	list, err := parseIgnoreFile([]byte(
		"ignore:\n  - path: \"/home/a/my #1 file\"\n",
	))
	if err != nil {
		t.Fatalf("parseIgnoreFile: %v", err)
	}
	if list.Rules[0].Path != "/home/a/my #1 file" {
		t.Errorf("path = %q", list.Rules[0].Path)
	}
}

func TestParseIgnoreFile_ReportsLineItCannotUse(t *testing.T) {
	const cronRule = "ignore:\n  - scanner: cron\n"

	tests := []struct {
		name    string
		content string
		line    string
	}{
		{
			name:    "unknown key",
			content: cronRule + "    paths: /etc/cron.d/certbot\n",
			line:    "line 3",
		},
		{
			name:    "key in capitals",
			content: cronRule + "    Path: /etc/cron.d/certbot\n",
			line:    "line 3",
		},
		{
			name:    "no space after the colon",
			content: cronRule + "    path:/etc/cron.d/certbot\n",
			line:    "line 3",
		},
		{
			name:    "no value",
			content: cronRule + "    path:\n",
			line:    "line 3",
		},
		{
			name:    "comment in place of a value",
			content: cronRule + "    path: # certbot\n",
			line:    "line 3",
		},
		{
			name:    "empty quotes",
			content: cronRule + "    path: \"\"\n",
			line:    "line 3",
		},
		{
			name:    "unclosed quote",
			content: cronRule + "    path: \"/etc/cron.d/certbot\n",
			line:    "line 3",
		},
		{
			name:    "text after a quoted value",
			content: cronRule + "    path: \"/etc/cron.d\" x\n",
			line:    "line 3",
		},
		{
			name:    "key repeated in one rule",
			content: cronRule + "    scanner: systemd\n",
			line:    "line 3",
		},
		{
			name:    "field at the margin",
			content: cronRule + "path: /etc/cron.d/certbot\n",
			line:    "line 3",
		},
		{
			name:    "field before the first list item",
			content: "ignore:\n    path: /etc/cron.d/certbot\n",
			line:    "line 2",
		},
		{
			name:    "list item without fields",
			content: "ignore:\n  -\n",
			line:    "line 2",
		},
		{
			name:    "rule without the ignore key",
			content: "- path: /etc/cron.d/certbot\n",
			line:    "line 1",
		},
		{
			name: "misspelled ignore key",
			content: "# known good\n" +
				"ignored:\n" +
				"  - path: /etc/cron.d/certbot\n",
			line: "line 2",
		},
		{
			name:    "text that is not a config",
			content: "suppress everything\n",
			line:    "line 1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			list, err := parseIgnoreFile([]byte(tt.content))
			if err == nil {
				t.Fatalf("accepted as %+v", list.Rules)
			}
			if !strings.Contains(err.Error(), tt.line+":") {
				t.Errorf("error %q does not name %s", err, tt.line)
			}
		})
	}
}

func TestFilter_ByPath(t *testing.T) {
	list := IgnoreList{
		Rules: []IgnoreRule{
			{Path: "/etc/systemd/system/docker.service"},
		},
	}

	findings := []types.Finding{
		{
			Scanner: "systemd",
			Path:    "/etc/systemd/system/docker.service",
			Title:   "some finding",
		},
		{
			Scanner: "systemd",
			Path:    "/etc/systemd/system/evil.service",
			Title:   "another finding",
		},
	}

	filtered := list.Filter(findings)
	if len(filtered) != 1 {
		t.Fatalf(
			"filtered count = %d, want 1",
			len(filtered),
		)
	}
	if filtered[0].Path != "/etc/systemd/system/evil.service" {
		t.Errorf(
			"remaining finding path = %q",
			filtered[0].Path,
		)
	}
}

func TestFilter_ByScannerAndTitle(t *testing.T) {
	list := IgnoreList{
		Rules: []IgnoreRule{
			{
				Scanner: "kernel",
				Title:   "Kernel module loaded at boot",
			},
		},
	}

	findings := []types.Finding{
		{
			Scanner: "kernel",
			Title:   "Kernel module loaded at boot",
			Path:    "/etc/modules-load.d/loop.conf",
		},
		{
			Scanner: "kernel",
			Title:   "Module install hook runs shell command",
			Path:    "/etc/modprobe.d/evil.conf",
		},
	}

	filtered := list.Filter(findings)
	if len(filtered) != 1 {
		t.Fatalf(
			"filtered count = %d, want 1",
			len(filtered),
		)
	}
	if filtered[0].Title != "Module install hook runs shell command" {
		t.Errorf(
			"remaining finding title = %q",
			filtered[0].Title,
		)
	}
}

func TestFilter_EveryFieldOfARuleHasToMatch(t *testing.T) {
	ignored := types.Finding{
		Scanner: "cron", Path: "/etc/cron.d/app", Title: "known",
	}
	otherScanner, otherPath, otherTitle := ignored, ignored, ignored
	otherScanner.Scanner = "systemd"
	otherPath.Path = "/etc/cron.d/updater"
	otherTitle.Title = "new"

	list := IgnoreList{Rules: []IgnoreRule{{
		Scanner: ignored.Scanner,
		Path:    ignored.Path,
		Title:   ignored.Title,
	}}}
	want := []types.Finding{otherScanner, otherPath, otherTitle}
	got := list.Filter(append(want, ignored))
	if !slices.Equal(got, want) {
		t.Errorf("kept %+v, want %+v", got, want)
	}
}

func TestFilter_EmptyList(t *testing.T) {
	list := IgnoreList{}
	findings := []types.Finding{
		{Scanner: "cron", Title: "test"},
	}

	filtered := list.Filter(findings)
	if len(filtered) != 1 {
		t.Fatalf(
			"empty ignore list should not filter: got %d",
			len(filtered),
		)
	}
}
