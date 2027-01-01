/*
©AngelaMos | 2026
envfile.go

Finds and searches the environment files that systemd units name

EnvironmentFile takes a path with wildcards and specifiers, which systemd
fills in when it starts the unit. Specifiers for the unit's own name
follow from the name of its file or drop-in folder. %I, %J and %P undo
the escaping of that name, where a dash stands for a slash and \x2d for a
dash. Other escapes, such as \x2e for a dot, are not undone here.
Specifiers for a directory have one value for the system and one for each
user, and all of them are tried.

What is only known at run time, such as the instance of a template or
the name of the host, can be any name here. So more files may be read
than systemd would. Where even the directory is unknown, the unit is
recorded as not read in full.

Other known gaps are not recorded. A file can be missed when an unknown
value is empty or holds a slash, when the name of the unit has an escape
that is not undone, when the path has a backslash in front of a slash,
and when a directory specifier is not at its start or has no slash behind
it, as in %h.env. The same goes for a drop-in that uses the instance or
the name of its unit, when its folder stands for several units, as
service.d does, or for an alias. root.go names more gaps for wildcards.
In user units, XDG variables can change the directory behind a specifier,
and systemd before 254 takes %S for ~/.config and %L for ~/.config/log.
None of that is tried.

Any user can write a unit with thousands of these lines, so there is a
limit for each unit, and no path is read twice.
*/

package scanner

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	maxEnvironmentFiles = 100
	maxPathLength       = 4096
	anyName             = "*"
	homeDir             = "~"
	dropInSuffix        = ".d"
)

var (
	errEnvironmentFiles = fmt.Errorf(
		"only the first %d environment files were followed",
		maxEnvironmentFiles,
	)
	errUnknownDir = errors.New(
		"names an environment file in an unknown directory",
	)
)

var (
	unitSpecifier    = regexp.MustCompile(`%.`)
	leadingSpecifier = regexp.MustCompile(`^%.`)
	unitEscapes      = strings.NewReplacer("-", "/", `\x2d`, "-")
)

var specifierDirs = map[string][]string{
	"%C": {"/var/cache", "~/.cache"},
	"%D": {"/usr/share", "~/.local/share"},
	"%E": {"/etc", "~/.config"},
	"%L": {"/var/log", "~/.local/state/log"},
	"%S": {"/var/lib", "~/.local/state"},
	"%T": {"/tmp"},
	"%V": {"/var/tmp"},
	"%h": {homeDir},
	"%t": {"/run", "/run/user/*"},
}

type environmentSearch struct {
	root  *Root
	homes []string
	read  map[string]bool
}

func (e *environmentSearch) scan(
	unit, mitre string, values []string,
) []types.Finding {
	if len(values) > maxEnvironmentFiles {
		e.root.skip(unit, errEnvironmentFiles)
		values = values[:maxEnvironmentFiles]
	}

	var findings []types.Finding
	for _, value := range values {
		for _, path := range e.paths(unit, value) {
			if e.read[path] {
				continue
			}
			e.read[path] = true
			findings = append(findings, matchLines(
				slices.DeleteFunc(
					systemdLines(e.root, path), isUnitComment,
				),
				path, systemdScannerName, mitre,
			)...)
		}
	}
	return findings
}

func (e *environmentSearch) paths(unit, value string) []string {
	path := strings.TrimPrefix(strings.TrimSpace(value), "-")
	dirs := []string{""}
	if start := leadingSpecifier.FindString(path); start != "" {
		dirs = specifierDirs[start]
		if dirs == nil {
			e.root.skip(unit, errUnknownDir)
		}
		path = path[len(start):]
	}

	path = resolveSpecifiers(unit, path)
	if !strings.HasPrefix(path, "/") || len(path) >= maxPathLength {
		return nil
	}

	var paths []string
	for _, dir := range dirs {
		below, inHome := strings.CutPrefix(dir, homeDir)
		if !inHome {
			paths = append(paths, e.root.Glob(dir+path)...)
			continue
		}
		for _, home := range e.homes {
			paths = append(paths, e.root.Glob(home+below+path)...)
		}
	}
	return paths
}

func resolveSpecifiers(unit, path string) string {
	name := filepath.Base(unit)
	dir, isDropIn := strings.CutSuffix(filepath.Dir(unit), dropInSuffix)
	if isDropIn {
		name = filepath.Base(dir)
	}

	dot := strings.LastIndex(name, ".")
	stem, kind := name[:max(dot, 0)], name[dot+1:]
	if stem == "" || strings.HasSuffix(stem, "@") ||
		strings.HasSuffix(stem, "-") {
		stem += anyName
	}

	prefix, instance, _ := strings.Cut(stem, "@")
	last := prefix[strings.LastIndex(prefix, "-")+1:]
	values := map[string]string{
		"%%": "%",
		"%N": stem,
		"%n": stem + "." + kind,
		"%p": prefix,
		"%P": unitEscapes.Replace(prefix),
		"%i": instance,
		"%I": unitEscapes.Replace(instance),
		"%j": last,
		"%J": unitEscapes.Replace(last),
	}
	return unitSpecifier.ReplaceAllStringFunc(
		path, func(specifier string) string {
			if value, known := values[specifier]; known {
				return value
			}
			return anyName
		},
	)
}
