/*
©AngelaMos | 2026
pamstack.go

Follows a PAM auth stack to find the pam_permit.so lines that let anyone in

A pam_permit.so line proves nothing on its own. Debian ships one in
common-auth, where a failed login never gets past the pam_deny.so line
above it, and one changed action in another line opens that file to
everybody. So the rules are followed the way libpam follows them, for a
user without valid credentials. Some differences can hide an open stack
or report a closed one, such as the action reset in a substack, brackets
with a mistake or without a blank between two pairs, and a continued rule
cut off by a blank line, a comment, or the end of the file.

Every module counts as having refused that user with auth_err unless it
is listed here. The listed modules check no credentials. They come with
Linux-PAM, util-linux, or Fedora's PAM package, which has pam_sepermit.so
under a second name. Some have no say in the result. The answer of the
others depends on who logs in, from where, or on their arguments, so
success, ignore, and auth_err are tried, but no other error.

pam_exec.so answers for the program it runs. That may be a password
check, so its success is not assumed, or just a notification, so neither
is its failure. Its rule counts as one without a say. pam.go reports the
program, but it only searches the files that lie in /etc/pam.d and
/usr/lib/pam.d, not one that is included from another place.

A backslash continues a rule on the next line. libpam releases disagree
about a blank or comment line in the middle of a continued rule: older
ones skip it, newer ones end the rule there. A line that begins with a
rule type or @include, then a blank, is therefore always read as a new
rule, and any other line as the rest of the one before.

Includes can multiply, so a stack ends after pamMaxRules rules. A file
that needs more is recorded as not read in full.
*/

package scanner

import (
	"cmp"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	pamAuth       = "auth"
	pamAtInclude  = "@include"
	pamInclude    = "include"
	pamSubstack   = "substack"
	pamPermit     = "pam_permit.so"
	pamFieldCount = 3
	pamMaxRules   = 1000
)

const (
	pamSuccess = "success"
	pamFailure = "auth_err"
	pamDefault = "default"
	pamIgnore  = "ignore"
	pamOK      = "ok"
	pamDone    = "done"
	pamBad     = "bad"
	pamDie     = "die"
	pamReset   = "reset"
)

type pamVerdict int

const (
	pamUndecided pamVerdict = iota
	pamGranted
	pamRefused
)

var errPAMRules = fmt.Errorf(
	"only the first %d auth rules were followed", pamMaxRules,
)

var pamDirs = []string{"/etc/pam.d", "/usr/lib/pam.d"}

var pamRuleTypes = []string{
	pamAuth, "account", "password", "session",
}

var pamKeywords = map[string]string{
	"required":   "success=ok ignore=ignore default=bad",
	"requisite":  "success=ok ignore=ignore default=die",
	"sufficient": "success=done default=ignore",
	"optional":   "success=ok default=ignore",
}

var pamSilentModules = []string{
	"pam_canonicalize_user.so",
	"pam_env.so",
	"pam_exec.so",
	"pam_faildelay.so",
	"pam_group.so",
	"pam_issue.so",
	"pam_keyinit.so",
	"pam_lastlog2.so",
	"pam_mail.so",
	"pam_nologin.so",
	"pam_warn.so",
}

var pamConditionModules = []string{
	"pam_access.so",
	"pam_debug.so",
	"pam_echo.so",
	"pam_faillock.so",
	"pam_filter.so",
	"pam_ftp.so",
	"pam_lastlog.so",
	"pam_listfile.so",
	"pam_localuser.so",
	"pam_postgresok.so",
	"pam_rhosts.so",
	"pam_rootok.so",
	"pam_securetty.so",
	"pam_selinux_permit.so",
	"pam_sepermit.so",
	"pam_shells.so",
	"pam_stress.so",
	"pam_succeed_if.so",
	"pam_tally.so",
	"pam_tally2.so",
	"pam_timestamp.so",
	"pam_usertype.so",
	"pam_wheel.so",
}

var (
	pamField  = regexp.MustCompile(`\[(?:\\]|[^]])*]?|[^ \t]+`)
	pamAction = regexp.MustCompile(
		`(\w+)\s*=\s*([a-z]+|0*[1-9][0-9]*)`,
	)
)

type pamRule struct {
	file    string
	line    string
	kind    string
	control string
	module  string
	actions map[string]string
	depth   int
}

type pamExpansion struct {
	root  *Root
	files map[string][]pamRule
	stack []pamRule
	left  int
}

type pamPoint struct {
	next    int
	verdict pamVerdict
}

type pamWalk struct {
	stack []pamRule
	known map[pamPoint]bool
	wayIn []bool
}

func openingRules(stack []pamRule) []pamRule {
	walk := pamWalk{
		stack: stack,
		known: map[pamPoint]bool{},
		wayIn: make([]bool, len(stack)),
	}
	walk.letsIn(pamPoint{})

	var rules []pamRule
	for i, rule := range stack {
		if walk.wayIn[i] && rule.module == pamPermit {
			rules = append(rules, rule)
		}
	}
	return rules
}

func (w *pamWalk) letsIn(at pamPoint) bool {
	if at.next == len(w.stack) {
		return at.verdict == pamGranted
	}
	if answer, seen := w.known[at]; seen {
		return answer
	}

	answer := false
	for _, result := range w.stack[at.next].results() {
		if w.letsIn(w.after(at, result)) {
			answer = true
			w.wayIn[at.next] = true
		}
	}
	w.known[at] = answer
	return answer
}

func (w *pamWalk) after(at pamPoint, result string) pamPoint {
	rule := w.stack[at.next]
	action := cmp.Or(
		rule.actions[result], rule.actions[pamDefault], pamBad,
	)
	at.next++

	switch action {
	case pamIgnore:
		return at
	case pamReset:
		at.verdict = pamUndecided
		return at
	case pamOK, pamDone:
		if at.verdict == pamRefused {
			return at
		}
		at.verdict = pamGranted
		if result != pamSuccess {
			at.verdict = pamRefused
		}
	case pamBad, pamDie:
		at.verdict = pamRefused
	default:
		return w.jump(at, rule.depth, action)
	}

	if action == pamDone || action == pamDie {
		at.next = w.leave(at.next, rule.depth)
	}
	return at
}

func (w *pamWalk) jump(
	at pamPoint, depth int, count string,
) pamPoint {
	left, err := strconv.Atoi(count)
	for left > 0 && at.next < len(w.stack) &&
		w.stack[at.next].depth == depth {
		at.next = w.leave(at.next+1, depth+1)
		left--
	}
	if err != nil || left > 0 {
		at.verdict = pamRefused
	}
	return at
}

func (w *pamWalk) leave(next, depth int) int {
	for next < len(w.stack) && w.stack[next].depth >= depth {
		next++
	}
	return next
}

func authStack(root *Root, path string) []pamRule {
	expansion := pamExpansion{
		root:  root,
		files: map[string][]pamRule{},
		left:  pamMaxRules,
	}
	expansion.add(path, "", 0)
	if expansion.left < 0 {
		root.skip(path, errPAMRules)
	}
	return expansion.stack
}

func (e *pamExpansion) authRules(path string) []pamRule {
	if rules, read := e.files[path]; read {
		return rules
	}

	var rules []pamRule
	for _, line := range pamRules(e.root.ReadLines(path)) {
		rule := parsePAMRule(line)
		if rule.kind == pamAuth {
			rule.file, rule.line = path, line
			rules = append(rules, rule)
		}
	}
	e.files[path] = rules
	return rules
}

func (e *pamExpansion) add(path, via string, depth int) {
	for _, rule := range e.authRules(path) {
		e.left--
		if e.left < 0 {
			return
		}
		rule.line = cmp.Or(via, rule.line)
		rule.depth = depth

		nested := depth
		if rule.control == pamSubstack {
			marker := rule
			marker.actions = pamActions("default=ignore")
			e.stack = append(e.stack, marker)
			nested++
		}
		included := e.find(rule)
		if included == "" {
			e.stack = append(e.stack, rule)
			continue
		}
		e.add(included, rule.line, nested)
	}
}

func (e *pamExpansion) find(rule pamRule) string {
	if rule.control != pamInclude && rule.control != pamSubstack {
		return ""
	}
	for _, dir := range pamDirs {
		path := rule.module
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, path)
		}
		if _, ok := e.root.regularFile(path); ok {
			return path
		}
	}
	return ""
}

func pamRules(lines []string) []string {
	var parts []string
	for _, line := range lines {
		part, _, _ := strings.Cut(line, "#")
		if part = strings.TrimSpace(part); part != "" {
			parts = append(parts, part)
		}
	}
	return joinEntries(parts, startsPAMRule)
}

func startsPAMRule(line string) bool {
	return slices.Contains(pamRuleTypes, parsePAMRule(line).kind)
}

func parsePAMRule(line string) pamRule {
	fields := make([]string, pamFieldCount)
	for i, field := range pamField.FindAllString(
		line, pamFieldCount,
	) {
		inner, bracketed := strings.CutPrefix(field, "[")
		if bracketed {
			field = strings.TrimSuffix(inner, "]")
		}
		fields[i] = field
	}

	kind := strings.ToLower(strings.TrimPrefix(fields[0], "-"))
	if kind == pamAtInclude {
		return pamRule{
			kind: pamAuth, control: pamInclude, module: fields[1],
		}
	}

	rule := pamRule{kind: kind, control: fields[1], module: fields[2]}
	keyword := strings.ToLower(rule.control)
	if keyword == pamInclude || keyword == pamSubstack {
		rule.control = keyword
		return rule
	}
	rule.module = filepath.Base(rule.module)
	rule.actions = pamActions(
		cmp.Or(pamKeywords[keyword], rule.control),
	)
	return rule
}

func pamActions(control string) map[string]string {
	actions := map[string]string{}
	for _, pair := range pamAction.FindAllStringSubmatch(control, -1) {
		result, action := pair[1], pair[2]
		if _, set := actions[result]; !set || result != pamDefault {
			actions[result] = action
		}
	}
	return actions
}

func (r pamRule) results() []string {
	switch {
	case r.module == pamPermit:
		return []string{pamSuccess}
	case slices.Contains(pamSilentModules, r.module):
		return []string{pamIgnore}
	case slices.Contains(pamConditionModules, r.module):
		return []string{pamSuccess, pamIgnore, pamFailure}
	default:
		return []string{pamFailure}
	}
}
