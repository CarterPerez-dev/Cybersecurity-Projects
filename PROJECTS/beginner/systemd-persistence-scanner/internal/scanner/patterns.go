/*
©AngelaMos | 2026
patterns.go

Compiled regular expressions for detecting suspicious persistence content

Centralizes all pattern matching used across scanner modules so each
scanner does not duplicate regex compilation. Patterns cover network
tool invocations, encoding/obfuscation, reverse shell signatures,
temporary directory references, and alias hijacking.

An alias that runs the command it is named after and only adds arguments
is no hijack. Stock shell configuration colors ls that way. The commands
marked in aliasStartsPrograms run what their arguments name, so for
those an added argument counts too.

For aliases a line is split into words from its beginning, because
quotes are paired from there. A quoted word is then read as a line of
its own, since eval and PROMPT_COMMAND run such text. Each word is
followed only once. Otherwise nested quotes would double the work with
every level, and any user could stall a scan with one line.
*/

package scanner

import (
	"regexp"
	"strings"

	"github.com/CarterPerez-dev/sentinel/pkg/types"
)

const (
	tempDir   = `(/tmp|/dev/shm|/var/tmp)`
	shellName = `(bash|sh|zsh|dash|ksh)\b`
	shellWord = `(?:"(?:\\.|[^"\\])*"|'[^']*'|\\.|` +
		`[^\s;|&()<>"'\\])+`
	shellSeparators = ";|&()"
	aliasCommand    = "alias"

	optionWithWord = `-(\w*[CDRTUaghprtu]|` +
		`-(argv0|chdir|chroot|close-from|command-timeout|group|` +
		`host|other-user|prompt|role|type|unset|user))` +
		`\s+` + shellWord + `\s+`
)

var NetworkToolPattern = regexp.MustCompile(
	`\b(curl|wget|nc|ncat|nmap|socat)\b`,
)

var DownloadExecPattern = regexp.MustCompile(
	`(curl|wget)\s.*\|&?\s*` +
		`((\S*/)?(sudo|env|nohup)\s+|` +
		`-\S+\s+|` + optionWithWord + `|` +
		`\w+=(` + shellWord + `)?\s+)*` +
		`["'\\]?(\S*/)?` + shellName +
		`|` +
		`\b(source|` + shellName + `)\s+` +
		`(-\w*[oO]\s+\w+\s+|-\S+\s+)*["']?` +
		`[<$]\(\s*(curl|wget)\b` +
		`|` +
		`curl\s.*(-\w*o|--output)[\s=]*["']?` + tempDir + `/` +
		`|` +
		`wget\s.*(-\w*O|--output-document)[\s=]*["']?` + tempDir + `/`,
)

var EncodingPattern = regexp.MustCompile(
	`\b(base64\s+-d|base64\s+--decode|xxd\s+-r|openssl\s+enc)\b` +
		`|` +
		`\becho\s+[A-Za-z0-9+/=]{20,}\s*\|`,
)

var ReverseShellPattern = regexp.MustCompile(
	`/dev/(tcp|udp)/` +
		`|` +
		`\bmkfifo\b.*\bnc\b` +
		`|` +
		`\bsocat\b.*\b(?i:exec|system|shell):` +
		`|` +
		`python[23]?\s+-c\s+.*socket` +
		`|` +
		`perl\s+(-\S+\s+)*-e\s+.*(?i:socket)` +
		`|` +
		`ruby\s+-rsocket`,
)

var TempDirPattern = regexp.MustCompile(tempDir + `/`)

var ScriptLangPattern = regexp.MustCompile(
	`\b(python[23]?|perl|ruby)\s+-[ce]\b`,
)

var AliasHijackPattern = matchFunc(hijacksAlias)

var LDPreloadPattern = regexp.MustCompile(
	`\bLD_(PRELOAD|AUDIT)\s*=`,
)

var LDLibraryPathPattern = regexp.MustCompile(
	`\bLD_LIBRARY_PATH\s*=`,
)

var LDLibraryTempPattern = regexp.MustCompile(
	`\bLD_LIBRARY_PATH\s*=\s*["']?(\S*:)?` + tempDir + `\b`,
)

var PathManipPattern = regexp.MustCompile(
	`\bPATH\s*=\s*["']?` + tempDir,
)

var NohupPattern = regexp.MustCompile(
	`\bnohup\b.*&` +
		`|` +
		`&\s*disown`,
)

var EvalExecPattern = regexp.MustCompile(
	`\b(eval|exec)\s+["']?\$\(.*(curl|wget|nc|base64)`,
)

var SuidPattern = regexp.MustCompile(
	`chmod\s+(-\S+\s+)*[ugoa,rwxXt+=-]*[+=][rwxXt]*s` +
		`|` +
		`chmod\s+(-\S+\s+)*[+=]?0*[2-7][0-7]{3}\b`,
)

var AccountCreatePattern = regexp.MustCompile(
	`\b(useradd|adduser|usermod)\b`,
)

var ImmutablePattern = regexp.MustCompile(
	`\bchattr\s+[+-]i\b`,
)

var PersistenceInstallPattern = regexp.MustCompile(
	`\bsystemctl\s+(enable|daemon-reload)\b` +
		`|` +
		`\bcrontab\s+-[le]\b`,
)

var EncryptedC2Pattern = regexp.MustCompile(
	`\bopenssl\s+s_client\b`,
)

var (
	shellTokens = regexp.MustCompile(shellWord + `|[;|&()]`)
	shellQuotes = regexp.MustCompile(
		`\$?"(?:\\.|[^"\\])*"|\$?'[^']*'|\\.`,
	)
	quoteEscapes   = strings.NewReplacer(`\"`, `"`, `\\`, `\`)
	shellVariable  = regexp.MustCompile(`^[^"'\\=]+=`)
	shellOperators = regexp.MustCompile("[;|&()<>`]")
)

var aliasStartsPrograms = map[string]bool{
	"cat":    false,
	"id":     false,
	"ls":     false,
	"passwd": false,
	"ssh":    true,
	"su":     true,
	"sudo":   true,
	"whoami": false,
}

type LineMatcher interface {
	MatchString(line string) bool
}

type matchFunc func(line string) bool

func (match matchFunc) MatchString(line string) bool {
	return match(line)
}

type PatternMatch struct {
	Pattern  LineMatcher
	Severity types.Severity
	Label    string
}

var SuspiciousPatterns = []PatternMatch{
	{ReverseShellPattern, types.SeverityCritical, "reverse shell pattern"},
	{DownloadExecPattern, types.SeverityHigh, "download-and-execute chain"},
	{EncodingPattern, types.SeverityHigh, "encoded/obfuscated payload"},
	{NetworkToolPattern, types.SeverityMedium, "network tool invocation"},
	{ScriptLangPattern, types.SeverityMedium, "inline script execution"},
	{TempDirPattern, types.SeverityMedium, "temporary directory reference"},
	{AliasHijackPattern, types.SeverityHigh, "alias hijacking"},
	{LDPreloadPattern, types.SeverityCritical, "LD_PRELOAD manipulation"},
	{LDLibraryTempPattern, types.SeverityHigh, "LD_LIBRARY_PATH in temp dir"},
	{LDLibraryPathPattern, types.SeverityMedium, "LD_LIBRARY_PATH override"},
	{PathManipPattern, types.SeverityHigh, "PATH manipulation to temp dir"},
	{NohupPattern, types.SeverityMedium, "background process launch"},
	{EvalExecPattern, types.SeverityHigh, "dynamic eval/exec"},
	{SuidPattern, types.SeverityCritical, "SUID bit manipulation"},
	{AccountCreatePattern, types.SeverityHigh, "account creation/modification"},
	{ImmutablePattern, types.SeverityHigh, "file attribute manipulation"},
	{
		PersistenceInstallPattern,
		types.SeverityMedium,
		"persistence self-installation",
	},
	{EncryptedC2Pattern, types.SeverityHigh, "encrypted C2 channel"},
}

func MatchLine(
	line string,
) (matched bool, sev types.Severity, label string) {
	best := types.SeverityInfo
	for _, p := range SuspiciousPatterns {
		if p.Pattern.MatchString(line) {
			if !matched || p.Severity > best {
				best = p.Severity
				label = p.Label
			}
			matched = true
		}
	}
	return matched, best, label
}

func hijacksAlias(line string) bool {
	if !strings.Contains(line, aliasCommand) {
		return false
	}

	defining := false
	for _, token := range shellTokens.FindAllString(line, -1) {
		word := unquote(token)
		variable := shellVariable.FindString(token)
		switch {
		case strings.Contains(shellSeparators, token):
			defining = false
		case word == aliasCommand:
			defining = true
		case defining && redefinesCommand(word):
			return true
		case word != token && hijacksAlias(word[len(variable):]):
			return true
		}
	}
	return false
}

func unquote(token string) string {
	return shellQuotes.ReplaceAllStringFunc(
		token, func(quote string) string {
			quote = strings.TrimPrefix(quote, "$")
			switch quote[0] {
			case '"':
				return quoteEscapes.Replace(quote[1 : len(quote)-1])
			case '\'':
				return quote[1 : len(quote)-1]
			default:
				return quote[1:]
			}
		},
	)
}

func redefinesCommand(definition string) bool {
	name, value, defined := strings.Cut(definition, "=")
	startsPrograms, watched := aliasStartsPrograms[name]
	if !defined || !watched {
		return false
	}

	program, arguments, _ := strings.Cut(
		strings.TrimPrefix(strings.TrimSpace(value), "command "), " ",
	)
	return strings.TrimPrefix(program, `\`) != name ||
		(startsPrograms && arguments != "") ||
		shellOperators.MatchString(arguments)
}
