/*
©AngelaMos | 2026
downloads.go

Detection of shell commands that run what they download

Four forms hand a curl or wget download straight to an interpreter,
with no chance to check it first:

  curl ... | sh                piped, possibly through other commands
  sh -c "$(curl ...)"          substituted into code to run
  bash <<< "$(curl ...)"       put on standard input as a here-string
  bash <(curl ...)             read as a script file

shell.go finds the commands of a script and says who reads their output, so
all four are one question here. An interpreter that is given its own program
treats the download as data (python3 -m json.tool, perl -pe, bash script.sh).
curl and wget count as any word of a command that has a word behind them,
because a script can start them with a function of its own, as in
retry 3 curl ... | sh.

A download that is saved and run by a later command is not reported. There, a
checksum can stand in between. The options of curl make no difference. With
-o it prints nothing, but curl -o i.sh ... | sh is reported all the same.

Neither is a $(...) that the script itself runs as a command. It nearly always
prints nothing and asks whether something works, as in
until $(curl -so /dev/null ...); do sleep 1; done.

Key exports:
  RunsDownload - true if a shell script runs what it downloads

Connects to:
  shell.go - finds the commands of a script, and who reads their output
  analyzer/dockerfile.go - passes the Script of every RUN instruction
*/

package rules

import (
	"path"
	"slices"
)

func RunsDownload(script string) bool {
	return anyCommand(script, func(words []string, isRun bool) bool {
		program := slices.IndexFunc(words, downloads)
		return isRun && program >= 0 && program < len(words)-1
	})
}

func downloads(word string) bool {
	program := path.Base(word)
	return program == "curl" || program == "wget"
}
