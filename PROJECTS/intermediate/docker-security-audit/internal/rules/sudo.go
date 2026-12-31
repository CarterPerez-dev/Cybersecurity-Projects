/*
©AngelaMos | 2026
sudo.go

Detection of shell commands that run sudo

Most lines with the word only name it: they install the package, add a user
to the group, or write to /etc/sudoers. It counts as the first word of a
command, wherever shell.go finds one. That includes what another program
starts, as in xargs sudo make, and every script in the script. A heredoc that
no shell reads is data or a file, and the build does not run what is in there.

Key exports:
  UsesSudo - true if a shell script runs sudo

Connects to:
  shell.go - finds the commands of a script
  analyzer/dockerfile.go - passes the Script of every RUN instruction
*/

package rules

import "path"

func UsesSudo(script string) bool {
	return anyCommand(script, func(words []string, _ bool) bool {
		return path.Base(words[0]) == "sudo"
	})
}
