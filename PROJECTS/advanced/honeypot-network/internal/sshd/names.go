/*
©AngelaMos | 2026
names.go

Names, modes, and time formats the emulated shell and filesystem share

hostname is a command, a file in /etc, and a field of the command events, so
there are three constants with that value. The time formats are the ones of
date, of ls -l, and of the last login in the greeting.

Connects to:
  commands.go - runs the commands and prints the date
  filesystem.go - gives the files their modes and times
  shell.go - prints the greeting
  server.go - names the host in each command event
*/

package sshd

const (
	rootHome = "/root"

	listingTime = "Jan _2 15:04"
	dateTime    = "Mon Jan _2 15:04:05 UTC 2006"
	loginTime   = "Mon Jan _2 15:04:05 2006"

	modeFileRW = "-rw-r--r--"
	modeFileRO = "-r--r--r--"

	cmdHostname = "hostname"
	cmdWget     = "wget"
	cmdCurl     = "curl"
	cmdExit     = "exit"

	fileHostname = "hostname"

	eventFieldHostname = "hostname"
)
