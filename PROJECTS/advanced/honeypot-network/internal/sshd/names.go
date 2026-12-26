/*
©AngelaMos | 2026
names.go

Names, modes, and time formats the emulated shell and filesystem share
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
