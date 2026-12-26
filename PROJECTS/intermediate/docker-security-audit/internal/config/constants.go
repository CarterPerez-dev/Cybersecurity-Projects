/*
©AngelaMos | 2026
constants.go

Scanner configuration constants for concurrency, timeouts, limits, exit
codes, and scan targets

ExitFindings is reserved for findings that reach the fail-on threshold.
Every other error exits with ExitIncomplete, so a pipeline can tell a
scan that found problems from one that did not look everywhere.
*/

package config

import "time"

const (
	ExitFindings   = 1
	ExitIncomplete = 2
)

const (
	TargetAll        = "all"
	TargetContainers = "containers"
	TargetDaemon     = "daemon"
	TargetImages     = "images"
)

const (
	MaxWorkers         = 50
	DefaultWorkerCount = 20

	DefaultTimeout    = 30 * time.Second
	InspectTimeout    = 10 * time.Second
	ConnectionTimeout = 5 * time.Second

	MaxTotalFindings = 10000

	SARIFMaxResults = 25000

	MinEntropyForSecret = 4.5
	MinSecretLength     = 16
)
