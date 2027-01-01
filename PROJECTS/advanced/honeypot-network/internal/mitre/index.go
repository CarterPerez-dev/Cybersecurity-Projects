/*
©AngelaMos | 2026
index.go

Embedded MITRE ATT&CK technique catalog for honeypot detections

Maps technique IDs to their names and tactics. The dashboard draws one
heatmap cell per entry, and an empty cell reads as "did not happen", so
the catalog holds exactly the techniques the detector can report.
*/

package mitre

import "slices"

const (
	tacticReconnaissance    = "reconnaissance"
	tacticInitialAccess     = "initial-access"
	tacticExecution         = "execution"
	tacticCredentialAccess  = "credential-access"
	tacticDiscovery         = "discovery"
	tacticLateralMovement   = "lateral-movement"
	tacticCommandAndControl = "command-and-control"
	tacticImpact            = "impact"
)

type Technique struct {
	ID     string
	Name   string
	Tactic string
}

var catalog = []*Technique{
	{
		ID:     activeScanning,
		Name:   "Active Scanning",
		Tactic: tacticReconnaissance,
	},
	{
		ID:     publicFacingExploit,
		Name:   "Exploit Public-Facing Application",
		Tactic: tacticInitialAccess,
	},
	{
		ID:     externalRemoteServices,
		Name:   "External Remote Services",
		Tactic: tacticInitialAccess,
	},
	{
		ID:     validAccounts,
		Name:   "Valid Accounts",
		Tactic: tacticInitialAccess,
	},
	{
		ID:     unixShell,
		Name:   "Unix Shell",
		Tactic: tacticExecution,
	},
	{
		ID:     cronJob,
		Name:   "Cron",
		Tactic: tacticExecution,
	},
	{
		ID:     bruteForce,
		Name:   "Brute Force",
		Tactic: tacticCredentialAccess,
	},
	{
		ID:     systemInformation,
		Name:   "System Information Discovery",
		Tactic: tacticDiscovery,
	},
	{
		ID:     fileDiscovery,
		Name:   "File and Directory Discovery",
		Tactic: tacticDiscovery,
	},
	{
		ID:     serviceDiscovery,
		Name:   "Network Service Discovery",
		Tactic: tacticDiscovery,
	},
	{
		ID:     networkConfiguration,
		Name:   "System Network Configuration Discovery",
		Tactic: tacticDiscovery,
	},
	{
		ID:     processDiscovery,
		Name:   "Process Discovery",
		Tactic: tacticDiscovery,
	},
	{
		ID:     remoteServiceSSH,
		Name:   "SSH",
		Tactic: tacticLateralMovement,
	},
	{
		ID:     toolTransfer,
		Name:   "Ingress Tool Transfer",
		Tactic: tacticCommandAndControl,
	},
	{
		ID:     resourceHijacking,
		Name:   "Resource Hijacking",
		Tactic: tacticImpact,
	},
}

type Index struct {
	techniques map[string]*Technique
}

func NewIndex() *Index {
	idx := &Index{
		techniques: make(map[string]*Technique, len(catalog)),
	}
	for _, t := range catalog {
		idx.techniques[t.ID] = t
	}
	return idx
}

func (i *Index) Get(id string) *Technique {
	return i.techniques[id]
}

func (i *Index) All() []*Technique {
	return slices.Clone(catalog)
}

func (i *Index) Tactics() []string {
	var tactics []string
	for _, t := range catalog {
		if !slices.Contains(tactics, t.Tactic) {
			tactics = append(tactics, t.Tactic)
		}
	}
	return tactics
}

func (i *Index) ByTactic(
	tactic string,
) []*Technique {
	var result []*Technique
	for _, t := range catalog {
		if t.Tactic == tactic {
			result = append(result, t)
		}
	}
	return result
}
