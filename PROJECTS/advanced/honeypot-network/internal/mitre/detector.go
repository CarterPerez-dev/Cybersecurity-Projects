/*
©AngelaMos | 2026
detector.go

Rule engine for detecting MITRE ATT&CK techniques from honeypot events

Evaluates each event against single-event pattern rules and multi-event
sliding window rules. Single-event rules match on event types and on
the programs in a shell command. Multi-event rules track per-IP state
to detect brute force attacks and service scanning across configurable
time windows. A scan is reported once per window, by the event that
reached the service which completed it.

Most addresses connect once and never return, so the state of those that
have been silent for longer than every window is dropped. The events
themselves trigger that, at most once per window.
*/

package mitre

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/CarterPerez-dev/hive/pkg/types"
)

const (
	activeScanning         = "T1595"
	publicFacingExploit    = "T1190"
	externalRemoteServices = "T1133"
	validAccounts          = "T1078"
	unixShell              = "T1059.004"
	cronJob                = "T1053.003"
	bruteForce             = "T1110"
	systemInformation      = "T1082"
	fileDiscovery          = "T1083"
	serviceDiscovery       = "T1046"
	networkConfiguration   = "T1016"
	processDiscovery       = "T1057"
	remoteServiceSSH       = "T1021.004"
	toolTransfer           = "T1105"
	resourceHijacking      = "T1496"
)

const (
	bruteForceThreshold = 5
	bruteForceWindow    = 5 * time.Minute
	scanThreshold       = 3
	scanWindow          = 60 * time.Second
	stateLifetime       = max(bruteForceWindow, scanWindow)
)

type ipState struct {
	authHits []time.Time
	services map[types.ServiceType]time.Time
	lastScan time.Time
	lastSeen time.Time
}

type Detector struct {
	index     *Index
	mu        sync.Mutex
	state     map[string]*ipState
	lastSweep time.Time
}

func NewDetector() *Detector {
	return &Detector{
		index: NewIndex(),
		state: make(map[string]*ipState),
	}
}

func (d *Detector) Index() *Index {
	return d.index
}

func (d *Detector) Detect(
	ev *types.Event,
) []*types.MITREDetection {
	ids := dedupStrings(append(
		d.detectSingleEvent(ev),
		d.detectMultiEvent(ev)...,
	))

	detectedAt := ev.Timestamp
	if detectedAt.IsZero() {
		detectedAt = time.Now().UTC()
	}

	detections := make([]*types.MITREDetection, 0, len(ids))
	for _, id := range ids {
		tactic := ""
		if t := d.index.Get(id); t != nil {
			tactic = t.Tactic
		}
		detections = append(detections, &types.MITREDetection{
			SessionID:   ev.SessionID,
			TechniqueID: id,
			Tactic:      tactic,
			Confidence:  100,
			SourceIP:    ev.SourceIP,
			ServiceType: ev.ServiceType,
			Evidence:    ev.EventType.String(),
			DetectedAt:  detectedAt,
		})
	}
	return detections
}

func (d *Detector) detectSingleEvent(
	ev *types.Event,
) []string {
	var matches []string

	switch ev.EventType {
	case types.EventLoginSuccess:
		matches = append(matches, validAccounts)
		if ev.ServiceType == types.ServiceSSH {
			matches = append(matches, remoteServiceSSH)
		}

	case types.EventCommand:
		if ev.ServiceType == types.ServiceSSH {
			matches = classifyCommand(extractCommand(ev.ServiceData))
		}

	case types.EventExploit:
		matches = append(matches, publicFacingExploit)

	case types.EventScan:
		matches = append(matches, activeScanning)

	case types.EventFileUpload:
		matches = append(matches, toolTransfer)

	case types.EventConnect:
		if ev.ServiceType == types.ServiceSSH {
			matches = append(matches, externalRemoteServices)
		}

	default:
	}

	return matches
}

func (d *Detector) detectMultiEvent(
	ev *types.Event,
) []string {
	d.mu.Lock()
	defer d.mu.Unlock()

	var matches []string
	ip := ev.SourceIP
	now := ev.Timestamp

	d.forgetIdle(now)
	s, exists := d.state[ip]
	if !exists {
		s = &ipState{
			services: make(map[types.ServiceType]time.Time),
		}
		d.state[ip] = s
	}
	s.lastSeen = now

	if ev.EventType == types.EventLoginSuccess ||
		ev.EventType == types.EventLoginFailed {
		s.authHits = append(s.authHits, now)
		s.authHits = pruneWindow(
			s.authHits, now, bruteForceWindow,
		)
		if surplus := len(s.authHits) - bruteForceThreshold; surplus >= 0 {
			s.authHits = s.authHits[surplus:]
			matches = append(matches, bruteForce)
		}
	}

	opened := ev.EventType.OpensSession()
	if opened {
		s.services[ev.ServiceType] = now
	}

	for svc, ts := range s.services {
		if now.Sub(ts) > scanWindow {
			delete(s.services, svc)
		}
	}
	if opened && len(s.services) >= scanThreshold &&
		now.Sub(s.lastScan) > scanWindow {
		s.lastScan = now
		matches = append(matches, serviceDiscovery)
	}

	return matches
}

func (d *Detector) forgetIdle(now time.Time) {
	if now.Sub(d.lastSweep) <= stateLifetime {
		return
	}

	d.lastSweep = now
	for ip, s := range d.state {
		if now.Sub(s.lastSeen) > stateLifetime {
			delete(d.state, ip)
		}
	}
}

func extractCommand(
	data json.RawMessage,
) string {
	var parsed struct {
		Command string `json:"command"`
	}
	_ = json.Unmarshal(data, &parsed)
	return parsed.Command
}

func pruneWindow(
	times []time.Time, now time.Time, window time.Duration,
) []time.Time {
	cutoff := now.Add(-window)
	var pruned []time.Time
	for _, t := range times {
		if t.After(cutoff) {
			pruned = append(pruned, t)
		}
	}
	return pruned
}

func dedupStrings(input []string) []string {
	seen := make(map[string]bool, len(input))
	var result []string
	for _, s := range input {
		if !seen[s] {
			seen[s] = true
			result = append(result, s)
		}
	}
	return result
}
