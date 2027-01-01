// ©AngelaMos | 2026
// lifetime.go

package experiment

import "time"

const (
	// Some caches count lifetimes in whole seconds, which can cut a short one
	// nearly in half.
	lookupGrace = 2

	reasonNoCache = "the target keeps no answer: in the %s before the fault it asked %s for the name %d time(s), and khaos allowed it to keep one for %s. There is no cache whose lifetime could be honoured or ignored, so this is not a defect and khaos makes no claim here. khaos counted that rather than assume it from the target's language; Go's resolver, for one, has no answer cache and ignores the TTL"

	reasonZeroHonoured = "khaos allowed an answer to be kept for no time at all, and the target asked for the name %d time(s) in %s, against %d in the %s when it could keep one for %s: it does honour that, and every one of these lookups is load that a zero TTL puts on its resolver"

	reasonZeroIgnored = "khaos allowed an answer to be kept for no time at all, and the target asked for the name %d time(s) in %s, against %d in the %s when it could keep one for %s. A cache that still went by the old lifetime would ask as often, so the target either keeps an answer for a time of its own or does not need the name more often"

	reasonLongHonoured = "the target asked for the name once, was given an answer that is good for %s, and did not ask again before this window of %s ended. As far as this run can see it keeps an answer for as long as it is allowed to, so it would go on using an address the dependency had moved away from. khaos cannot take that answer back; restart the target to clear it"

	reasonLongIgnored = "the target asked for the name %d time(s) in %s although the first of those answers was good for %s, so it does not keep one that long, unless that many requests needed it at the same moment"
)

type Lifetime struct {
	Before time.Duration `json:"before"`
	During time.Duration `json:"during"`
}

// mostLookups is how often a cache that keeps to a lifetime has to ask within a
// window, however often the name is needed.
func mostLookups(window, lifetime time.Duration) int64 {
	return lookupGrace * (int64(window/lifetime) + 1)
}

// cacheNotObserved reports that the target holds no cached answer, for an
// experiment whose subject is how long a cached answer is honoured.
//
// Measured against the LIFETIME khaos served, not against how many requests
// khaos made. A target's DNS lookups do not scale with khaos's traffic: one
// that caches its own decisions calls its dependency less often than khaos
// probes it, so any denominator built from khaos's request count measures the
// wrong cache.
func cacheNotObserved(observation Observation) (string, bool) {
	served := observation.Lifetime
	if served == nil || observation.Consulted <= mostLookups(
		observation.BaselineFor, served.Before,
	) {
		return "", false
	}

	return sprintf(
		reasonNoCache,
		observation.BaselineFor.Round(time.Second),
		observation.ConsultedWhat,
		observation.Consulted,
		served.Before,
	), true
}

// The served address stays right throughout, so nothing in the probe streams can
// show what these experiments measure.
func lifetimeReading(observation Observation) string {
	served, window := observation.Lifetime,
		observation.FaultFor.Round(time.Second)
	if served == nil {
		return ""
	}

	if served.During == 0 {
		reason := reasonZeroIgnored
		if observation.Delivered > mostLookups(
			observation.FaultFor, served.Before,
		) {
			reason = reasonZeroHonoured
		}

		return sprintf(
			reason,
			observation.Delivered, window,
			observation.Consulted, observation.BaselineFor.Round(time.Second),
			served.Before,
		)
	}

	if observation.Delivered == 1 {
		return sprintf(reasonLongHonoured, served.During, window)
	}

	return sprintf(
		reasonLongIgnored, observation.Delivered, window, served.During,
	)
}
