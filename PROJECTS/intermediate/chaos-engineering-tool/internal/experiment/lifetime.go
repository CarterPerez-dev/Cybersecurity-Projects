/*
©AngelaMos | 2026
lifetime.go

Judges dns.ttl_zero and dns.ttl_long by how often the target asked for the name

The address stays right in both, so the probes have nothing to show, and khaos
compares the number of lookups with the lifetime that it served. The number of
probes would be the wrong measure, because a target that caches its own
decisions needs the name less often than khaos asks it. Twice as many lookups
as the lifetime needs still pass as a cache, because some caches count in whole
seconds, and that can cut a short lifetime almost in half.

Connects to:
  dnstier.go - sets Lifetime, and has khaos serve 2 seconds before the fault
  verdict.go - calls cacheNotObserved() and lifetimeReading()
*/

package experiment

import "time"

const (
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

func mostLookups(window, lifetime time.Duration) int64 {
	return lookupGrace * (int64(window/lifetime) + 1)
}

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
