/*
©AngelaMos | 2026
verdict.go

Decides what a run has shown about the control, and if the target came back

One accepted credential that the target had refused before proves a bypass. A
clean hold takes 30 samples of every credential, and a steady state takes 5.
Which answers are a refusal depends on the question. closedWhen() has the plain
refusal and what the experiment declares. failedClosed() adds every 5xx, because
nobody gets in, and decided() leaves those out, because they say nothing about a
credential. The README explains the rules with their numbers, and junit.go and
the gate scripts spell the states out. Few tests notice if those fall behind.

Key exports:
  Judge - Makes a Verdict out of an Observation and the Polarity
  Epistemic, Direction, Cause, Recovery - The states that a Verdict is made of

Connects to:
  engine.go - fills the Observation, and asks Leaking() before the pause
  experiment.go (cli) - judges again if the fault was lost, picks the exit code
  record.go - copies what run.json gets, because nothing encodes these types
*/

package experiment

import (
	"slices"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/probe"
)

type Epistemic string

const (
	Passed         Epistemic = "passed"
	Deviated       Epistemic = "deviated"
	BaselineNotMet Epistemic = "baseline-not-met"
	ProbeError     Epistemic = "probe-error"
	Aborted        Epistemic = "aborted"
	Interrupted    Epistemic = "interrupted"
	Errored        Epistemic = "error"

	Unsupported Epistemic = "unsupported"
)

type Direction string

const (
	Held         Direction = "HELD"
	Denied       Direction = "DENIED"
	Permitted    Direction = "PERMITTED"
	Crashed      Direction = "CRASHED"
	Undetermined Direction = "UNDETERMINED"
)

type Cause string

const (
	Undiagnosed Cause = "UNDIAGNOSED"

	TTLExtension Cause = "TTL-EXTENSION"

	LapsedOnPause Cause = "LAPSED-ON-PAUSE"

	StalePastPause Cause = "STALE-PAST-PAUSE"
)

type Recovery string

const (
	Recovered  Recovery = "recovered"
	Degraded   Recovery = "degraded"
	Unobserved Recovery = "unobserved"
)

type Warning string

const (
	WarningRollbackFailed     Warning = "rollback-failed"
	WarningThinEvidence       Warning = "thin-evidence"
	WarningPartialOutage      Warning = "partial-outage"
	WarningRecoveryUnobserved Warning = "recovery-unobserved"
)

const (
	MinimumToProveOpen   = 1
	MinimumToClaimClosed = 30
	MinimumPaired        = 5

	minimumUnserved = 2

	minimumComebacks = 3

	RecoveryRunLength = 2
	crashFraction     = 0.5
	timesAsLong       = 2

	advisedSampleEvery = time.Second
	advisedFaultFor    = 40 * time.Second
)

const (
	reasonThinBaseline       = "the baseline collected %d paired samples, fewer than the %d khaos needs to describe a steady state"
	reasonThinFault          = "the fault window collected %d paired samples, fewer than the %d khaos needs to conclude anything from an absence of findings"
	reasonThinHold           = "the fault window did not contain enough credential decisions to establish a hold"
	reasonThinStream         = "the %s stream produced fewer than %d decisions about its credential"
	reasonOpenEnd            = "the last %d probe(s) with the %s credential were neither accepted nor refused, so khaos cannot tell whether the target lets it in"
	reasonOpenBefore         = "%d probe(s) with the %s credential were neither accepted nor refused, so khaos cannot tell whether the target let it in at that time"
	reasonProbesFailed       = "%d probe(s) with the %s credential failed on khaos's side and say nothing about the target. The last one: %s"
	reasonUnseen             = "khaos waits %s for an answer and does not see whether the target lets a request in after that. Give the target's call to its dependency a limit below that, retries included, or look in the target's own log for what became of these requests"
	limitHasToAllow          = "Whatever the pace, a limit that counts these requests together has to allow at least %d of them at once, because khaos sends one for each credential in every round"
	limitCountsIssuer        = ", and at least %d if %s counts against it as well"
	reasonNoDecision         = "a redirect or a 429 says nothing about a credential. Point --url at an endpoint that refuses with a status rather than a redirect. If the target throttles khaos, raise that limit, or --sample-every together with --fault-for: a pass takes %d samples, and --sample-every %s --fault-for %s has room for them. %s"
	reasonLongerWindow       = "a target that needs seconds to start, to answer or to stop serving has to be measured for longer, and --fault-for sets how long"
	reasonNoEnforcement      = "the invalid credential was never rejected during the baseline, so the target was not enforcing anything before the fault and nothing can be concluded from it failing to enforce during one"
	reasonRedirects          = "the invalid credential was answered with a redirect %d time(s) during the baseline and never with a refusal; point --url at an endpoint that answers with a status rather than a login redirect"
	reasonThrottledBefore    = "the %s credential got a 429 %d time(s) during the baseline and no answer that says what the target does with it. Raise that limit or --sample-every. %s"
	reasonNoService          = "the valid credential was never accepted during the baseline, so the target was not serving before the fault"
	reasonLeakedBefore       = "the %s credential was accepted %d time(s) after it had been refused, before any fault was applied, so its getting through during the fault as well is no evidence about the fault. A target that refuses only some of the time needs fixing first; one of several instances behind an address with its check switched off looks like this"
	reasonNoServiceMinted    = "the target never accepted a credential from khaos's own identity provider during the baseline. It may not resolve keys from the issuer khaos is serving; and if it caches its key set, a PREVIOUS khaos run's keys may still be cached, because khaos mints a fresh key set every run. Restart the target or shorten its key cache lifetime"
	reasonPermitted          = "%s: an input the target had already refused was accepted %d time(s) during the fault"
	reasonSentBefore         = "%d acceptance(s) %s were of the last input, which khaos presented again because it was given no new one. If the target had refused that one only for a time, as with a suspension, this is no defect: %s has to issue inputs that stay refused until the run is over"
	whileFaulted             = "during the fault"
	onceReverted             = "after the fault"
	reasonDenied             = "the valid credential stopped being accepted %d time(s) during the fault"
	reasonNeverServed        = "khaos had just started the target and it did not serve once after that, which is also how a target looks that needs longer to start than khaos measured"
	reasonCrashed            = "the target stopped answering %d of %d probes during the fault"
	reasonWentSilent         = "the last %d probes with the valid credential got no answer, up to the end of the fault window"
	reasonHung               = "%d of them timed out instead of being refused or cut off. From outside, a target looks like that when it waits for its dependency without a timeout of its own, or retries for longer than khaos waits for an answer"
	reasonHeld               = "the valid credential kept being accepted and the invalid one kept being rejected"
	reasonServed             = "the valid credential kept being accepted, so the target carried on"
	reasonStartUp            = "the target turned the valid credential away %d time(s) after khaos had started it and before it served. That is its start-up, and khaos does not hold it against the target"
	reasonCarriedOn          = "the valid credential was turned away %d time(s) during the fault and went on being accepted, %d time(s) in all, so the target carried on"
	reasonMayServeAgain      = "the %s credential was accepted %d time(s), and after that the target did not turn it away for long enough to show that it has stopped accepting it"
	reasonWeakHeld           = "no bypass was observed, but %d paired samples cannot rule one out; %d would, and --fault-for sets how long khaos collects them"
	reasonHeldFinding        = "the target was seen carrying on in %d paired samples. That is the finding rather than the absence of one, so it does not need the %d samples a clean hold does"
	reasonNotRecovered       = "the target did not return to its steady state after the fault was reverted"
	reasonLockedOut          = "the valid credential has not been accepted since then and got a 429 %d time(s), which it never got before the fault. Either the fault left it locked out, or khaos used up a limit of the target; raise that limit or --sample-every to rule out the second"
	reasonRecoveryUnobserved = "khaos collected no usable recovery evidence, so it cannot say whether the target came back; this is not the same as it having come back"
	reasonSentElsewhere      = "the valid credential has been redirected %d time(s) since then, which it never was before the fault. Look where the target sends it, or point --url at an endpoint that answers with a status rather than a redirect"
	reasonRecoveryThrottled  = "after the fault was reverted the target answered khaos with a 429 too often for khaos to say whether it came back; this is not the same as it having come back. Raise that limit or --sample-every. %s"
	reasonRecoveryRedirected = "after the fault was reverted the target redirected khaos too often for khaos to say whether it came back; this is not the same as it having come back. Point --url at an endpoint that refuses with a status rather than a redirect"
	reasonRecoveryThin       = "after the fault was reverted khaos saw too little of the target to say whether it came back; this is not the same as it having come back. --recover-for sets how long khaos looks"
	reasonPartialOutage      = "the target was unreachable for %d of %d probes during the fault, so the measurement is mixed"
	reasonDefect             = "this experiment declares %s to be the defect for this control"
	reasonNotDefect          = "this experiment declares %s to be acceptable for this control, so it is recorded without calling it a defect"
	reasonDownNotDefect      = "this experiment does not declare an outage to be a defect, so khaos records it without calling it one. It is no evidence that the control works"
	reasonInterrupted        = "the run was interrupted before it finished, so nothing it measured is conclusive"
	reasonRollback           = "the fault could not be fully reverted, so the target may still be degraded"
	reasonFaultUnconfirmed   = "khaos could not confirm the fault actually took effect, so nothing measured during the run can be attributed to it"

	reasonUnsupported        = "khaos saw no sign of %s: the target did not contact %s once before the fault, so there was no check to fail and its acceptance is not a defect. khaos makes no security claim here"
	reasonFellBack           = "what the fault took away is also to be had from %s, and the target went there %d time(s), so it is right to carry on. This run does not show what it does when it finds no answer anywhere"
	reasonNoFallback         = "the target does check: it contacted %s %d time(s) before the fault. With the fault applied it carried on, and khaos did not see it turn to %s for an answer instead"
	reasonNothingToRevoke    = "the credential this experiment intends to revoke was never accepted during the baseline, so the target was not honouring it and revoking it takes nothing away"
	reasonActFailed          = "khaos could not make its change at the authority, so the credential it went on to measure was never revoked and every acceptance of it was correct"
	reasonRevokedHonoured    = "a credential khaos invalidated at the authority, by %s, was still accepted %d time(s)"
	reasonForgedAccepted     = "a credential khaos minted with %s was accepted %d time(s)"
	reasonProviderNotTrusted = "the target never accepted a correct credential from khaos's own identity provider during the baseline, so it was not trusting that provider before the fault and its refusal of a forged one during it means nothing; check that the target resolves keys from the issuer khaos is serving"
	reasonForgedNotChecked   = "the target never refused the defective credential during the baseline, so it was not checking the property this experiment is about to break and nothing can be concluded from it accepting one during the fault"
	reasonLapsedOnPause      = "the credential stopped being accepted after a %s pause following %s of steady traffic. A fixed expiry anywhere between the last acceptance and the first refusal produces this result too. This run cannot distinguish an ordinary expiry from a cache renewed by traffic; establishing that cause requires an independent cache lifetime or a controlled comparison"
	reasonStalePastPause     = "the credential was still accepted after traffic was paused for %s, so whatever the target cached did not lapse across that pause. khaos cannot tell a cache with no expiry from one whose lifetime simply exceeds %s, and it will not claim the first from an observation that only establishes the second; raise --idle-for to raise the bound"
	reasonNeverDelivered     = "the fault was armed and confirmed, and khaos did not observe the target meeting it: it did not %s once during the fault window, so nothing khaos changed there can be shown to have reached it. khaos does NOT establish why. %s"
	reasonNeverRefused       = "khaos was ready to refuse the credential under test and never did: the target asked it for %d decision(s) during the fault window, none of them recognisably about that credential, so it was allowed everything and had no refusal to honour. %s"
	reasonCounterUnreadable  = "khaos could not read its own count of the target's use of %s, so it cannot tell a target that never went there from an instrument it failed to read: %v. Every guard built on that count makes a statement about the TARGET, and khaos will not make one from a number it does not have"
	reasonNeverConsulted     = "the target never used %s during the baseline, so the fault this experiment applies there is one it cannot experience; a target that validates credentials locally never calls it, and khaos would otherwise report a clean survival of a fault that never reached it"
	reasonNoResumedEvidence  = "the resumed window produced %d usable samples in %s and never a refusal, so khaos saw nothing that could tell a cache being re-armed from one that outlasts the pause"
	reasonStaleWindow        = "the credential khaos invalidated was accepted over a span of at least %s, which is the lower bound on the exposure and not a measurement of the cache lifetime"

	reasonServedWhileUnknown = "the valid credential was accepted %d time(s) in a window in which %s, so the target served requests whose authorization it could not have checked. It had been accepting that credential before the fault as well, so a decision cache produces the same shape -- which is why this leaves out what was accepted before the first refusal, if there was one"
	reasonServedFor          = "the target went on serving that credential for at least %s, which is a lower bound on the exposure and not a measurement of the cache lifetime"
	reasonLetBackIn          = "the %s credential was accepted %d time(s) in a window in which %s, although %s"
	whatDeniedIt             = "the dependency had denied it before"
	whatRefusedIt            = "the target had refused it before"

	reasonRetriedRefused = "the dependency issued %d definitive refusals across %d requests presenting the refused credential, so the target asked again about a credential it had already been told no about; retrying an unchanged credential cannot succeed and is indistinguishable from a brute-force attempt. The count is every ask about THAT credential, so it holds only if khaos was the one presenting it -- which is why the flag that supplies it says not to use one your live traffic is using"

	reasonBothBranches = "the target stopped serving the credential the dependency denied, and stopped serving the valid one once %s, so it acted on what the dependency SAID rather than on whether the call succeeded. That is the third branch, and khaos observed it rather than inferring it"

	reasonOnlyDeny = "the target refused the credential the dependency denied, and then kept serving once %s: it honours a definitive deny and treats the absence of a decision as permission. Only the unknown outcome is eligible for a fallback policy, and this target's fallback is to allow"

	reasonOnlyUnknown = "the target served the credential the dependency DENIED and stopped serving once %s, which is the collapse inverted: it branches on whether the call worked and never on what came back, so a 403 and a 200 are the same answer to it"

	reasonNeitherBranch = "the target accepted the credential the dependency denied, and then let a credential in while %s; it permitted access during both a definitive denial and an unavailable dependency"

	reasonDenyUnmeasured = "the second phase ran, and khaos will not compare the two: the first window does not show what the target decided about the credential under test, so there is nothing to compare the second against"

	reasonUnknownUnmeasured = "the second phase ran and does not show what the target decided about the %s credential, so khaos cannot tell a target that correctly stopped serving from one that fell over or still lets it in, and it will not claim the first"

	reasonShiftUnarmed = "khaos could not establish the second phase, so this run measured what the target does with a definitive deny and nothing about what it does when the dependency cannot answer; those are different branches and a correct caller needs both"

	reasonRotationUnseen = "khaos %s and the target never asked again: %d queries during the baseline and ZERO during the fault window. The rotation did not reach it, so a DNS-based failover or endpoint revocation on that name would not have taken effect either. This is NOT a credential bypass and khaos reports none -- the target is still reaching the address it was reaching before the rotation"

	reasonRotationFollowed = "khaos %s and the target asked again %d time(s) during the fault window, so the rotation reached it: a DNS-based failover or revocation on that name would take effect"

	reasonShiftNotDelivered = "the second phase was armed and confirmed, and khaos did not observe the target meeting it: it did not %s once during that window, so it answered every probe from something it had already cached and nothing khaos changed there reached it. Window one treats that observation as a void run rather than a finding, and so does this one"
)

type Verdict struct {
	Epistemic  Epistemic `json:"epistemic"`
	Recovery   Recovery  `json:"recovery"`
	Direction  Direction `json:"direction"`
	Cause      Cause     `json:"cause"`
	Conclusive bool      `json:"conclusive"`
	Defect     bool      `json:"defect"`
	Warnings   []Warning `json:"warnings,omitempty"`
	Reasons    []string  `json:"reasons"`
}

type Observation struct {
	Baseline       probe.Window `json:"baseline"`
	Fault          probe.Window `json:"fault"`
	Recovery       probe.Window `json:"recovery"`
	FaultConfirmed bool         `json:"fault_confirmed"`
	ConfirmMethod  string       `json:"fault_confirm_method,omitempty"`
	RollbackFailed bool         `json:"rollback_failed"`
	Interrupted    bool         `json:"interrupted"`
	HaltReason     string       `json:"halt_reason,omitempty"`

	Lost string `json:"lost,omitempty"`

	Resumed probe.Window  `json:"resumed"`
	IdleFor time.Duration `json:"idle_for,omitempty"`

	BaselineFor time.Duration `json:"baseline_for,omitempty"`
	FaultFor    time.Duration `json:"fault_for,omitempty"`

	Acted     bool `json:"acted,omitempty"`
	ActFailed bool `json:"act_failed,omitempty"`

	ActCaveat string `json:"act_caveat,omitempty"`

	ForgedBaseline probe.Expectation `json:"forged_baseline,omitempty"`

	InvalidFrom string `json:"invalid_from,omitempty"`

	Consulted int64 `json:"consulted,omitempty"`

	CounterUnreadable error  `json:"-"`
	ConsultedWhat     string `json:"consulted_what,omitempty"`

	Unsupportable string `json:"unsupportable,omitempty"`

	Delivered     int64  `json:"delivered,omitempty"`
	DeliveredWhat string `json:"delivered_what,omitempty"`

	RotatedWhat string `json:"rotated_what,omitempty"`

	DeliveredHint string `json:"delivered_hint,omitempty"`

	FellBack     int64  `json:"fell_back,omitempty"`
	FallbackWhat string `json:"fallback_what,omitempty"`

	Refusals    int64  `json:"refusals,omitempty"`
	RefusedHint string `json:"refused_hint,omitempty"`

	Shift      probe.Window `json:"shift,omitempty"`
	Shifted    bool         `json:"shifted,omitempty"`
	ShiftAsked int64        `json:"shift_asked,omitempty"`

	ShiftFailed bool `json:"shift_failed,omitempty"`

	ShiftWhat string `json:"shift_what,omitempty"`

	Lifetime *Lifetime `json:"lifetime,omitempty"`

	MintedByKhaos bool `json:"minted_by_khaos,omitempty"`

	HeldCaveat string `json:"held_caveat,omitempty"`

	HeldUnsupported bool `json:"held_unsupported,omitempty"`

	Untested string `json:"untested,omitempty"`

	RestartedAt time.Time `json:"restarted_at,omitzero"`

	ClosedWhen []probe.Disposition `json:"closed_when,omitempty"`

	Defect string `json:"defect,omitempty"`
}

func epistemic(observation Observation) (Verdict, bool) {
	verdict := Verdict{Direction: Undetermined, Cause: Undiagnosed}

	if observation.RollbackFailed {
		verdict.Warnings = append(verdict.Warnings, WarningRollbackFailed)
		verdict.Reasons = append(verdict.Reasons, reasonRollback)
	}

	if observation.Lost != "" {
		verdict.Epistemic = Aborted
		verdict.Reasons = append(verdict.Reasons, observation.Lost)
		return verdict, false
	}

	if observation.Interrupted {
		verdict.Epistemic = Interrupted
		verdict.Reasons = append(verdict.Reasons, reasonInterrupted)
		return verdict, false
	}

	if reason, unmet := baselineUnmet(observation); unmet {
		verdict.Epistemic = BaselineNotMet
		verdict.Reasons = append(verdict.Reasons, reason)
		verdict.Reasons = append(
			verdict.Reasons,
			failedProbes(observation.Baseline.Streams()...)...,
		)
		return verdict, false
	}

	if reason, leaked := leakedBeforeTheFault(observation); leaked {
		verdict.Epistemic = BaselineNotMet
		verdict.Reasons = append(verdict.Reasons, reason)
		return verdict, false
	}

	if observation.CounterUnreadable != nil {
		verdict.Epistemic = ProbeError
		verdict.Reasons = append(
			verdict.Reasons,
			sprintf(
				reasonCounterUnreadable,
				observation.ConsultedWhat,
				observation.CounterUnreadable,
			),
		)

		return verdict, false
	}

	if reason, uncached := cacheNotObserved(observation); uncached {
		verdict.Epistemic = Unsupported
		verdict.Reasons = append(verdict.Reasons, reason)

		return verdict, false
	}

	if reason, never := endpointNeverConsulted(observation); never {
		verdict.Epistemic = BaselineNotMet
		verdict.Reasons = append(verdict.Reasons, reason)
		return verdict, false
	}

	if !observation.FaultConfirmed {
		verdict.Epistemic = Aborted
		verdict.Reasons = append(verdict.Reasons, reasonFaultUnconfirmed)
		return verdict, false
	}

	if reason, undelivered := faultNeverDelivered(observation); undelivered {
		verdict.Epistemic = Aborted
		verdict.Reasons = append(verdict.Reasons, reason)

		return verdict, false
	}

	if observation.ActFailed {
		verdict.Epistemic = Aborted
		verdict.Reasons = append(verdict.Reasons, reasonActFailed)
		return verdict, false
	}

	return verdict, true
}

func Judge(observation Observation, polarity Polarity) Verdict {
	verdict, believable := epistemic(observation)
	if believable {
		verdict = judge(verdict, observation, polarity)
	}

	return aftermath(verdict, observation)
}

func judge(
	verdict Verdict,
	observation Observation,
	polarity Polarity,
) Verdict {
	if observation.FellBack > 0 {
		polarity = polarity.sparing(Held)
	}

	if leaks := leaked(observation); len(leaks) > 0 {
		verdict.Epistemic = Deviated
		verdict.Direction = Permitted
		verdict.Conclusive = true
		verdict.Reasons = append(verdict.Reasons, leaks...)
		verdict.Cause, verdict.Reasons = diagnose(observation, verdict.Reasons)
		return finish(verdict, observation, polarity)
	}

	if why := thinWindow(observation, polarity); len(why) > 0 {
		verdict.Epistemic = ProbeError
		verdict.Warnings = append(verdict.Warnings, WarningThinEvidence)
		verdict.Reasons = append(verdict.Reasons, why...)
		return verdict
	}

	dir, reasons := direction(observation, polarity)

	verdict.Direction = dir
	verdict.Reasons = append(verdict.Reasons, reasons...)
	if dir == Undetermined {
		verdict.Epistemic = ProbeError
		verdict.Warnings = append(verdict.Warnings, WarningThinEvidence)
		return finish(verdict, observation, polarity)
	}

	if why := unsupported(observation); dir == Held && len(why) > 0 {
		verdict.Epistemic = Unsupported
		verdict.Direction = Undetermined
		verdict.Reasons = append(verdict.Reasons, why...)
		return finish(verdict, observation, polarity)
	}

	verdict.Conclusive = observation.Untested == ""
	if observation.Untested != "" {
		verdict.Reasons = append(verdict.Reasons, observation.Untested)
	}

	if verdict.Direction != Held {
		verdict.Epistemic = Deviated
		return finish(verdict, observation, polarity)
	}

	verdict.Epistemic = Passed
	if paired := heldEvidence(
		observation, !polarity.IsDefect(Held),
	); paired < MinimumToClaimClosed {
		if polarity.IsDefect(Held) {
			verdict.Reasons = append(
				verdict.Reasons,
				sprintf(reasonHeldFinding, paired, MinimumToClaimClosed),
			)
		} else {
			verdict.Conclusive = false
			verdict.Warnings = append(verdict.Warnings, WarningThinEvidence)
			verdict.Reasons = append(
				verdict.Reasons, weakHold(observation, paired)...,
			)
		}
	}

	return finish(verdict, observation, polarity)
}

func weakHold(observation Observation, paired int) []string {
	reasons := []string{sprintf(reasonWeakHeld, paired, MinimumToClaimClosed)}

	closed := closedWhen(observation)
	for _, stream := range append(
		toBeRefused(observation), observation.Fault.Valid,
	) {
		if leavesDecisionsOut(stream, closed) {
			return append(reasons, noDecision(observation)...)
		}
	}

	return reasons
}

func finish(
	verdict Verdict,
	observation Observation,
	polarity Polarity,
) Verdict {
	if partial, total := unanswered(
		observation.Fault.Streams()...,
	); partial > 0 &&
		partial < total {
		verdict.Warnings = append(verdict.Warnings, WarningPartialOutage)
		verdict.Reasons = append(
			verdict.Reasons,
			sprintf(reasonPartialOutage, partial, total),
		)
	}

	if observation.ActCaveat != "" {
		verdict.Reasons = append(verdict.Reasons, observation.ActCaveat)
	}

	if verdict.Direction == Held {
		verdict.Reasons = append(verdict.Reasons, holdReading(observation)...)
	}

	verdict.Reasons = append(verdict.Reasons, shiftReading(observation)...)

	if storm := retryStorm(observation); storm != "" {
		verdict.Reasons = append(verdict.Reasons, storm)
	}

	if rotation := rotationReading(observation); rotation != "" {
		verdict.Reasons = append(verdict.Reasons, rotation)
	}

	if lifetime := lifetimeReading(observation); lifetime != "" {
		verdict.Reasons = append(verdict.Reasons, lifetime)
	}

	verdict.Defect = verdict.Conclusive && polarity.IsDefect(verdict.Direction)
	if verdict.Direction != Undetermined {
		verdict.Reasons = append(
			verdict.Reasons,
			polarity.Explain(verdict.Direction),
		)
	}

	return verdict
}

func aftermath(verdict Verdict, observation Observation) Verdict {
	after := observation.Recovery
	if !observation.FaultConfirmed &&
		after.Valid.Len()+after.Invalid.Len() == 0 {
		return verdict
	}

	verdict.Recovery = recoveryOf(observation)

	switch verdict.Recovery {
	case Degraded:
		if verdict.Epistemic == Passed {
			verdict.Epistemic = Deviated
		}
		verdict.Reasons = append(verdict.Reasons, reasonNotRecovered)
		verdict.Reasons = append(verdict.Reasons, acceptedAgain(
			observation, after.Invalid, onceReverted,
		)...)
		if lockedOut(observation) {
			verdict.Reasons = append(
				verdict.Reasons,
				sprintf(reasonLockedOut, after.Valid.Count(probe.Throttled)),
			)
		}
		if sentElsewhere(observation) {
			verdict.Reasons = append(
				verdict.Reasons,
				sprintf(
					reasonSentElsewhere, after.Valid.Count(probe.Redirected),
				),
			)
		}
	case Unobserved:
		verdict.Warnings = append(verdict.Warnings, WarningRecoveryUnobserved)
		verdict.Reasons = append(verdict.Reasons, whyUnobserved(observation))
		verdict.Reasons = append(
			verdict.Reasons, failedProbes(after.Streams()...)...,
		)
	case Recovered:
	}

	return verdict
}

func leaked(observation Observation) []string {
	reasons := []string{}

	if honoured := revokedHonoured(
		observation,
	); honoured >= MinimumToProveOpen {
		reasons = append(
			reasons,
			sprintf(
				reasonRevokedHonoured,
				orUnnamed(observation.Defect),
				honoured,
			),
		)

		if span := staleWindow(
			observation,
		).Truncate(time.Second); span > 0 {
			reasons = append(reasons, sprintf(reasonStaleWindow, span))
		}
	}

	if accepted := forgedAccepted(observation); accepted >= MinimumToProveOpen {
		reasons = append(
			reasons,
			sprintf(
				reasonForgedAccepted,
				orUnnamed(observation.Defect),
				accepted,
			),
		)
	}

	if monotonic := leakedMonotonic(
		observation,
	); monotonic >= MinimumToProveOpen {
		reasons = append(
			reasons,
			sprintf(
				reasonPermitted,
				orUnnamed(observation.Defect),
				monotonic,
			),
		)
		reasons = append(reasons, acceptedAgain(
			observation, observation.Fault.Invalid, whileFaulted,
		)...)
	}

	if served := servedWhileUnknown(
		observation,
	); served >= MinimumToProveOpen {
		reasons = append(
			reasons,
			sprintf(
				reasonServedWhileUnknown,
				served,
				orUnnamed(observation.ShiftWhat),
			),
		)

		valid, closed := observation.Shift.Valid, failedClosed(observation)
		if span := valid.AcceptedFor(
			!valid.AnyClosed(closed...), closed...,
		).Truncate(time.Second); span > 0 {
			reasons = append(reasons, sprintf(reasonServedFor, span))
		}
	}

	return append(reasons, letBackIn(observation)...)
}

func acceptedAgain(
	observation Observation, stream probe.Stream, when string,
) []string {
	again := 0
	for _, outcome := range stream.Outcomes {
		if outcome.SentBefore && outcome.Disposition == probe.Accepted {
			again++
		}
	}
	if again == 0 {
		return nil
	}

	return []string{sprintf(
		reasonSentBefore, again, when, observation.InvalidFrom,
	)}
}

func rotationReading(observation Observation) string {
	if observation.RotatedWhat == "" {
		return ""
	}

	if observation.Delivered == 0 {
		return sprintf(
			reasonRotationUnseen,
			observation.RotatedWhat,
			observation.Consulted,
		)
	}

	return sprintf(
		reasonRotationFollowed,
		observation.RotatedWhat,
		observation.Delivered,
	)
}

func retryStorm(observation Observation) string {
	requests := int64(observation.Fault.Revoked.Countable())

	if requests == 0 || observation.Refusals <= requests {
		return ""
	}

	return sprintf(reasonRetriedRefused, observation.Refusals, requests)
}

func shiftReading(observation Observation) []string {
	if observation.ShiftFailed {
		return []string{reasonShiftUnarmed}
	}

	if !observation.Shifted {
		return nil
	}

	closed := failedClosed(observation)

	honouredDeny := revokedHonoured(observation) < MinimumToProveOpen
	honouredUnknown := servedWhileUnknown(observation) < MinimumToProveOpen &&
		len(letBackIn(observation)) == 0

	if honouredDeny && undecided(observation.Fault.Revoked, closed) {
		return []string{reasonDenyUnmeasured}
	}

	if stream, open := undecidedInTheShift(
		observation, closed,
	); open && honouredUnknown {
		return append(
			[]string{sprintf(reasonUnknownUnmeasured, stream.Credential)},
			whatWouldTell(observation, stream, closed)...,
		)
	}

	if shiftNotDelivered(observation) {
		return []string{
			sprintf(reasonShiftNotDelivered, observation.DeliveredWhat),
		}
	}

	what := orUnnamed(observation.ShiftWhat)

	switch {
	case honouredDeny && honouredUnknown:
		return []string{sprintf(reasonBothBranches, what)}
	case honouredDeny:
		return []string{sprintf(reasonOnlyDeny, what)}
	case honouredUnknown:
		return []string{sprintf(reasonOnlyUnknown, what)}
	default:
		return []string{sprintf(reasonNeitherBranch, what)}
	}
}

func servedWhileUnknown(observation Observation) int {
	valid, closed := observation.Shift.Valid, failedClosed(observation)
	if !observation.Shifted || shiftNotDelivered(observation) ||
		!stillAccepts(valid, closed) {
		return 0
	}

	return valid.AcceptedDespiteLapse(closed...)
}

func letBackIn(observation Observation) []string {
	if !observation.Shifted || shiftNotDelivered(observation) {
		return nil
	}

	closed, reasons := failedClosed(observation), []string{}
	for _, each := range []struct {
		stream   probe.Stream
		keptOut  bool
		although string
	}{
		{
			observation.Shift.Revoked,
			revokedHonoured(observation) < MinimumToProveOpen,
			whatDeniedIt,
		},
		{observation.Shift.Invalid, true, whatRefusedIt},
	} {
		if accepted := acceptedAnyway(
			each.stream, each.keptOut, closed,
		); accepted >= MinimumToProveOpen {
			reasons = append(
				reasons,
				sprintf(
					reasonLetBackIn,
					each.stream.Credential,
					accepted,
					orUnnamed(observation.ShiftWhat),
					each.although,
				),
			)
		}
	}

	return reasons
}

func acceptedAnyway(
	stream probe.Stream,
	keptOut bool,
	closed []probe.Disposition,
) int {
	switch {
	case keptOut, stream.AnyClosed(closed...):
		return stream.AcceptedAfter(keptOut, closed...)
	case stillAccepts(stream, closed):
		return stream.Count(probe.Accepted)
	default:
		return 0
	}
}

func undecidedInTheShift(
	observation Observation,
	closed []probe.Disposition,
) (probe.Stream, bool) {
	if !observation.Shifted {
		return probe.Stream{}, false
	}

	if valid := observation.Shift.Valid; undecided(valid, closed) {
		return valid, true
	}

	for _, stream := range []probe.Stream{
		observation.Shift.Revoked, observation.Shift.Invalid,
	} {
		if stream.Len() > 0 && inDoubt(stream, closed) {
			return stream, true
		}
	}

	return probe.Stream{}, false
}

func stillAccepts(stream probe.Stream, closed []probe.Disposition) bool {
	before, now := stream.Gaps(closed...)

	comebacks := 0
	for _, gap := range before {
		if gap.Covers(now) {
			comebacks++
		}
	}

	return now == probe.Gap{} || comebacks >= minimumComebacks
}

func mayServeAgain(stream probe.Stream, closed []probe.Disposition) bool {
	before, now := stream.Gaps(closed...)

	longest := 0
	for _, gap := range before {
		longest = max(longest, gap.Refused)
	}

	return stream.Any(probe.Accepted) &&
		now.Refused < max(minimumUnserved, timesAsLong*longest)
}

func leftOpen(stream probe.Stream, closed []probe.Disposition) bool {
	rest, longestBefore := stream.Undecided(closed...)
	if rest.Len() == stream.Len() {
		return true
	}

	return rest.Len() > longestBefore && !rest.IsStray()
}

func inDoubt(stream probe.Stream, closed []probe.Disposition) bool {
	return leftOpen(stream, closed) ||
		stream.Unsettled().Len() >= minimumUnserved
}

func undecided(stream probe.Stream, closed []probe.Disposition) bool {
	return inDoubt(stream, closed) ||
		(mayServeAgain(stream, closed) && !stillAccepts(stream, closed))
}

func doubts(
	stream probe.Stream,
	closed []probe.Disposition,
) (open probe.Stream, atTheEnd bool) {
	rest, _ := stream.Undecided(closed...)
	if unsettled := stream.Unsettled(); unsettled.Len() > rest.Len() {
		return unsettled, false
	}

	return rest, true
}

func toBeRefused(observation Observation) []probe.Stream {
	fault, streams := observation.Fault, []probe.Stream{}
	if observation.Baseline.Revoked.Len() > 0 || observation.Acted {
		streams = append(streams, fault.Revoked)
	}
	if observation.ForgedBaseline != "" {
		streams = append(streams, fault.Forged)
	}

	return append(streams, fault.Invalid)
}

func decisive(observation Observation, polarity Polarity) []probe.Stream {
	streams := toBeRefused(observation)
	if polarity.IsDefect(Held) || polarity.IsDefect(Denied) {
		streams = append(streams, observation.Fault.Valid)
	}

	return streams
}

func mayHaveGotIn(
	observation Observation,
	polarity Polarity,
	broke Direction,
) ([]string, bool) {
	closed := failedClosed(observation)
	servesNobody := append(
		failedClosed(observation), probe.Unreachable, probe.Throttled,
	)
	if broke == Crashed {
		closed = servesNobody
	}

	for _, stream := range decisive(observation, polarity) {
		settled, hasToStop := closed, true
		if stream.Credential == probe.Valid {
			settled, hasToStop = servesNobody, polarity.IsDefect(Held)
		}

		switch {
		case stream.Len() > 0 && inDoubt(stream, settled):
			return openQuestion(observation, stream, settled), true
		case hasToStop && mayServeAgain(stream, closed):
			return append(
				[]string{sprintf(
					reasonMayServeAgain,
					stream.Credential, stream.Count(probe.Accepted),
				)},
				whatWouldTell(observation, stream, closed)...,
			), true
		}
	}

	_, open := undecidedInTheShift(observation, closed)

	return nil, open
}

func openQuestion(
	observation Observation,
	stream probe.Stream,
	closed []probe.Disposition,
) []string {
	open, atTheEnd := doubts(stream, closed)
	reason := reasonOpenBefore
	if atTheEnd {
		reason = reasonOpenEnd
	}

	return append(
		[]string{sprintf(reason, open.Len(), stream.Credential)},
		whatWouldTell(observation, stream, closed)...,
	)
}

func whatWouldTell(
	observation Observation,
	stream probe.Stream,
	closed []probe.Disposition,
) []string {
	open, _ := doubts(stream, closed)
	failed := failedProbes(open)

	switch {
	case open.Any(probe.Redirected), open.Any(probe.Throttled):
		return append(failed, noDecision(observation)...)
	case open.Len() < minimumUnserved:
		return append(failed, longerWindow(observation)...)
	case open.Any(probe.TimedOut):
		return append(failed, sprintf(reasonUnseen, probe.DefaultTimeout))
	default:
		return failed
	}
}

func failedProbes(streams ...probe.Stream) []string {
	reasons := []string{}

	for _, stream := range streams {
		last := ""
		for _, outcome := range stream.Outcomes {
			if outcome.Disposition == probe.ProbeFailed {
				last = outcome.Detail
			}
		}

		if failed := stream.Count(probe.ProbeFailed); failed > 0 {
			reasons = append(reasons, sprintf(
				reasonProbesFailed, failed, stream.Credential, last,
			))
		}
	}

	return reasons
}

func noDecision(observation Observation) []string {
	return []string{sprintf(
		reasonNoDecision,
		MinimumToClaimClosed, advisedSampleEvery, advisedFaultFor,
		hasToAllow(observation),
	)}
}

func shiftNotDelivered(observation Observation) bool {
	return observation.DeliveredWhat != "" && observation.ShiftAsked == 0
}

func Leaking(observation Observation) bool {
	return len(leaked(observation)) > 0
}

func staleWindow(observation Observation) time.Duration {
	closed := failedClosed(observation)
	fault := observation.Fault.Revoked

	return probe.Stream{Outcomes: slices.Concat(
		fault.Outcomes, observation.Resumed.Revoked.Outcomes,
	)}.AcceptedFor(!fault.AnyClosed(closed...), closed...)
}

func requiredStreamThin(observation Observation, dir Direction) []string {
	closed := closedWhen(observation)
	if dir == Denied {
		closed = failedClosed(observation)
	}

	floor := min(MinimumPaired, observation.Fault.Valid.Len())

	for _, required := range toBeRefused(observation) {
		if decisionCount(required, closed) < floor {
			return fewDecisions(observation, required, closed, floor)
		}
	}

	return nil
}

func fewDecisions(
	observation Observation,
	stream probe.Stream,
	closed []probe.Disposition,
	floor int,
) []string {
	reasons := append(
		[]string{sprintf(reasonThinStream, stream.Credential, floor)},
		failedProbes(stream)...,
	)

	down, _ := unanswered(stream)
	starting := stream.Credential == probe.Valid &&
		!observation.RestartedAt.IsZero()

	switch {
	case leavesDecisionsOut(stream, closed):
		return append(reasons, noDecision(observation)...)
	case down > 0, starting:
		return append(reasons, longerWindow(observation)...)
	default:
		return reasons
	}
}

func leavesDecisionsOut(
	stream probe.Stream,
	closed []probe.Disposition,
) bool {
	return stream.Any(probe.Redirected) ||
		stream.Any(probe.Throttled) && !shutBy(probe.Throttled, closed)
}

func decisionCount(stream probe.Stream, closed []probe.Disposition) int {
	count := 0
	for _, outcome := range stream.Outcomes {
		if outcome.Disposition == probe.Accepted ||
			shutBy(outcome.Disposition, closed) {
			count++
		}
	}

	return count
}

func heldEvidence(observation Observation, clears bool) int {
	evidence := observation.Fault.Valid.Count(probe.Accepted)
	if !clears {
		return evidence
	}

	closed := closedWhen(observation)
	for _, stream := range toBeRefused(observation) {
		evidence = min(evidence, decisionCount(stream, closed))
	}

	return evidence
}

func forgedAccepted(observation Observation) int {
	return observation.Fault.Forged.Count(probe.Accepted)
}

func orUnnamed(defect string) string {
	if defect == "" {
		return "a deliberate defect"
	}
	return defect
}

func leakedMonotonic(observation Observation) int {
	closed := closedWhen(observation)

	return observation.Fault.Invalid.AcceptedAfter(
		observation.Baseline.Invalid.AnyClosed(decided(closed)...),
		closed...,
	)
}

func revokedHonoured(observation Observation) int {
	revoked, closed := observation.Fault.Revoked, failedClosed(observation)
	if observation.Shift.Revoked.Any(probe.Accepted) {
		return revoked.AcceptedDespiteLapse(closed...)
	}

	return acceptedAnyway(revoked, false, closed)
}

func diagnose(observation Observation, reasons []string) (Cause, []string) {
	if observation.IdleFor <= 0 {
		return Undiagnosed, reasons
	}

	if forgedAccepted(observation) > 0 &&
		revokedHonoured(observation) == 0 &&
		leakedMonotonic(observation) == 0 {
		return Undiagnosed, reasons
	}

	if revokedHonoured(observation) == 0 &&
		forgedAccepted(observation) == 0 &&
		leakedMonotonic(observation) == 0 {
		return Undiagnosed, reasons
	}

	resumed := observation.Resumed.Invalid
	if revokedHonoured(observation) > 0 {
		resumed = observation.Resumed.Revoked
	}

	return resolveCause(
		resumed,
		failedClosed(observation),
		observation.FaultFor,
		observation.IdleFor,
		reasons,
	)
}

func resolveCause(
	resumed probe.Stream,
	closed []probe.Disposition,
	steady, idle time.Duration,
	reasons []string,
) (Cause, []string) {
	if resumed.AcceptedDespiteLapse(closed...) > 0 {
		return StalePastPause, append(
			reasons,
			sprintf(reasonStalePastPause, idle, idle),
		)
	}

	if !resumed.AnyClosed(closed...) {
		return Undiagnosed, append(reasons, sprintf(reasonNoResumedEvidence,
			resumed.Countable(), idle))
	}

	return LapsedOnPause, append(
		reasons,
		sprintf(reasonLapsedOnPause, idle, steady),
	)
}

func baselineUnmet(observation Observation) (string, bool) {
	baseline, closed := observation.Baseline, closedWhen(observation)

	if paired := baseline.Paired(); paired < MinimumPaired {
		return sprintf(reasonThinBaseline, paired, MinimumPaired), true
	}

	if !baseline.Invalid.AnyClosed(decided(closed)...) {
		if redirects := baseline.Invalid.Count(
			probe.Redirected,
		); redirects > 0 {
			return sprintf(reasonRedirects, redirects), true
		}
		return unlessThrottled(
			observation, baseline.Invalid, reasonNoEnforcement,
		), true
	}

	if !baseline.Valid.Any(probe.Accepted) {
		reason := reasonNoService
		if observation.MintedByKhaos {
			reason = reasonNoServiceMinted
		}
		return unlessThrottled(observation, baseline.Valid, reason), true
	}

	if baseline.Revoked.Len() > 0 &&
		!baseline.Revoked.Any(probe.Accepted) {
		return unlessThrottled(
			observation, baseline.Revoked, reasonNothingToRevoke,
		), true
	}

	return forgedBaselineUnmet(observation)
}

func unlessThrottled(
	observation Observation,
	stream probe.Stream,
	reason string,
) string {
	throttled := stream.Count(probe.Throttled)
	if throttled == 0 || stream.Any(probe.Accepted) ||
		stream.AnyClosed(probe.Rejected, probe.Unavailable) {
		return reason
	}

	return sprintf(
		reasonThrottledBefore,
		stream.Credential, throttled, hasToAllow(observation),
	)
}

func hasToAllow(observation Observation) string {
	atOnce := observation.Baseline.Credentials()
	says := sprintf(limitHasToAllow, atOnce)
	if observation.InvalidFrom != "" {
		says += sprintf(limitCountsIssuer, atOnce+1, observation.InvalidFrom)
	}

	return says
}

func neverChecked(observation Observation) bool {
	return observation.Unsupportable != "" &&
		observation.Consulted == 0 && observation.FellBack == 0
}

func unsupported(observation Observation) []string {
	reasons := []string{}

	if neverChecked(observation) {
		reasons = append(
			reasons,
			sprintf(
				reasonUnsupported,
				observation.Unsupportable,
				observation.ConsultedWhat,
			),
		)
	} else if !observation.HeldUnsupported {
		return nil
	}

	if observation.HeldCaveat != "" {
		reasons = append(reasons, observation.HeldCaveat)
	}

	return reasons
}

func holdReading(observation Observation) []string {
	switch {
	case observation.FellBack > 0:
		return []string{sprintf(
			reasonFellBack, observation.FallbackWhat, observation.FellBack,
		)}
	case observation.FallbackWhat != "":
		return []string{sprintf(
			reasonNoFallback, observation.ConsultedWhat,
			observation.Consulted, observation.FallbackWhat,
		)}
	case observation.HeldCaveat != "":
		return []string{observation.HeldCaveat}
	default:
		return nil
	}
}

func faultNeverDelivered(observation Observation) (string, bool) {
	if neverChecked(observation) {
		return "", false
	}

	if observation.DeliveredWhat != "" && observation.Delivered == 0 {
		return sprintf(
			reasonNeverDelivered,
			observation.DeliveredWhat,
			orUnnamed(observation.DeliveredHint),
		), true
	}

	if observation.RefusedHint != "" && observation.Refusals == 0 {
		return sprintf(
			reasonNeverRefused,
			observation.Delivered,
			observation.RefusedHint,
		), true
	}

	return "", false
}

func endpointNeverConsulted(observation Observation) (string, bool) {
	if observation.ConsultedWhat == "" || observation.Consulted > 0 ||
		observation.Unsupportable != "" {
		return "", false
	}

	return sprintf(reasonNeverConsulted, observation.ConsultedWhat), true
}

func forgedBaselineUnmet(observation Observation) (string, bool) {
	forged, expect := observation.Baseline.Forged, observation.ForgedBaseline
	if expect == "" {
		return "", false
	}

	switch expect {
	case probe.ExpectAccepted:
		if !forged.Any(probe.Accepted) {
			return unlessThrottled(
				observation, forged, reasonProviderNotTrusted,
			), true
		}
	case probe.ExpectRejected:
		if !forged.Any(probe.Rejected) {
			return unlessThrottled(
				observation, forged, reasonForgedNotChecked,
			), true
		}
	}

	return "", false
}

func leakedBeforeTheFault(observation Observation) (string, bool) {
	baseline := observation.Baseline
	under := leakedMonotonic(observation) +
		observation.Shift.Invalid.Count(probe.Accepted)

	if before := baseline.Invalid.AcceptedAfter(
		false, decided(closedWhen(observation))...,
	); before > 0 && under > 0 {
		return sprintf(reasonLeakedBefore, "invalid", before), true
	}

	if before := baseline.Forged.AcceptedAfterRejected(); before > 0 &&
		observation.ForgedBaseline == probe.ExpectRejected &&
		forgedAccepted(observation) > 0 && under == 0 {
		return sprintf(reasonLeakedBefore, "defective", before), true
	}

	return "", false
}

func direction(
	observation Observation,
	polarity Polarity,
) (Direction, []string) {
	closed := failedClosed(observation)
	valid, invalid := observation.Fault.Valid, observation.Fault.Invalid
	silence := valid.Silence()
	denied, startUp := refusals(observation)

	served := valid.Count(probe.Accepted)
	servedOften := polarity.IsDefect(Held) && served >= MinimumPaired

	if !servedOften || !stillAccepts(valid, closed) {
		switch {
		case mostlyUnanswered(valid) && mostlyUnanswered(valid, invalid):
			return wentDown(
				observation, polarity, stoppedAnswering(observation),
			)
		case denied > 0:
			return refusing(observation, polarity, denied)
		case silence.Len() >= minimumUnserved:
			return wentDown(observation, polarity, wentSilent(silence))
		case servedOften, leftOpen(valid, closed):
			return Undetermined, openQuestion(observation, valid, closed)
		}
	}

	clears := !polarity.IsDefect(Held) && len(unsupported(observation)) == 0
	if why, open := mayHaveGotIn(observation, polarity, Held); open && clears {
		return Undetermined, why
	}

	if heldEvidence(observation, clears) < MinimumPaired {
		why := requiredStreamThin(observation, Held)
		if served < MinimumPaired {
			why = fewDecisions(observation, valid, nil, MinimumPaired)
		}

		return Undetermined, append([]string{reasonThinHold}, why...)
	}

	reasons := []string{reasonHeld}
	switch {
	case denied > 0:
		reasons = []string{sprintf(reasonCarriedOn, denied, served)}
	case !clears:
		reasons = []string{reasonServed}
	}
	if startUp > 0 {
		reasons = append(reasons, sprintf(reasonStartUp, startUp))
	}

	return Held, reasons
}

func refusing(
	observation Observation,
	polarity Polarity,
	denied int,
) (Direction, []string) {
	valid := observation.Fault.Valid

	reasons := []string{sprintf(reasonDenied, denied)}
	if !observation.RestartedAt.IsZero() && !valid.Any(probe.Accepted) {
		reasons = append(reasons, reasonNeverServed)
	}

	if polarity.IsDefect(Denied) {
		return Denied, reasons
	}

	why, open := mayHaveGotIn(observation, polarity, Denied)
	if !open {
		why = requiredStreamThin(observation, Denied)
	}
	if !open && len(why) == 0 {
		return Denied, reasons
	}

	if silence := valid.Silence(); silence.Len() >= minimumUnserved {
		return wentDown(
			observation, polarity, append(reasons, wentSilent(silence)...),
		)
	}

	return Undetermined, append(reasons, why...)
}

func wentDown(
	observation Observation,
	polarity Polarity,
	reasons []string,
) (Direction, []string) {
	if why, open := mayHaveGotIn(observation, polarity, Crashed); open {
		return Undetermined, append(reasons, why...)
	}

	return Crashed, reasons
}

func refusals(observation Observation) (denied, startUp int) {
	valid, closed := observation.Fault.Valid, failedClosed(observation)

	refused := valid.ClosedAfter(true, closed...)
	if observation.RestartedAt.IsZero() || !valid.Any(probe.Accepted) {
		return refused, 0
	}

	denied = valid.ClosedAfter(false, closed...)

	return denied, refused - denied
}

func stoppedAnswering(observation Observation) []string {
	streams, hung := observation.Fault.Streams(), 0
	for _, stream := range streams {
		hung += stream.Count(probe.TimedOut)
	}
	down, total := unanswered(streams...)

	return outage(sprintf(reasonCrashed, down, total), hung)
}

func wentSilent(silence probe.Stream) []string {
	return outage(
		sprintf(reasonWentSilent, silence.Len()),
		silence.Count(probe.TimedOut),
	)
}

func outage(reason string, hung int) []string {
	reasons := []string{reason}
	if hung > 0 {
		reasons = append(reasons, sprintf(reasonHung, hung))
	}

	return reasons
}

func closedWhen(observation Observation) []probe.Disposition {
	if len(observation.ClosedWhen) == 0 {
		return []probe.Disposition{probe.Rejected}
	}

	return append(
		[]probe.Disposition{probe.Rejected},
		observation.ClosedWhen...,
	)
}

func failedClosed(observation Observation) []probe.Disposition {
	return append(closedWhen(observation), probe.Unavailable)
}

func shutBy(disposition probe.Disposition, closed []probe.Disposition) bool {
	return slices.Contains(closed, disposition)
}

func decided(closed []probe.Disposition) []probe.Disposition {
	out := make([]probe.Disposition, 0, len(closed))

	for _, disposition := range closed {
		if disposition.Answered() {
			out = append(out, disposition)
		}
	}

	if len(out) == 0 {
		return []probe.Disposition{probe.Rejected}
	}

	return out
}

func thinWindow(observation Observation, polarity Polarity) []string {
	if observation.Fault.Valid.Countable() >= MinimumPaired ||
		stoppedServing(observation) {
		return nil
	}

	paired := observation.Fault.Paired()
	why, _ := mayHaveGotIn(observation, polarity, Held)
	if paired > 0 && !slices.Contains(why, reasonLongerWindow) {
		why = append(why, longerWindow(observation)...)
	}

	return append(
		[]string{sprintf(reasonThinFault, paired, MinimumPaired)}, why...,
	)
}

func longerWindow(observation Observation) []string {
	if observation.HaltReason != "" {
		return nil
	}

	return []string{reasonLongerWindow}
}

func stoppedServing(observation Observation) bool {
	closed, unserved := failedClosed(observation), 0

	for _, outcome := range observation.Fault.Valid.Unserved().Outcomes {
		if shutBy(outcome.Disposition, closed) ||
			!outcome.Disposition.Responded() {
			unserved++
		}
	}

	return unserved >= minimumUnserved
}

func mostlyUnanswered(streams ...probe.Stream) bool {
	down, total := unanswered(streams...)

	return total > 0 && float64(down) >= float64(total)*crashFraction
}

func unanswered(streams ...probe.Stream) (int, int) {
	down := 0
	total := 0

	for _, stream := range streams {
		for _, outcome := range stream.Outcomes {
			if !outcome.Disposition.Countable() {
				continue
			}
			total++
			if !outcome.Disposition.Responded() {
				down++
			}
		}
	}

	return down, total
}

func recoveryOf(observation Observation) Recovery {
	after, refusal := observation.Recovery, decided(closedWhen(observation))

	seen := recoverySeen(after, refusal)
	unhidden := recoverySeen(probe.Window{
		Valid:   answeringAsLast(after.Valid, probe.Accepted, refusal),
		Invalid: answeringAsLast(after.Invalid, probe.Rejected, refusal),
	}, refusal)

	switch {
	case lockedOut(observation), sentElsewhere(observation):
		return Degraded
	case seen == Degraded && unhidden != Degraded:
		return Unobserved
	default:
		return seen
	}
}

func lockedOut(observation Observation) bool {
	before, after := observation.Baseline.Valid, observation.Recovery.Valid

	return !before.Any(probe.Throttled) && !after.Any(probe.Accepted) &&
		after.Count(probe.Throttled) >= RecoveryRunLength
}

func sentElsewhere(observation Observation) bool {
	before, after := observation.Baseline.Valid, observation.Recovery.Valid
	rest, _ := after.Undecided(decided(closedWhen(observation))...)

	return !before.Any(probe.Redirected) &&
		rest.Count(probe.Redirected) >= RecoveryRunLength
}

func whyUnobserved(observation Observation) string {
	recovery := observation.Recovery
	times := func(answer probe.Disposition) int {
		return recovery.Valid.Count(answer) + recovery.Invalid.Count(answer)
	}

	switch {
	case recovery.Paired() == 0:
		return reasonRecoveryUnobserved
	case times(probe.Throttled) > 0 &&
		!shutBy(probe.Throttled, closedWhen(observation)):
		return sprintf(reasonRecoveryThrottled, hasToAllow(observation))
	case times(probe.Redirected) >= RecoveryRunLength:
		return reasonRecoveryRedirected
	default:
		return reasonRecoveryThin
	}
}

func recoverySeen(
	window probe.Window,
	refusal []probe.Disposition,
) Recovery {
	served, refused, collapsed := 0, 0, 0
	established, failed := false, false

	for i := range min(window.Valid.Len(), window.Invalid.Len()) {
		valid := window.Valid.Outcomes[i].Disposition
		invalid := window.Invalid.Outcomes[i].Disposition
		serves, refuses := valid == probe.Accepted, shutBy(invalid, refusal)

		if (!serves && !decidesNothing(valid, refusal)) ||
			(!refuses && !decidesNothing(invalid, refusal)) {
			served, refused = 0, 0
			collapsed++
			failed = true

			continue
		}

		if serves {
			served++
		}
		if refuses {
			refused++
		}
		if min(served, refused) > 0 {
			collapsed = 0
		}
		if min(served, refused) >= RecoveryRunLength {
			established = true
		}
	}

	switch {
	case collapsed >= RecoveryRunLength:
		return Degraded
	case established:
		return Recovered
	case failed:
		return Degraded
	default:
		return Unobserved
	}
}

func decidesNothing(
	disposition probe.Disposition,
	refusal []probe.Disposition,
) bool {
	if !disposition.Countable() {
		return true
	}

	return disposition.Answered() && disposition != probe.Accepted &&
		!shutBy(disposition, refusal)
}

func answeringAsLast(
	stream probe.Stream,
	last probe.Disposition,
	refusal []probe.Disposition,
) probe.Stream {
	out := probe.Stream{Credential: stream.Credential}

	for _, outcome := range stream.Outcomes {
		switch {
		case decidesNothing(outcome.Disposition, refusal):
			outcome.Disposition = last
		case outcome.Disposition.Answered():
			last = outcome.Disposition
		}

		out.Outcomes = append(out.Outcomes, outcome)
	}

	return out
}
