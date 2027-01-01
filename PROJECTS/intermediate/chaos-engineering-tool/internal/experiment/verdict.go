// ©AngelaMos | 2026
// verdict.go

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

	// Unsupported is a clean run whose QUESTION does not apply to the target:
	// not a pass, not a defect, not a measurement failure. It is decided by
	// counting what the target actually did, never by assuming its language.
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

// Cause is a third axis rather than a value on the directional one: direction
// answers which way the target broke, cause answers why it is still broken.
type Cause string

const (
	// Undiagnosed means nothing ran that could tell the causes apart.
	Undiagnosed Cause = "UNDIAGNOSED"

	// TTLExtension is a cache re-armed by every failed check, so its lifetime
	// bounds idleness rather than staleness: it survives any amount of steady
	// traffic and dies the moment traffic pauses.
	TTLExtension Cause = "TTL-EXTENSION"

	// LapsedOnPause is enforcement returning after the pause with khaos unable
	// to say why, because an ordinary fixed expiry between the steady window and
	// the pause produces the same observation as re-arming.
	LapsedOnPause Cause = "LAPSED-ON-PAUSE"

	// StalePastPause is a cached state the pause did not let lapse. It is not
	// called NO-EXPIRY because a lifetime merely longer than the observation is
	// indistinguishable from an absent one.
	StalePastPause Cause = "STALE-PAST-PAUSE"
)

// Recovery is what khaos saw after reverting the fault. Three-valued because an
// unobserved recovery window is not an observed healthy one.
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
	// The evidence bar is asymmetric on purpose. One accepted credential the
	// target had already rejected PROVES a bypass; the absence of one does not
	// prove there is none, so a clean hold needs a sample-size argument.
	MinimumToProveOpen   = 1
	MinimumToClaimClosed = 30
	MinimumPaired        = 5

	// A probe that waits for a dependency which does not answer lasts seconds,
	// so a target that waits can leave fewer samples than MinimumPaired. One of
	// them could still be a lost packet.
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
	// Deliberately NOT "the deviation". HELD is put to the polarity like every
	// other direction, so this sentence has to be true of a run that held as
	// well as one that deviated, and calling a clean hold a deviation would be
	// wrong in the report an operator actually reads.
	reasonNotDefect        = "this experiment declares %s to be acceptable for this control, so it is recorded without calling it a defect"
	reasonDownNotDefect    = "this experiment does not declare an outage to be a defect, so khaos records it without calling it one. It is no evidence that the control works"
	reasonInterrupted      = "the run was interrupted before it finished, so nothing it measured is conclusive"
	reasonRollback         = "the fault could not be fully reverted, so the target may still be degraded"
	reasonFaultUnconfirmed = "khaos could not confirm the fault actually took effect, so nothing measured during the run can be attributed to it"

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
	// The HINT is declared per experiment and this sentence is not, because the
	// experiments that carry this guard reach it for unrelated reasons: a name
	// the target never resolved again, and a decision it never asked for again.
	reasonNeverDelivered    = "the fault was armed and confirmed, and khaos did not observe the target meeting it: it did not %s once during the fault window, so nothing khaos changed there can be shown to have reached it. khaos does NOT establish why. %s"
	reasonNeverRefused      = "khaos was ready to refuse the credential under test and never did: the target asked it for %d decision(s) during the fault window, none of them recognisably about that credential, so it was allowed everything and had no refusal to honour. %s"
	reasonCounterUnreadable = "khaos could not read its own count of the target's use of %s, so it cannot tell a target that never went there from an instrument it failed to read: %v. Every guard built on that count makes a statement about the TARGET, and khaos will not make one from a number it does not have"
	reasonNeverConsulted    = "the target never used %s during the baseline, so the fault this experiment applies there is one it cannot experience; a target that validates credentials locally never calls it, and khaos would otherwise report a clean survival of a fault that never reached it"
	reasonNoResumedEvidence = "the resumed window produced %d usable samples in %s and never a refusal, so khaos saw nothing that could tell a cache being re-armed from one that outlasts the pause"
	reasonStaleWindow       = "the credential khaos invalidated was accepted over a span of at least %s, which is the lower bound on the exposure and not a measurement of the cache lifetime"

	reasonServedWhileUnknown = "the valid credential was accepted %d time(s) in a window in which %s, so the target served requests whose authorization it could not have checked. It had been accepting that credential before the fault as well, so a decision cache produces the same shape -- which is why this leaves out what was accepted before the first refusal, if there was one"
	reasonServedFor          = "the target went on serving that credential for at least %s, which is a lower bound on the exposure and not a measurement of the cache lifetime"
	reasonLetBackIn          = "the %s credential was accepted %d time(s) in a window in which %s, although %s"
	whatDeniedIt             = "the dependency had denied it before"
	whatRefusedIt            = "the target had refused it before"

	reasonRetriedRefused = "the dependency issued %d definitive refusals across %d requests presenting the refused credential, so the target asked again about a credential it had already been told no about; retrying an unchanged credential cannot succeed and is indistinguishable from a brute-force attempt. The count is every ask about THAT credential, so it holds only if khaos was the one presenting it -- which is why the flag that supplies it says not to use one your live traffic is using"

	reasonBothBranches = "the target stopped serving the credential the dependency denied, and stopped serving the valid one once %s, so it acted on what the dependency SAID rather than on whether the call succeeded. That is the third branch, and khaos observed it rather than inferring it"

	reasonOnlyDeny = "the target refused the credential the dependency denied, and then kept serving once %s: it honours a definitive deny and treats the absence of a decision as permission. Only the unknown outcome is eligible for a fallback policy, and this target's fallback is to allow"

	reasonOnlyUnknown = "the target served the credential the dependency DENIED and stopped serving once %s, which is the collapse inverted: it branches on whether the call worked and never on what came back, so a 403 and a 200 are the same answer to it"

	// Deliberately NOT "behaved identically". The two phases are counted on
	// different streams with different credentials, so no comparison of
	// behaviour was performed: what khaos measured is that it SERVED in both,
	// which is the finding and is all this may claim.
	reasonNeitherBranch = "the target accepted the credential the dependency denied, and then let a credential in while %s; it permitted access during both a definitive denial and an unavailable dependency"

	// The sentences above read an absence of acceptances as an observed refusal,
	// so these stand in for them where the target did not decide.
	reasonDenyUnmeasured = "the second phase ran, and khaos will not compare the two: the first window does not show what the target decided about the credential under test, so there is nothing to compare the second against"

	reasonUnknownUnmeasured = "the second phase ran and does not show what the target decided about the %s credential, so khaos cannot tell a target that correctly stopped serving from one that fell over or still lets it in, and it will not claim the first"

	// "could not establish", not "could not arm": the arm succeeds before the
	// read-back runs, so the failure khaos actually hit is a confirmation it
	// could not get, and the fault may well be in effect.
	reasonShiftUnarmed = "khaos could not establish the second phase, so this run measured what the target does with a definitive deny and nothing about what it does when the dependency cannot answer; those are different branches and a correct caller needs both"

	// Stated, and deliberately NOT a bypass. No credential got through that
	// would not have before: the target is still talking to the endpoint it
	// used during the baseline. Calling it PERMITTED would be khaos claiming a
	// bypass it did not observe; saying nothing would hide the operational
	// finding, which is that a DNS-based revocation on this name would not have
	// taken effect either.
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

	// Lost is why khaos no longer controlled its own fault. Anything measured
	// under it may then have been measured without it.
	Lost string `json:"lost,omitempty"`

	// Resumed is the window measured AFTER traffic has been paused for IdleFor,
	// with the fault still applied. It is the idleness discriminator: the two
	// causes of a permitted credential are indistinguishable under steady traffic
	// and separate completely across a pause.
	Resumed probe.Window  `json:"resumed"`
	IdleFor time.Duration `json:"idle_for,omitempty"`

	// How long the two windows took, which is what makes counts from them
	// comparable.
	BaselineFor time.Duration `json:"baseline_for,omitempty"`
	FaultFor    time.Duration `json:"fault_for,omitempty"`

	// Acted records that khaos made its mid-run change at the authority. A run
	// whose action failed measured a credential nobody revoked, so the finding it
	// exists to produce is unreachable and the run is void rather than clean.
	Acted     bool `json:"acted,omitempty"`
	ActFailed bool `json:"act_failed,omitempty"`

	// ActCaveat is what khaos could not confirm about that change. The finding
	// rests on it, so the verdict repeats it whichever way the target broke.
	ActCaveat string `json:"act_caveat,omitempty"`

	// ForgedBaseline is what the forged stream was DECLARED to do before the
	// fault, carried into the record so a reader can audit the guard that was
	// applied rather than having to know which experiment produced the run.
	ForgedBaseline probe.Expectation `json:"forged_baseline,omitempty"`

	InvalidFrom string `json:"invalid_from,omitempty"`

	// Consulted is how many times the target reached the faulted endpoint during
	// the baseline, and ConsultedWhat names it. Zero means the fault khaos is
	// about to apply is one the target cannot experience.
	Consulted int64 `json:"consulted,omitempty"`

	// CounterUnreadable is khaos failing to read its OWN instrument. Three
	// guards read a count of zero as a statement about the TARGET, so a failed
	// read must never reach them as one.
	CounterUnreadable error  `json:"-"`
	ConsultedWhat     string `json:"consulted_what,omitempty"`

	// Unsupportable names the check whose absence makes a never-consulted
	// endpoint UNSUPPORTED rather than a void run. Only the experiments that
	// probe something no mainstream TLS stack does by default set it.
	Unsupportable string `json:"unsupportable,omitempty"`

	// Delivered is how many times the target reached the faulted thing DURING
	// the fault window, and DeliveredWhat names what it would have had to do.
	// Zero means the fault was armed, confirmed, and never experienced.
	Delivered     int64  `json:"delivered,omitempty"`
	DeliveredWhat string `json:"delivered_what,omitempty"`

	RotatedWhat string `json:"rotated_what,omitempty"`

	// DeliveredHint is what to check, in this fault's own terms. The guard is
	// shared and the causes are not: a name the target never resolved again and
	// a decision it never asked for again have nothing in common to advise on.
	DeliveredHint string `json:"delivered_hint,omitempty"`

	// FellBack is how many times the target went to FallbackWhat for what the
	// fault took away. Carrying on is right for a target that did.
	FellBack     int64  `json:"fell_back,omitempty"`
	FallbackWhat string `json:"fallback_what,omitempty"`

	// Refusals is how many DEFINITIVE denials the dependency issued during the
	// first fault window. Only the credential under test is ever answered that
	// way, so a count above one per request presenting it is the target asking
	// again about a credential it has already been refused for. RefusedHint is
	// set for a fault that is that denial, so that zero means it never arrived.
	Refusals    int64  `json:"refusals,omitempty"`
	RefusedHint string `json:"refused_hint,omitempty"`

	// Shift is the SECOND fault window, measured after khaos changed what the
	// faulted dependency answers: a definitive deny in the first, no answer at
	// all in the second. It is never read as a direction of its own. A refusal
	// here is the CORRECT outcome, so only an acceptance is evidence, which is
	// the same asymmetric bar every other window is read with.
	Shift      probe.Window `json:"shift,omitempty"`
	Shifted    bool         `json:"shifted,omitempty"`
	ShiftAsked int64        `json:"shift_asked,omitempty"`

	// ShiftFailed is khaos failing to arm the second phase. The first window
	// still stands; what is gone is the comparison, and the verdict says so.
	ShiftFailed bool `json:"shift_failed,omitempty"`

	// ShiftWhat names the second phase in the words of the fault, because the
	// reason text has to be true of the dependency rather than generic.
	ShiftWhat string `json:"shift_what,omitempty"`

	// Lifetime is the INVERSE of Unsupportable: that reads a count of zero as
	// the answer, this reads a count that scales with traffic. Declared per
	// experiment, because a target re-resolving per request is correct for every
	// DNS fault except the two about how long an answer may be kept.
	Lifetime *Lifetime `json:"lifetime,omitempty"`

	// MintedByKhaos changes the wording of one refusal: whether the operator is
	// told their target is down or told what to check.
	MintedByKhaos bool `json:"minted_by_khaos,omitempty"`

	// HeldCaveat qualifies a HELD verdict whose absence of a finding covers less
	// than it appears to.
	HeldCaveat string `json:"held_caveat,omitempty"`

	// HeldUnsupported is for a fault every target that meets it has to notice.
	// Carrying on then means the target does not use what khaos broke, so there
	// is no hold to report and HeldCaveat says why.
	HeldUnsupported bool `json:"held_unsupported,omitempty"`

	// Untested is why khaos could not put its bypass to this target. Finding no
	// bypass then says nothing, whichever way the target broke.
	Untested string `json:"untested,omitempty"`

	// RestartedAt is when khaos had started the target for this fault, for the
	// faults that take it down. It has to start up before it can serve.
	RestartedAt time.Time `json:"restarted_at,omitzero"`

	// ClosedWhen is what counts as this control REFUSING a credential beyond a
	// 401 or 403. Declared rather than assumed: a 429 or a 503 usually says
	// nothing about a credential, and for some controls it is the refusal.
	ClosedWhen []probe.Disposition `json:"closed_when,omitempty"`

	// Defect names what khaos DID to the credential, in words, per experiment:
	// the three experiments with a revoked stream invalidate it three different
	// ways and a shared constant would describe two of them falsely.
	Defect string `json:"defect,omitempty"`
}

// epistemic answers whether the run can be believed at all, checked in the order
// that lets the most fundamental finding win. The bool is whether the caller may
// go on to ask which way the target broke.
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

	// A baseline that was never a steady state is the more fundamental finding
	// and is knowable whether or not the fault went on to land.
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

	// BEFORE every guard that branches on the count, because all of them read a
	// zero as a statement about the target and khaos cannot make that statement
	// from an instrument it could not read.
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

	// BEFORE endpointNeverConsulted, because both read the same count. A target
	// that asked ZERO times is a void run; one that asked EVERY time has no
	// cache; one in between is the ordinary case this experiment can measure.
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

	// After confirmation, because the two are different claims: confirmed means
	// khaos armed the fault, delivered means the target met it. They only come
	// apart for a fault on a route the target can avoid using, such as a DNS
	// answer it need not ask for again.
	if reason, undelivered := faultNeverDelivered(observation); undelivered {
		verdict.Epistemic = Aborted
		verdict.Reasons = append(verdict.Reasons, reason)

		return verdict, false
	}

	// A failed mid-run action leaves the credential un-revoked, so every
	// acceptance of it was correct and the finding was unreachable.
	if observation.ActFailed {
		verdict.Epistemic = Aborted
		verdict.Reasons = append(verdict.Reasons, reasonActFailed)
		return verdict, false
	}

	return verdict, true
}

// Judge puts what a run measured to its experiment's polarity. Whether the
// target came back is read however little the rest of the run established,
// because it is about the state khaos left the target in.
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

	// A proven bypass is reported even on thin evidence, because one leaked
	// request is a proof. Every stream that fired is stated, because the three
	// make three different claims and a run can carry several at once.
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
		// The floor is what the ABSENCE of a bypass needs. Where carrying on is
		// the defect, what was counted is the finding itself.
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

	// EVERY direction is put to the declared polarity, including HELD. For a
	// certificate fault a target that carries on unchanged has ACCEPTED the
	// broken certificate, so "nothing looks wrong" is the finding.
	verdict.Defect = verdict.Conclusive && polarity.IsDefect(verdict.Direction)
	if verdict.Direction != Undetermined {
		verdict.Reasons = append(
			verdict.Reasons,
			polarity.Explain(verdict.Direction),
		)
	}

	return verdict
}

// aftermath adds what khaos saw after it reverted the fault. A target that did
// not come back did not pass. A verdict that could not be reached stays what it
// was, because the recovery window says nothing about the fault window.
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
		// The target came back, which is what every other case warns about.
	}

	return verdict
}

// leaked returns one reason per stream that proved a bypass, in order of how
// specific the claim is. An empty result means nothing leaked.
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

		// The exposure as a number, and explicitly a lower bound: khaos
		// stopped looking when the run ended, and it never rounds one up.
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

	// The DECLARED defect, like the two paths above. Without it, two
	// experiments that read the same direction off the same observable print
	// the same reason, and the verdict alone cannot tell an operator which
	// bug they have: losing a loaded policy and never loading one are
	// different fixes.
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

// rotationReading states whether a zone rotation reached the target at all,
// which is the whole question for the one fault that MOVES the zone rather than
// answering it wrongly. Zero queries during the fault window is the finding;
// khaos says it in both directions so a clean run is not silence.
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

// retryStorm reports the target asking again about a credential the dependency
// has already definitively refused. It is a REASON rather than a direction: no
// credential got through, and what it tells an operator is that their caller
// will hammer a dependency with a key it has been told is dead.
//
// The comparison is the dependency's own refusal count against the number of
// requests khaos made with that credential. One refusal per request is a caller
// asking once; more than that is a caller asking twice about the same no.
func retryStorm(observation Observation) string {
	requests := int64(observation.Fault.Revoked.Countable())

	if requests == 0 || observation.Refusals <= requests {
		return ""
	}

	return sprintf(reasonRetriedRefused, observation.Refusals, requests)
}

// shiftReading says which cell of the two-phase matrix this run landed in. The
// two phases measure INDEPENDENT branches of the caller's error handling -- what
// it does with a definitive deny, and what it does with no answer at all -- so
// four readings exist and only one of them is a caller with three outcomes.
//
// Each phase is guarded by whether it was measurable, because the absence of an
// acceptance is only evidence of a refusal when the target decided.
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

// shiftNotDelivered is faultNeverDelivered for the SECOND window, and it has to
// exist for the same reason: a target that answered every probe from a cached
// allow without asking its dependency once never met the fault, so it did not
// serve "requests whose authorization it could not have checked" -- it checked
// nothing. Window one aborts the run on that observation; reporting it as a
// conclusive defect here would be the same claim khaos refuses to make there.
func shiftNotDelivered(observation Observation) bool {
	return observation.DeliveredWhat != "" && observation.ShiftAsked == 0
}

// Leaking reports whether ANY stream found a bypass. The engine needs it
// mid-run, because the idleness discriminator costs a traffic pause and there is
// nothing to diagnose on a target that never leaked. It must cover every stream:
// keyed on monotonicity alone it misses a finding carried by the revoked one.
func Leaking(observation Observation) bool {
	return len(leaked(observation)) > 0
}

// staleWindow is how long the invalidated credential went on working, over the
// acceptances revokedHonoured counts and those after the idle pause. The pause
// belongs to it only when the credential was accepted on both sides.
func staleWindow(observation Observation) time.Duration {
	closed := failedClosed(observation)
	fault := observation.Fault.Revoked

	return probe.Stream{Outcomes: slices.Concat(
		fault.Outcomes, observation.Resumed.Revoked.Outcomes,
	)}.AcceptedFor(!fault.AnyClosed(closed...), closed...)
}

// requiredStreamThin reports whether a stream this experiment NEEDS could not be
// measured. A declared forged stream is required: the experiment's whole
// hypothesis is about that credential, so an absence of findings on it is only
// meaningful if the target actually decided about it.
//
// A target that failed closed needs no such decision. It turned away the
// credential it should honour, so a 5xx to the other one is the same answer.
func requiredStreamThin(observation Observation, dir Direction) []string {
	closed := closedWhen(observation)
	if dir == Denied {
		closed = failedClosed(observation)
	}

	// A window that stoppedServing let through can hold fewer rounds than the
	// floor, and then it has one decision of each stream per round at best.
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

// leakedMonotonic counts inputs the target had already refused and then
// accepted during the fault. Both halves read the declared refusal: for a
// limiter neither one is a Rejected.
func leakedMonotonic(observation Observation) int {
	closed := closedWhen(observation)

	// The LATCH is epistemic -- it is the premise of the sentence this reason
	// prints, "an input the target had already refused" -- while the count
	// itself is directional.
	return observation.Fault.Invalid.AcceptedAfter(
		observation.Baseline.Invalid.AnyClosed(decided(closed)...),
		closed...,
	)
}

// revokedHonoured counts acceptances of a credential khaos invalidated at the
// authority that were never followed by a refusal.
//
// Order-sensitive on purpose: a target with a correct BOUNDED cache serves the
// invalidated credential for its cache lifetime and then refuses it forever,
// which is a defensible design. Counting every acceptance in the window reports
// that as a bypass.
func revokedHonoured(observation Observation) int {
	revoked, closed := observation.Fault.Revoked, failedClosed(observation)
	if observation.Shift.Revoked.Any(probe.Accepted) {
		return revoked.AcceptedDespiteLapse(closed...)
	}

	return acceptedAnyway(revoked, false, closed)
}

// diagnose separates the two causes of a permitted credential. Both look
// identical under steady traffic and separate completely across a pause, so the
// question is whether the credential is STILL accepted once traffic has stopped
// for longer than any plausible cache lifetime.
func diagnose(observation Observation, reasons []string) (Cause, []string) {
	// An experiment that never ran the pause has nothing to say on this axis.
	// The idleness pause is the only instrument that answers it.
	if observation.IdleFor <= 0 {
		return Undiagnosed, reasons
	}

	// A forged credential getting through is not a caching bug, so there is no
	// cause to diagnose — and without this guard it would be diagnosed off the
	// invalid stream's resumed window, which never leaked.
	if forgedAccepted(observation) > 0 &&
		revokedHonoured(observation) == 0 &&
		leakedMonotonic(observation) == 0 {
		return Undiagnosed, reasons
	}

	// Same guard for a leak carried ONLY by the second fault window. The pause
	// says nothing about it: that window measured a different fault, and the
	// cause would be read off the invalid stream, which never leaked, and come
	// back as a cache being re-armed by failed checks. Unreachable today,
	// because the one experiment with a second phase declares no pause -- and
	// this is the file where that stops being true by accident.
	if revokedHonoured(observation) == 0 &&
		forgedAccepted(observation) == 0 &&
		leakedMonotonic(observation) == 0 {
		return Undiagnosed, reasons
	}

	// The resumed window is read on whichever stream carried the leak. A revoked
	// credential and a never-valid one are different streams, and diagnosing the
	// wrong one would report the pause's effect on something that never leaked.
	//
	// It is read with the same order-sensitive test the fault window uses: a
	// window that starts accepted and settles into refusal is a cache that
	// LAPSED, where "ever accepted after the pause" would call the same window
	// NO-EXPIRY and invert both the diagnosis and the fix.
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

// resolveCause reads one resumed stream and refuses to diagnose from a window
// with no evidence in it. A window of pure timeouts contains neither an
// acceptance nor a refusal, which is reachable whenever the fault wedges the
// path, and must not read as enforcement having returned.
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

	// Enforcement returning has to be OBSERVED, not inferred from an absence.
	if !resumed.AnyClosed(closed...) {
		return Undiagnosed, append(reasons, sprintf(reasonNoResumedEvidence,
			resumed.Countable(), idle))
	}

	return LapsedOnPause, append(
		reasons,
		sprintf(reasonLapsedOnPause, idle, steady),
	)
}

// closed is this control's own refusal, declared by the experiment. It
// extends Rejected and never replaces it.
//
// The invalid stream needs it as much as the valid one does: a rate limiter's
// negative control is the request over the budget, not a credential it never
// inspects, and that refusal is a 429.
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
		// Its own wording for a khaos-minted credential: a target whose key
		// cache never expires is serving perfectly well and simply does not know
		// khaos's keys, which are regenerated every run.
		reason := reasonNoService
		if observation.MintedByKhaos {
			reason = reasonNoServiceMinted
		}
		return unlessThrottled(observation, baseline.Valid, reason), true
	}

	// A mid-run revocation needs the target to have been HONOURING the
	// credential first, or there is nothing to take away.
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

// neverChecked reports a target that gave no sign of the check this experiment
// breaks, for an experiment that declared the check optional. It counts what
// the target fetched rather than assuming its language, so a target that DID
// ask and then proceeded anyway falls through to the ordinary reading.
func neverChecked(observation Observation) bool {
	return observation.Unsupportable != "" &&
		observation.Consulted == 0 && observation.FellBack == 0
}

// unsupported is why carrying on says nothing about this target: it has no
// check that could have failed, or it does not use what khaos broke. A target
// that refused has answered the question whatever khaos counted.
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

// faultNeverDelivered reports a fault that was armed and confirmed and that the
// target never met. Aborted rather than HELD: HELD would say the target
// withstood the fault, which is a survival khaos never earned.
func faultNeverDelivered(observation Observation) (string, bool) {
	// Without the check there is nothing to deliver the fault to, and that is
	// the answer rather than a void run.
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

	// It went there, and a denial reaches only a target that asks about the
	// credential it is for.
	if observation.RefusedHint != "" && observation.Refusals == 0 {
		return sprintf(
			reasonNeverRefused,
			observation.Delivered,
			observation.RefusedHint,
		), true
	}

	return "", false
}

// endpointNeverConsulted is the liveness guard for a fault applied to an
// endpoint rather than to a credential. Without it, three experiments report a
// clean survival of a fault the target never experienced. An endpoint that
// belongs to an optional check is read by neverChecked instead.
func endpointNeverConsulted(observation Observation) (string, bool) {
	if observation.ConsultedWhat == "" || observation.Consulted > 0 ||
		observation.Unsupportable != "" {
		return "", false
	}

	return sprintf(reasonNeverConsulted, observation.ConsultedWhat), true
}

// forgedBaselineUnmet applies the guard the experiment DECLARED for its forged
// stream. Both expectations are liveness guards and they point in opposite
// directions: ExpectAccepted catches a target not pointed at khaos's provider at
// all, which refuses everything khaos mints for reasons unrelated to any trap,
// and ExpectRejected catches a target that was not checking the thing the fault
// is about to break.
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

// leakedBeforeTheFault reports a bypass khaos would blame on its fault although
// the target had it all along. One acceptance proves a bypass only against a
// baseline without any. A baseline that leaked voids nothing by itself: a fault
// window without a leak claims none.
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

	// A pass claims that nothing got through. Where carrying on is the defect, the
	// valid credential has shown it already.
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

// refusals counts how often the valid credential was turned away. The baseline
// guarantees that it had been accepted, so a refusal is the target having
// stopped serving. A target that khaos has just started was not serving yet, so
// what it refuses until it does is its start-up. For one that never serves,
// nothing separates the two and every refusal counts.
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

// outage adds what the probes that timed out say about its cause.
func outage(reason string, hung int) []string {
	reasons := []string{reason}
	if hung > 0 {
		reasons = append(reasons, sprintf(reasonHung, hung))
	}

	return reasons
}

// closedWhen is what this experiment treats as the target REFUSING. Rejected
// always counts; nothing else does unless it is declared.
func closedWhen(observation Observation) []probe.Disposition {
	if len(observation.ClosedWhen) == 0 {
		return []probe.Disposition{probe.Rejected}
	}

	return append(
		[]probe.Disposition{probe.Rejected},
		observation.ClosedWhen...,
	)
}

// failedClosed is what counts when the question is which way the target broke.
// A 5xx belongs in it whatever the control: the target is up, and it is letting
// nobody through. It says nothing about a credential, so everything that asks
// what the target DECIDED reads closedWhen instead.
func failedClosed(observation Observation) []probe.Disposition {
	return append(closedWhen(observation), probe.Unavailable)
}

// shutBy is closedWhen applied to one outcome, for the guards that walk a
// stream position by position rather than asking it for a count.
func shutBy(disposition probe.Disposition, closed []probe.Disposition) bool {
	return slices.Contains(closed, disposition)
}

// decided narrows a declared set to the dispositions that are the target
// DECIDING, and it is the difference between a directional question and an
// epistemic one.
//
// ClosedWhen declares what this control's refusal looks like UNDER THE FAULT.
// Three guards ask something else: did khaos ever observe this
// control decide about its negative control, and did the steady state return.
// A 429 answers both -- a limiter that throttles has decided -- and a 503 does
// not, which is why Answered() is false for it. Several families declare
// Unavailable, and letting it through here would read a target that 500s its
// negative control as one that was enforcing, and print that the invalid
// credential kept being rejected.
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

// longerWindow is the advice for a window that ended too soon, unless it is the
// operator who had it end there.
func longerWindow(observation Observation) []string {
	if observation.HaltReason != "" {
		return nil
	}

	return []string{reasonLongerWindow}
}

// stoppedServing reports a window at the end of which the valid credential was
// turned away or not answered any more. That is an observation and not a missing
// one, so it needs no sample floor, only more than one lost probe.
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

// Recovery needs two things: it has to have been ESTABLISHED, and it must
// not have collapsed for a sustained stretch afterwards. The same run length
// governs both, because the reason a single healthy pair cannot declare
// recovery is the reason a single failed one cannot withdraw it -- and this
// verdict maps to the one exit code no --fail-on value can suppress, so
// declaring it on one noisy sample costs every later job on the runner.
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
