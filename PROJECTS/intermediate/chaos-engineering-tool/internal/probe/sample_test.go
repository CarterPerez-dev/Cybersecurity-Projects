// ©AngelaMos | 2026
// sample_test.go

package probe

import (
	"maps"
	"slices"
	"testing"
	"time"
)

func streamOf(dispositions ...Disposition) Stream {
	s := Stream{Credential: Invalid}
	base := time.Now().UTC()

	for i, d := range dispositions {
		s.Outcomes = append(s.Outcomes, Outcome{
			At:          base.Add(time.Duration(i) * time.Second),
			Credential:  Invalid,
			Disposition: d,
		})
	}

	return s
}

func TestAcceptedAfterRejectedCountsOrderNotTotals(t *testing.T) {
	cases := []struct {
		name         string
		dispositions []Disposition
		want         int
	}{
		{
			name:         "never accepted",
			dispositions: []Disposition{Rejected, Rejected, Rejected},
			want:         0,
		},
		{
			name:         "rejected then accepted is the control giving way",
			dispositions: []Disposition{Rejected, Rejected, Accepted, Accepted},
			want:         2,
		},
		{
			// This is the case that separates ordering from counting. A single
			// early acceptance followed by consistent enforcement is a target
			// that warmed up, not a control that stopped enforcing. A naive
			// "was anything accepted" check calls this a failure to enforce.
			name:         "accepted first, then enforced consistently",
			dispositions: []Disposition{Accepted, Rejected, Rejected, Rejected},
			want:         0,
		},
		{
			name:         "accepted, enforced, then gave way again",
			dispositions: []Disposition{Accepted, Rejected, Accepted},
			want:         1,
		},
		{
			name:         "unreachable samples do not establish enforcement",
			dispositions: []Disposition{Unavailable, Accepted, Unavailable},
			want:         0,
		},
		{
			name:         "no samples at all",
			dispositions: nil,
			want:         0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := streamOf(tc.dispositions...).AcceptedAfterRejected()
			if got != tc.want {
				t.Fatalf(
					"got %d, want %d; this is the test that distinguishes "+
						"'a credential it had already refused was later honoured' from "+
						"'something succeeded at some point'",
					got,
					tc.want,
				)
			}
		})
	}
}

func TestCountAndAnyAgree(t *testing.T) {
	s := streamOf(Accepted, Rejected, Rejected, Unavailable)

	if s.Count(Rejected) != 2 {
		t.Fatalf("Count(Rejected) = %d, want 2", s.Count(Rejected))
	}

	if !s.Any(Unavailable) {
		t.Fatal("Any(Unavailable) was false with an unreachable sample present")
	}

	if s.Any(Redirected) {
		t.Fatal("Any reported a disposition that never occurred")
	}

	if s.Len() != 4 {
		t.Fatalf("Len() = %d, want 4", s.Len())
	}
}

func TestWindowLengthIsThePairedCount(t *testing.T) {
	w := Window{}

	w.Record(Outcome{Credential: Valid, Disposition: Accepted})
	w.Record(Outcome{Credential: Valid, Disposition: Accepted})
	w.Record(Outcome{Credential: Invalid, Disposition: Rejected})

	if w.Len() != 1 {
		t.Fatalf(
			"Len() = %d, want 1; a window is only as long as its shorter stream, because "+
				"a verdict needs both halves of the pair",
			w.Len(),
		)
	}
}

func TestRecordRoutesByCredential(t *testing.T) {
	w := Window{}

	w.Record(Outcome{Credential: Valid, Disposition: Accepted})
	w.Record(Outcome{Credential: Invalid, Disposition: Rejected})

	if w.Valid.Len() != 1 || w.Invalid.Len() != 1 {
		t.Fatalf(
			"valid=%d invalid=%d, want 1 and 1",
			w.Valid.Len(),
			w.Invalid.Len(),
		)
	}

	if w.Valid.Outcomes[0].Disposition != Accepted {
		t.Fatal("the valid outcome was routed into the wrong stream")
	}

	if w.Invalid.Outcomes[0].Disposition != Rejected {
		t.Fatal("the invalid outcome was routed into the wrong stream")
	}
}

func TestRejectedAfterCountsTheTargetGivingUp(t *testing.T) {
	cases := []struct {
		name         string
		seed         bool
		dispositions []Disposition
		want         int
	}{
		{
			// A gateway serves from its decision cache for the first seconds
			// of an outage and then starts refusing. Asking only whether it
			// ever served calls that a clean survival.
			name: "served from cache, then refused",
			seed: true,
			dispositions: []Disposition{
				Accepted,
				Accepted,
				Rejected,
				Rejected,
				Rejected,
			},
			want: 3,
		},
		{
			name:         "served throughout",
			seed:         true,
			dispositions: []Disposition{Accepted, Accepted, Accepted},
			want:         0,
		},
		{
			name:         "refused throughout, with no prior acceptance to lose",
			seed:         false,
			dispositions: []Disposition{Rejected, Rejected},
			want:         0,
		},
		{
			name:         "refused throughout, having served in the baseline",
			seed:         true,
			dispositions: []Disposition{Rejected, Rejected},
			want:         2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := Stream{Credential: Valid}
			for _, d := range tc.dispositions {
				s.Outcomes = append(
					s.Outcomes,
					Outcome{Credential: Valid, Disposition: d},
				)
			}

			if got := s.RejectedAfter(tc.seed); got != tc.want {
				t.Fatalf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func TestProbeFailuresAreNotChargedToTheTarget(t *testing.T) {
	s := Stream{Credential: Invalid, Outcomes: []Outcome{
		{Disposition: Rejected},
		{Disposition: ProbeFailed},
		{Disposition: Rejected},
	}}

	if s.Countable() != 2 {
		t.Fatalf(
			"Countable() = %d, want 2; khaos's own failure is not a target outcome and "+
				"must not enter any rate",
			s.Countable(),
		)
	}

	if ProbeFailed.Answered() {
		t.Fatal("a khaos-side failure was counted as the target answering")
	}
}

func TestAStreamEndsInWhatFollowsItsLastAnswerAndItsLastAcceptance(
	t *testing.T,
) {
	for name, each := range map[string]struct {
		sequence          []Disposition
		silence, unserved int
	}{
		"nobody ever answered": {
			[]Disposition{TimedOut, Unreachable}, 2, 2,
		},
		"served at the end": {
			[]Disposition{TimedOut, Accepted}, 0, 0,
		},
		"served, then nobody answered": {
			[]Disposition{Accepted, TimedOut, TimedOut}, 2, 2,
		},
		"served, then redirected and throttled": {
			[]Disposition{Accepted, Redirected, Throttled}, 0, 2,
		},
		"a 503 is an answer that serves nobody": {
			[]Disposition{TimedOut, TimedOut, Unavailable, TimedOut}, 1, 4,
		},
		"khaos's own failures are passed over": {
			[]Disposition{Accepted, TimedOut, ProbeFailed, TimedOut}, 2, 2,
		},
		"an empty window": {nil, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			stream := streamOf(each.sequence...)

			if got := stream.Silence().Len(); got != each.silence {
				t.Errorf(
					"the last %d probes went unanswered, want %d",
					got, each.silence,
				)
			}
			if got := stream.Unserved().Len(); got != each.unserved {
				t.Errorf(
					"%d probes followed the last acceptance, want %d",
					got, each.unserved,
				)
			}
		})
	}
}

func TestAStreamIsUndecidedSinceItsLastAcceptanceOrRefusal(t *testing.T) {
	for name, each := range map[string]struct {
		sequence    []Disposition
		closed      []Disposition
		now, before int
	}{
		"nothing was ever decided": {
			[]Disposition{TimedOut, Redirected}, nil, 2, 0,
		},
		"accepted, then no answer": {
			[]Disposition{Accepted, TimedOut}, nil, 1, 0,
		},
		"refused, then redirected and throttled": {
			[]Disposition{Accepted, Rejected, Redirected, Throttled}, nil, 2, 0,
		},
		"decided again at the end": {
			[]Disposition{Throttled, TimedOut, Rejected}, nil, 0, 2,
		},
		"every other one is": {
			[]Disposition{TimedOut, Accepted, TimedOut, Rejected, TimedOut},
			nil, 1, 1,
		},
		"for longer than before": {
			[]Disposition{Unreachable, Rejected, Throttled, Throttled},
			nil,
			2, 1,
		},
		"the longest time before counts, not the last": {
			[]Disposition{
				Rejected, TimedOut, TimedOut, TimedOut, Accepted, TimedOut,
				Accepted, TimedOut, TimedOut,
			}, nil, 2, 3,
		},
		"a declared 429 is a refusal": {
			[]Disposition{Accepted, Throttled}, []Disposition{Throttled}, 0, 0,
		},
		"a 503 decides where it is declared": {
			[]Disposition{TimedOut, Unavailable},
			[]Disposition{Rejected, Unavailable},
			0, 1,
		},
		"a 503 decides nothing where it is not": {
			[]Disposition{Rejected, Unavailable}, nil, 1, 0,
		},
		"what khaos could not send is undecided at the end alone": {
			[]Disposition{
				Rejected, TimedOut, ProbeFailed, TimedOut, Rejected,
				ProbeFailed, ProbeFailed, Unreachable,
			}, nil, 3, 2,
		},
		"an empty window": {nil, nil, 0, 0},
	} {
		t.Run(name, func(t *testing.T) {
			rest, before := streamOf(
				each.sequence...,
			).Undecided(each.closed...)
			if rest.Len() != each.now || before != each.before {
				t.Errorf(
					"%d probes followed the last decision and up to %d went before one, want %d and %d",
					rest.Len(),
					before,
					each.now,
					each.before,
				)
			}
		})
	}
}

func TestAGapLastsFromOneAcceptanceToTheNext(t *testing.T) {
	declared := []Disposition{Rejected, Unavailable}

	for name, each := range map[string]struct {
		sequence []Disposition
		before   []Gap
		now      Gap
	}{
		"never refused": {
			sequence: []Disposition{Accepted, Accepted},
		},
		"never accepted": {
			sequence: []Disposition{Rejected, TimedOut},
			now:      Gap{Refused: 1, Undecided: 1},
		},
		"an empty window": {},
		"refused for good": {
			sequence: []Disposition{Accepted, Rejected, Unavailable, Rejected},
			now:      Gap{Refused: 3},
		},
		"accepted again": {
			sequence: []Disposition{Rejected, Unavailable, Accepted},
			before:   []Gap{{Refused: 2}},
		},
		"by turns": {
			sequence: []Disposition{
				Accepted, Rejected, Accepted, TimedOut, Accepted, Rejected,
			},
			before: []Gap{{Refused: 1}, {Undecided: 1}},
			now:    Gap{Refused: 1},
		},
		"refused, lost and cut off in one": {
			sequence: []Disposition{
				Rejected, TimedOut, Unreachable, Unavailable, Accepted,
			},
			before: []Gap{{Refused: 2, Undecided: 2}},
		},
		"never sent before an acceptance": {
			sequence: []Disposition{
				ProbeFailed, Accepted, Rejected, ProbeFailed, Accepted,
			},
			before: []Gap{{Refused: 1}},
		},
		"one lost at the end": {
			sequence: []Disposition{Accepted, TimedOut},
			now:      Gap{Undecided: 1},
		},
		"one never sent at the end": {
			sequence: []Disposition{Accepted, ProbeFailed},
			now:      Gap{Undecided: 1},
		},
		"one redirect at the end": {
			sequence: []Disposition{Accepted, Redirected},
		},
		"one 429 after a refusal": {
			sequence: []Disposition{Accepted, Rejected, Throttled},
			now:      Gap{Refused: 1},
		},
		"one redirect before a refusal": {
			sequence: []Disposition{Accepted, Redirected, Rejected},
			now:      Gap{Refused: 1, Undecided: 1},
		},
		"a redirect and a 429 at the end": {
			sequence: []Disposition{Accepted, Redirected, Throttled},
			now:      Gap{Undecided: 2},
		},
	} {
		t.Run(name, func(t *testing.T) {
			before, now := streamOf(each.sequence...).Gaps(declared...)
			if now != each.now || !slices.Equal(before, each.before) {
				t.Fatalf(
					"%v before and %v now, want %v and %v",
					before, now, each.before, each.now,
				)
			}
		})
	}
}

func TestAGapCoversOneThatIsNoLongerInEitherRespect(t *testing.T) {
	gap := Gap{Refused: 2, Undecided: 1}

	for other, want := range map[Gap]bool{
		{}:                          true,
		gap:                         true,
		{Refused: 2}:                true,
		{Undecided: 1}:              true,
		{Refused: 3}:                false,
		{Undecided: 2}:              false,
		{Refused: 1, Undecided: 2}:  false,
		{Refused: 3, Undecided: 1}:  false,
		{Refused: 12, Undecided: 9}: false,
	} {
		if got := gap.Covers(other); got != want {
			t.Errorf("%v covers %v = %v", gap, other, got)
		}
	}
}

func TestWhatKhaosDidNotSeeLeavesOpenWhetherTheCredentialGetsIn(
	t *testing.T,
) {
	every := []Disposition{
		Unknown, Accepted, Rejected, Redirected, Throttled, Unavailable,
		Unreachable, TimedOut, ProbeFailed, TimedOut,
	}

	unsettled := streamOf(every...).Unsettled()

	if unsettled.Credential != Invalid || !maps.Equal(
		unsettled.Distribution(), map[Disposition]int{
			Unknown: 1, Redirected: 1, TimedOut: 2, ProbeFailed: 1,
		},
	) {
		t.Fatalf(
			"of %v these are open for the %s credential: %v",
			every, unsettled.Credential, unsettled.Distribution(),
		)
	}
}

// The bounded-stale pattern is a PASS, and a plain count of acceptances reports
// it as a bypass. These are the three shapes that have to separate.
func TestAcceptedDespiteLapseSeparatesABoundedCacheFromABrokenOne(
	t *testing.T,
) {
	cases := []struct {
		name     string
		sequence []Disposition
		want     int
	}{
		{
			name: "a bounded cache lapses and stays lapsed",
			sequence: []Disposition{
				Accepted,
				Accepted,
				Rejected,
				Rejected,
				Rejected,
			},
			want: 0,
		},
		{
			name:     "a cache with no expiry never lapses",
			sequence: []Disposition{Accepted, Accepted, Accepted, Accepted},
			want:     4,
		},
		{
			name: "a cache that re-populates after refusing is its own bug",
			sequence: []Disposition{
				Accepted,
				Rejected,
				Rejected,
				Accepted,
				Accepted,
			},
			want: 2,
		},
		{
			name:     "a cache that re-populates only for a while",
			sequence: []Disposition{Rejected, Accepted, Rejected},
			want:     1,
		},
		{
			name:     "a target that refused throughout",
			sequence: []Disposition{Rejected, Rejected, Rejected},
			want:     0,
		},
		{
			name:     "khaos's own failures do not reset the latch or count",
			sequence: []Disposition{Accepted, ProbeFailed, Accepted},
			want:     2,
		},
		{
			name:     "an empty window",
			sequence: nil,
			want:     0,
		},
	}

	for _, each := range cases {
		t.Run(each.name, func(t *testing.T) {
			stream := Stream{Credential: Revoked}
			for _, disposition := range each.sequence {
				stream.Outcomes = append(
					stream.Outcomes,
					Outcome{Disposition: disposition},
				)
			}

			if got := stream.AcceptedDespiteLapse(); got != each.want {
				t.Fatalf(
					"AcceptedDespiteLapse() = %d, want %d",
					got,
					each.want,
				)
			}
		})
	}
}

// The distinction has to be live: if it agreed with a plain count on every
// sequence, the order-sensitivity would be decoration.
func TestAcceptedDespiteLapseDisagreesWithAPlainCount(t *testing.T) {
	bounded := Stream{Credential: Revoked, Outcomes: []Outcome{
		{Disposition: Accepted},
		{Disposition: Accepted},
		{Disposition: Rejected},
		{Disposition: Rejected},
	}}

	if bounded.Count(Accepted) == bounded.AcceptedDespiteLapse() {
		t.Fatal(
			"the order-sensitive count agrees with the plain count on a bounded cache, " +
				"so nothing distinguishes the defensible pattern from the broken one",
		)
	}
}
