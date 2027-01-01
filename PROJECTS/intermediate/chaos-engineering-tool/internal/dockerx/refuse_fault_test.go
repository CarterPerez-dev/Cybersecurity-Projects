/*
©AngelaMos | 2026
refuse_fault_test.go

Test that what one fault cannot use is still a good target for others

Tests:
  Each condition is refused with a reason and a fix, and Refuse() accepts it

Connects to:
  refuse_fault.go - has RefuseStop() and RefuseUnreadable(), the code under test
  secretfault_test.go - has the tests for RefuseSharedSecret()
  refuse_test.go - has acceptable()
*/

package dockerx

import "testing"

func TestAFaultCanBeRefusedOnATargetThatIsGoodForOthers(t *testing.T) {
	for predicate, each := range map[string]struct {
		edit   func(*Target)
		refuse func(Target) *Refusal
	}{
		PredicateAutoRemove: {
			func(t *Target) { t.AutoRemove = true }, RefuseStop,
		},
		PredicateFloatingPort: {
			func(t *Target) { t.FloatingPorts = []string{"8080/tcp"} },
			RefuseStop,
		},
		PredicateUnlimitedStop: {
			func(t *Target) { t.UnlimitedStop = true }, RefuseStop,
		},
		PredicateStartsAsRoot: {
			func(t *Target) { t.User = "root" }, RefuseUnreadable,
		},
	} {
		t.Run(predicate, func(t *testing.T) {
			target, guard := acceptable()
			target.User = "10001"
			if refusal := each.refuse(target); refusal != nil {
				t.Fatalf("an ordinary target was refused: %s", refusal.Reason)
			}

			each.edit(&target)

			if refusal := Refuse(target, guard); refusal != nil {
				t.Fatalf(
					"every fault is refused by %s, not only the one that has to",
					refusal.Predicate,
				)
			}

			refusal := each.refuse(target)
			if refusal == nil {
				t.Fatal("not refused")
			}
			if refusal.Predicate != predicate || refusal.Reason == "" ||
				refusal.Fix == "" {
				t.Fatalf("incomplete refusal: %+v", refusal)
			}
		})
	}
}
