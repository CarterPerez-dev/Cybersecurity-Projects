// ©AngelaMos | 2026
// predicate.go

package alerts

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/google/cel-go/cel"
	celenv "github.com/google/cel-go/common/env"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
)

const (
	predicateVariable       = "event"
	predicateAlways         = "true"
	predicateMaxNesting     = 2
	predicateCostLimit      = 5_000
	predicateInterruptEvery = 100
	predicateTimeout        = 50 * time.Millisecond
	regexFunction           = "matches"
)

// matches() compiles and runs a pattern inside one call. Neither the cost
// limit nor the timeout can stop that call, so predicates cannot use it.
var predicateEnv = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewCustomEnv(
		cel.StdLib(cel.StdLibSubset(
			celenv.NewLibrarySubset().AddExcludedFunctions(
				celenv.NewFunction(regexFunction),
			),
		)),
		cel.Variable(predicateVariable, cel.DynType),
		cel.ASTValidators(
			cel.ValidateComprehensionNestingLimit(predicateMaxNesting),
		),
	)
})

func compilePredicate(predicate string) (cel.Program, error) {
	if predicate == "" {
		predicate = predicateAlways
	}
	env, err := predicateEnv()
	if err != nil {
		return nil, fmt.Errorf("cel env: %w", err)
	}
	ast, issues := env.Compile(predicate)
	if err := issues.Err(); err != nil {
		return nil, err
	}
	result := ast.OutputType()
	if !result.IsExactType(cel.BoolType) && !result.IsExactType(cel.DynType) {
		return nil, fmt.Errorf("result is %s, not bool", result)
	}
	return env.Program(
		ast,
		cel.CostLimit(predicateCostLimit),
		cel.InterruptCheckFrequency(predicateInterruptEvery),
	)
}

func evalPredicate(
	ctx context.Context,
	program cel.Program,
	payload map[string]any,
) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, predicateTimeout)
	defer cancel()

	out, _, err := program.ContextEval(
		ctx,
		map[string]any{predicateVariable: payload},
	)
	if err != nil {
		return false, err
	}
	return celBool(out)
}

func celBool(v ref.Val) (bool, error) {
	if v == nil {
		return false, nil
	}
	switch v.Type() {
	case types.BoolType:
		b, ok := v.Value().(bool)
		if !ok {
			return false, fmt.Errorf(
				"cel bool: unexpected concrete type %T",
				v.Value(),
			)
		}
		return b, nil
	default:
		return false, fmt.Errorf("cel result is not bool: %v", v.Type())
	}
}
