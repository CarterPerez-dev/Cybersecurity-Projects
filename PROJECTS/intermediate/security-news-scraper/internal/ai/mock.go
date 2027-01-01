/*
©AngelaMos | 2026
mock.go

A provider that asks nobody, for tests

It returns the result and the error that a test puts in, and it counts the
calls. The tests of the commands use it as well, so it cannot be in a _test.go
file.

Connects to:
  provider.go - has the interface
  mock_test.go, ideate_test.go - use it
*/

package ai

import "context"

type MockProvider struct {
	ProviderName string
	Result       IdeationResult
	Err          error
	Calls        int
}

func (m *MockProvider) Name() string {
	if m.ProviderName == "" {
		return "mock"
	}
	return m.ProviderName
}

func (m *MockProvider) Generate(ctx context.Context, req IdeationRequest) (IdeationResult, error) {
	m.Calls++
	return m.Result, m.Err
}
