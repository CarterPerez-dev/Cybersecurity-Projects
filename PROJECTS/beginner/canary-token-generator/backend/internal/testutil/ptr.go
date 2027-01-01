/*
©AngelaMos | 2026
ptr.go

Pointer to a value, for the optional fields in test data
*/

package testutil

func Ptr[T any](v T) *T { return &v }
