// ©AngelaMos | 2026
// main_test.go

package main

import (
	"strings"
	"testing"
)

// A fixture that starts with another value than it was given measures something
// the operator did not ask about.
func TestASettingAFixtureCannotUseIsRefusedByName(t *testing.T) {
	for _, each := range []struct {
		role, name string
		unusable   []string
		usable     string
	}{
		{roleGateway, envCacheTTL, []string{"30", "soon", "0s", "-5s"}, "30s"},
		{roleVerifier, envCacheTTL, []string{"30", "0s"}, "30s"},
		{roleVerifier, envKeyTTL, []string{"30", "0s"}, "30s"},
		{roleTLS, envCacheTTL, []string{"30", "0s"}, "30s"},
		{roleControl, envLimit, []string{"many", "-1", "1.5"}, "0"},
	} {
		t.Run(each.role+"/"+each.name, func(t *testing.T) {
			for _, value := range each.unusable {
				t.Setenv(each.name, value)
				if _, err := roleHandler(each.role); err == nil ||
					!strings.Contains(err.Error(), each.name) ||
					!strings.Contains(err.Error(), value) {
					t.Errorf("%s=%s: err = %v", each.name, value, err)
				}
			}

			for _, value := range []string{"", each.usable} {
				t.Setenv(each.name, value)
				if _, err := roleHandler(each.role); err != nil {
					t.Errorf("%s=%q: %v", each.name, value, err)
				}
			}
		})
	}
}
