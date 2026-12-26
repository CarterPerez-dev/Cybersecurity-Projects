// ©AngelaMos | 2026
// anymethod.go

package middleware

import (
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"
)

var routableMethods = []string{
	http.MethodConnect,
	http.MethodDelete,
	http.MethodGet,
	http.MethodHead,
	http.MethodOptions,
	http.MethodPatch,
	http.MethodPost,
	http.MethodPut,
	http.MethodTrace,
}

// AnyMethod has to run before chi looks for the route. chi knows a fixed list
// of methods and answers any other with a 405, whatever the path. Routed as a
// TRACE, for which no route here is registered on its own, such a request still
// reaches the routes that take every method
func AnyMethod(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !slices.Contains(routableMethods, r.Method) {
			chi.RouteContext(r.Context()).RouteMethod = http.MethodTrace
		}
		next.ServeHTTP(w, r)
	})
}
