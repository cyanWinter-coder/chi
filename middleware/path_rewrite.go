package middleware

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
)

// PathRewrite is a simple middleware which allows you to rewrite the request
// URL path by replacing the first occurrence of old with new.
//
// The rewritten path is canonicalized with path.Clean AFTER the replacement
// (resolving "." / ".." segments and collapsing duplicate slashes), so a
// client-supplied path such as "/v1/../admin" cannot leave the rewritten
// namespace in an un-normalized form that later routing or a downstream file
// server would resolve differently. The canonical path is used for routing
// (any stale RawPath is cleared). When a chi RouteContext.RoutePath is already
// set (mounted routers or earlier path middleware), the rewrite applies to
// that routing path instead of r.URL.Path, matching Mux.routeHTTP.
func PathRewrite(old, new string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rctx := chi.RouteContext(r.Context())
			if rctx != nil && rctx.RoutePath != "" {
				rctx.RoutePath = rewriteAndCleanPath(rctx.RoutePath, old, new)
			} else {
				r.URL.Path = rewriteAndCleanPath(r.URL.Path, old, new)
				r.URL.RawPath = ""
			}
			next.ServeHTTP(w, r)
		})
	}
}

// rewriteAndCleanPath applies the literal single replacement and then
// canonicalizes the result to an absolute slash-separated path.
func rewriteAndCleanPath(p, old, new string) string {
	return cleanURLPath(strings.Replace(p, old, new, 1))
}
