package middleware

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
)

// StripSlashes is a middleware that will match request paths with a trailing
// slash, strip it from the path and continue routing through the mux, if a route
// matches, then it will serve the handler.
func StripSlashes(next http.Handler) http.Handler {
	fn := func(w http.ResponseWriter, r *http.Request) {
		var path string
		rctx := chi.RouteContext(r.Context())
		if rctx != nil && rctx.RoutePath != "" {
			path = rctx.RoutePath
		} else {
			path = r.URL.Path
		}
		if len(path) > 1 && path[len(path)-1] == '/' {
			newPath := path[:len(path)-1]
			if rctx == nil {
				r.URL.Path = newPath
			} else {
				rctx.RoutePath = newPath
			}
		}
		next.ServeHTTP(w, r)
	}
	return http.HandlerFunc(fn)
}

// RedirectSlashes is a middleware that will match request paths with a trailing
// slash and redirect to the same path, less the trailing slash.
//
// NOTE: RedirectSlashes middleware is *incompatible* with http.FileServer,
// see https://github.com/go-chi/chi/issues/343
func RedirectSlashes(next http.Handler) http.Handler {
	fn := func(w http.ResponseWriter, r *http.Request) {
		var path string
		rctx := chi.RouteContext(r.Context())
		if rctx != nil && rctx.RoutePath != "" {
			path = rctx.RoutePath
		} else {
			path = r.URL.Path
		}

		if len(path) > 1 && path[len(path)-1] == '/' {
			// Normalize backslashes to forward slashes to prevent "/\evil.com" style redirects
			// that some clients may interpret as protocol-relative.
			path = strings.ReplaceAll(path, `\`, `/`)

			// Collapse leading/trailing slashes and force a single leading slash.
			path := "/" + strings.Trim(path, "/")

			if r.URL.RawQuery != "" {
				path = fmt.Sprintf("%s?%s", path, r.URL.RawQuery)
			}
			http.Redirect(w, r, path, 301)
			return
		}

		next.ServeHTTP(w, r)
	}
	return http.HandlerFunc(fn)
}

// StripPrefix is a middleware that will strip the provided prefix from the
// request path before handing the request over to the next handler.
//
// Unlike the standard library's [http.StripPrefix], this implementation
// normalizes the path after stripping and enforces the prefix (mount)
// boundary: a request such as "/api/../secret" (prefix "/api") canonicalizes
// to "/secret", which climbs out of the stripped namespace, so the request
// is rejected with 404 instead of being routed to a handler outside the
// prefix. Encoded traversal ("%2e%2e", "%2f") is decoded by net/http before
// the check. Prefix matching is segment-aware, so "/api-nope" is not treated
// as "/api".
//
// The middleware honors an existing chi RouteContext.RoutePath (for use
// inside mounted/routers and after earlier path middleware); otherwise it
// rewrites r.URL.Path and drops the stale RawPath so routing uses the
// canonical path.
//
// For the plain, non-security-hardened stdlib behavior see [http.StripPrefix].
// [SafeStripPrefix] is an explicit alias for this hardened implementation.
func StripPrefix(prefix string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rctx, p, fromRouteCtx := effectiveRoutePath(r)

			newPath, decision := secureStripPath(prefix, p)
			switch decision {
			case stripReject:
				// The path tries to escape the prefix boundary via "..".
				// Do not call next: routing the uncleaned remainder would
				// let a downstream router or file server resolve the escape.
				http.NotFound(w, r)
				return
			case stripRewrite:
				if fromRouteCtx {
					rctx.RoutePath = newPath
				} else {
					r.URL.Path = newPath
					// RawPath may still carry the pre-normalization escaped
					// form (e.g. /api/%2e%2e/...); force routing on the
					// canonical decoded Path.
					r.URL.RawPath = ""
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}

// SafeStripPrefix is the security-hardened variant of [StripPrefix]: it
// normalizes the stripped path and rejects ".." traversal that would escape
// the configured prefix/mount boundary. It is provided as an explicit name
// for deployments and tests that want to opt into the hardened behavior by
// name; [StripPrefix] itself already implements it.
func SafeStripPrefix(prefix string) func(http.Handler) http.Handler {
	return StripPrefix(prefix)
}
