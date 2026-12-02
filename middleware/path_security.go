package middleware

import (
	"net/http"
	"path"
	"strings"

	"github.com/go-chi/chi/v5"
)

// stripDecision describes how the boundary-aware strip transform treats a
// request path.
type stripDecision int

const (
	// stripPassThrough means the configured prefix does not match the path
	// at a segment boundary; the request is forwarded unchanged.
	stripPassThrough stripDecision = iota
	// stripRewrite means the prefix matched and canonicalization stays inside
	// the prefix/mount boundary; newPath is the normalized remainder.
	stripRewrite
	// stripReject means the prefix matched syntactically but ".." segments
	// would canonicalize the path out of the prefix boundary. The request
	// must not be routed as if it belonged to the stripped namespace.
	stripReject
)

// secureStripPath removes prefix from requestPath and re-normalizes the
// result, enforcing that lexical path cleaning can never escape the prefix
// (the mount/strip) boundary.
//
// The check is deliberately performed on the CLEANED full path rather than
// on the stripped remainder: stripping "/api" from "/api/../secret" yields
// "/../secret", and path.Clean of that remainder is "/secret" — which looks
// harmless while actually climbing out of the "/api" namespace. Cleaning the
// full path first yields "/secret", which fails the prefix containment check
// and is rejected.
//
// Segment-boundary matching keeps string-prefix lookalikes such as
// "/api-nope" from being partially stripped (the legacy http.StripPrefix
// string trim would turn "/api-nope" into "-nope").
func secureStripPath(prefix, requestPath string) (newPath string, decision stripDecision) {
	if prefix == "" {
		// http.StripPrefix("") is the identity middleware.
		return requestPath, stripPassThrough
	}

	pref := cleanURLPath(prefix)
	p := requestPath
	if p == "" {
		p = "/"
	}
	cleaned := cleanURLPath(p)

	// The prefix must apply at a path-segment boundary of either the raw
	// or the canonical path. Checking both covers "." / duplicated-slash
	// inputs while still refusing to treat "/api-nope" as "/api".
	if !hasPathPrefix(p, pref) && !hasPathPrefix(cleaned, pref) {
		return requestPath, stripPassThrough
	}

	// Boundary enforcement: after resolving ".", ".." and duplicate slashes
	// the path must still live at or below the configured prefix.
	if !hasPathPrefix(cleaned, pref) {
		return "", stripReject
	}

	if pref == "/" {
		// Stripping the root prefix would remove the leading slash and break
		// absolute-path routing; normalization is the only effect.
		return cleaned, stripRewrite
	}

	rest := strings.TrimPrefix(cleaned, pref)
	if rest == "" {
		return "/", stripRewrite
	}
	// hasPathPrefix matched pref+"/", so rest begins with "/".
	return rest, stripRewrite
}

// hasPathPrefix reports whether p equals prefix or starts with prefix
// followed by a path separator. For the root prefix "/" every absolute path
// matches.
func hasPathPrefix(p, prefix string) bool {
	if prefix == "/" {
		return strings.HasPrefix(p, "/")
	}
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// cleanURLPath canonicalizes a URL path using slash semantics (path.Clean,
// not filepath.Clean — URL paths always use "/"), resolving "." and ".."
// segments and collapsing duplicate slashes. The result is always absolute:
// a relative input is anchored at "/".
func cleanURLPath(p string) string {
	if p == "" {
		return "/"
	}
	c := path.Clean(p)
	if !strings.HasPrefix(c, "/") {
		c = "/" + c
	}
	return c
}

// effectiveRoutePath returns the path the chi router will route with for the
// current request: the routing-context RoutePath set by a parent mount or
// earlier path middleware when present, otherwise r.URL.Path. It mirrors the
// selection in Mux.routeHTTP and StripSlashes.
func effectiveRoutePath(r *http.Request) (rctx *chi.Context, p string, fromRouteCtx bool) {
	rctx = chi.RouteContext(r.Context())
	if rctx != nil && rctx.RoutePath != "" {
		return rctx, rctx.RoutePath, true
	}
	return rctx, r.URL.Path, false
}
