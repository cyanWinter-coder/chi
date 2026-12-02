package chi

import (
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
)

// Reload applies a batch of route changes to the mux and publishes them
// atomically, so a service can hot-reload its routing table without dropping
// or mis-routing in-flight requests.
//
// The function fn receives a shadow Router pre-populated with a clone of the
// mux's current routes. fn registers its changes on the shadow - adding new
// routes, re-registering an existing pattern to replace its handler, or
// mounting subrouters. While fn runs, every new route is validated against
// the routes already in the tree:
//
//   - mounting on an already-mounted pattern,
//   - two routes that match the same requests with different param names
//     (e.g. "/users/{id}" vs "/users/{name}"),
//   - a wildcard route colliding with an existing route at the same position,
//
// are reported as a *RouteConflictError naming both source paths, and other
// invalid patterns (bad wildcards, duplicate param keys, ...) are reported as
// errors as well.
//
// If fn returns an error or a registration fails, Reload returns the error
// and the live routing tree is left completely untouched - no half-mounted
// routes remain. Otherwise the new tree is published with a single atomic
// swap: every concurrent request keeps routing through either the complete
// old tree or the complete new one, never a mixture of the two.
//
// The middleware stack and the NotFound/MethodNotAllowed handlers are
// inherited from the mux and are not changed by Reload; use With()/Group()
// inside fn to scope additional middlewares to new routes. The shadow Router
// must not be used after Reload returns, and routes must not be registered
// directly on the mux while a Reload is in flight.
func (mx *Mux) Reload(fn func(r Router) error) (err error) {
	if fn == nil {
		return errors.New("chi: Reload requires a non-nil function")
	}

	// Serialize concurrent reloads, so each one builds on the tree published
	// by the previous one.
	mx.reloadMu.Lock()
	defer mx.reloadMu.Unlock()

	// Build a shadow mux on top of a clone of the current routing tree. All
	// changes are applied to the clone, so a failed reload never leaves
	// half-registered routes behind on the live tree.
	shadow := &Mux{
		tree:                    new(atomic.Pointer[node]),
		pool:                    mx.pool,
		middlewares:             slices.Clone(mx.middlewares),
		notFoundHandler:         mx.notFoundHandler,
		methodNotAllowedHandler: mx.methodNotAllowedHandler,
		checkConflicts:          true,
		reloadOf:                mx,
	}
	shadow.tree.Store(mx.tree.Load().clone())

	// A conflicting or invalid route registration panics; recover it and
	// report it as an error, leaving the live tree untouched.
	defer func() {
		if v := recover(); v != nil {
			switch e := v.(type) {
			case error:
				err = e
			case string:
				err = errors.New(e)
			default:
				err = fmt.Errorf("%v", v)
			}
		}
	}()

	if err = fn(shadow); err != nil {
		return err
	}

	// Publish the new routing tree. The handler chain is published first, so
	// a request can never observe the new tree through a mux that has no
	// computed handler yet; from the tree swap on, every request routes
	// through either the complete old tree or the complete new one.
	if mx.getHandler() == nil {
		mx.updateRouteHandler()
	}
	mx.tree.Store(shadow.tree.Load())
	return nil
}
