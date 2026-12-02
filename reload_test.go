package chi

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func reloadTestRequest(r http.Handler, method, path string) (int, string) {
	req := httptest.NewRequest(method, path, nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestReloadBasic(t *testing.T) {
	r := NewRouter()
	r.Get("/old", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("old"))
	})

	err := r.Reload(func(rt Router) error {
		rt.Get("/new", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("new"))
		})
		return nil
	})
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}

	if code, body := reloadTestRequest(r, "GET", "/old"); code != 200 || body != "old" {
		t.Errorf("old route broken after reload: %d %q", code, body)
	}
	if code, body := reloadTestRequest(r, "GET", "/new"); code != 200 || body != "new" {
		t.Errorf("new route not served after reload: %d %q", code, body)
	}
}

func TestReloadUpdateHandler(t *testing.T) {
	r := NewRouter()
	r.Get("/x", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("v1"))
	})

	// Re-registering the exact same pattern is an update, not a conflict.
	err := r.Reload(func(rt Router) error {
		rt.Get("/x", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("v2"))
		})
		return nil
	})
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}

	if code, body := reloadTestRequest(r, "GET", "/x"); code != 200 || body != "v2" {
		t.Errorf("handler not updated: %d %q", code, body)
	}
}

func TestReloadEmptyMux(t *testing.T) {
	r := NewRouter()

	if code, _ := reloadTestRequest(r, "GET", "/x"); code != 404 {
		t.Fatalf("expected 404 on empty mux, got %d", code)
	}

	err := r.Reload(func(rt Router) error {
		rt.Get("/x", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("x"))
		})
		return nil
	})
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}

	if code, body := reloadTestRequest(r, "GET", "/x"); code != 200 || body != "x" {
		t.Errorf("route not served after reload of empty mux: %d %q", code, body)
	}
}

func TestReloadParamConflict(t *testing.T) {
	r := NewRouter()
	r.Get("/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("id=" + URLParam(r, "id")))
	})

	err := r.Reload(func(rt Router) error {
		rt.Get("/users/{name}", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("name=" + URLParam(r, "name")))
		})
		return nil
	})
	if err == nil {
		t.Fatal("expected conflict error, got nil")
	}

	// The error must name both source paths.
	var rce *RouteConflictError
	if !errors.As(err, &rce) {
		t.Fatalf("expected *RouteConflictError, got %T: %v", err, err)
	}
	if rce.Pattern != "/users/{name}" || rce.Existing != "/users/{id}" {
		t.Errorf("conflict does not name both paths: %+v", rce)
	}
	if msg := err.Error(); !strings.Contains(msg, "/users/{name}") || !strings.Contains(msg, "/users/{id}") {
		t.Errorf("error message must contain both paths: %q", msg)
	}

	// The live tree is untouched: the old route still serves and param
	// decoding still uses the old param name.
	if code, body := reloadTestRequest(r, "GET", "/users/5"); code != 200 || body != "id=5" {
		t.Errorf("old route broken after failed reload: %d %q", code, body)
	}
}

func TestReloadParamConflictAmongNewRoutes(t *testing.T) {
	r := NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {})

	err := r.Reload(func(rt Router) error {
		rt.Get("/a/{x}", func(w http.ResponseWriter, r *http.Request) {})
		rt.Get("/a/{y}", func(w http.ResponseWriter, r *http.Request) {})
		return nil
	})
	if err == nil {
		t.Fatal("expected conflict error, got nil")
	}
	var rce *RouteConflictError
	if !errors.As(err, &rce) {
		t.Fatalf("expected *RouteConflictError, got %T: %v", err, err)
	}
	if rce.Pattern != "/a/{y}" || rce.Existing != "/a/{x}" {
		t.Errorf("conflict does not name both paths: %+v", rce)
	}
}

func TestReloadDuplicateMount(t *testing.T) {
	r := NewRouter()
	sub := NewRouter()
	sub.Get("/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("pong"))
	})
	r.Mount("/api", sub)

	err := r.Reload(func(rt Router) error {
		rt.Mount("/api", NewRouter())
		return nil
	})
	if err == nil {
		t.Fatal("expected conflict error, got nil")
	}
	var rce *RouteConflictError
	if !errors.As(err, &rce) {
		t.Fatalf("expected *RouteConflictError, got %T: %v", err, err)
	}
	if rce.Pattern != "/api" {
		t.Errorf("unexpected conflict pattern: %+v", rce)
	}

	// The original mount still works.
	if code, body := reloadTestRequest(r, "GET", "/api/ping"); code != 200 || body != "pong" {
		t.Errorf("mounted route broken after failed reload: %d %q", code, body)
	}
}

func TestReloadWildcardRoutes(t *testing.T) {
	r := NewRouter()
	r.Get("/files/*", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("v1:" + URLParam(r, "*")))
	})

	// Updating a wildcard route with the same pattern is allowed.
	err := r.Reload(func(rt Router) error {
		rt.Get("/files/*", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("v2:" + URLParam(r, "*")))
		})
		return nil
	})
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}
	if code, body := reloadTestRequest(r, "GET", "/files/a/b"); code != 200 || body != "v2:a/b" {
		t.Errorf("wildcard route not updated: %d %q", code, body)
	}

	// Mounting over the existing wildcard route is a conflict naming both paths.
	err = r.Reload(func(rt Router) error {
		rt.Mount("/files", NewRouter())
		return nil
	})
	var rce *RouteConflictError
	if !errors.As(err, &rce) {
		t.Fatalf("expected *RouteConflictError, got %T: %v", err, err)
	}
	if rce.Pattern != "/files" || rce.Existing != "/files/*" {
		t.Errorf("conflict does not name both paths: %+v", rce)
	}
	if code, body := reloadTestRequest(r, "GET", "/files/a/b"); code != 200 || body != "v2:a/b" {
		t.Errorf("wildcard route broken after failed reload: %d %q", code, body)
	}
}

func TestReloadFailureLeavesNoHalfMountedNodes(t *testing.T) {
	r := NewRouter()
	r.Get("/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("id=" + URLParam(r, "id")))
	})

	// The first registration succeeds on the shadow tree, the second hits a
	// conflict - the whole batch must be discarded, including /new.
	err := r.Reload(func(rt Router) error {
		rt.Get("/new", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("new"))
		})
		rt.Get("/users/{name}", func(w http.ResponseWriter, r *http.Request) {})
		return nil
	})
	if err == nil {
		t.Fatal("expected conflict error, got nil")
	}

	if code, _ := reloadTestRequest(r, "GET", "/new"); code != 404 {
		t.Errorf("half-mounted route visible after failed reload: %d", code)
	}
	if code, body := reloadTestRequest(r, "GET", "/users/5"); code != 200 || body != "id=5" {
		t.Errorf("old route broken after failed reload: %d %q", code, body)
	}
}

func TestReloadFnErrorLeavesTreeUntouched(t *testing.T) {
	r := NewRouter()
	r.Get("/old", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("old"))
	})

	boom := errors.New("boom")
	err := r.Reload(func(rt Router) error {
		rt.Get("/new", func(w http.ResponseWriter, r *http.Request) {})
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("expected boom, got %v", err)
	}

	if code, _ := reloadTestRequest(r, "GET", "/new"); code != 404 {
		t.Errorf("route visible after failed reload: %d", code)
	}
	if code, body := reloadTestRequest(r, "GET", "/old"); code != 200 || body != "old" {
		t.Errorf("old route broken after failed reload: %d %q", code, body)
	}
}

func TestReloadInvalidPattern(t *testing.T) {
	r := NewRouter()
	r.Get("/ok", func(w http.ResponseWriter, r *http.Request) {})

	// A wildcard in the middle of a pattern is invalid; the panic during
	// registration must surface as an error, not crash the process.
	err := r.Reload(func(rt Router) error {
		rt.Get("/bad/*/x", func(w http.ResponseWriter, r *http.Request) {})
		return nil
	})
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if code, body := reloadTestRequest(r, "GET", "/ok"); code != 200 {
		t.Errorf("old route broken after failed reload: %d %q", code, body)
	}
}

func TestReloadMountSelf(t *testing.T) {
	r := NewRouter()
	r.Get("/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("pong"))
	})

	// Mounting the mux being reloaded onto its own shadow would recurse
	// forever once published; it must be rejected like a direct self-mount.
	err := r.Reload(func(rt Router) error {
		rt.Mount("/sub", r)
		return nil
	})
	if err == nil {
		t.Fatal("expected self-mount error, got nil")
	}
	if code, body := reloadTestRequest(r, "GET", "/ping"); code != 200 || body != "pong" {
		t.Errorf("route broken after failed reload: %d %q", code, body)
	}
}

func TestReloadMiddlewareAndErrorHandlers(t *testing.T) {
	r := NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("X-Mw", "yes")
			next.ServeHTTP(w, req)
		})
	})
	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Write([]byte("custom-404"))
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(405)
		w.Write([]byte("custom-405"))
	})
	r.Get("/old", func(w http.ResponseWriter, r *http.Request) {})

	err := r.Reload(func(rt Router) error {
		rt.Get("/new", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("new"))
		})
		// Inline middlewares apply to routes added by the reload.
		rt.With(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				w.Header().Set("X-Scoped", "yes")
				next.ServeHTTP(w, req)
			})
		}).Get("/scoped", func(w http.ResponseWriter, r *http.Request) {})
		return nil
	})
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}

	// The mux middleware stack serves routes added by the reload.
	req := httptest.NewRequest("GET", "/new", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Header().Get("X-Mw") != "yes" || rec.Body.String() != "new" {
		t.Errorf("middleware not inherited by reloaded route: %v %q", rec.Header(), rec.Body.String())
	}

	// Inline middleware added during the reload applies to its route only.
	req = httptest.NewRequest("GET", "/scoped", nil)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Header().Get("X-Scoped") != "yes" || rec.Header().Get("X-Mw") != "yes" {
		t.Errorf("scoped middleware missing: %v", rec.Header())
	}

	// Custom 404 is preserved.
	req = httptest.NewRequest("GET", "/nope", nil)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != 404 || rec.Body.String() != "custom-404" {
		t.Errorf("custom 404 lost after reload: %d %q", rec.Code, rec.Body.String())
	}

	// Custom 405 is preserved for a route that exists with another method.
	req = httptest.NewRequest("POST", "/new", nil)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != 405 || rec.Body.String() != "custom-405" {
		t.Errorf("custom 405 lost after reload: %d %q", rec.Code, rec.Body.String())
	}
}

func TestReloadMountSubrouter(t *testing.T) {
	r := NewRouter()
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})

	err := r.Reload(func(rt Router) error {
		sub := NewRouter()
		sub.Get("/users/{id}", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("user:" + URLParam(r, "id")))
		})
		rt.Mount("/api", sub)
		return nil
	})
	if err != nil {
		t.Fatalf("reload failed: %v", err)
	}

	if code, body := reloadTestRequest(r, "GET", "/api/users/42"); code != 200 || body != "user:42" {
		t.Errorf("mounted subrouter not served after reload: %d %q", code, body)
	}
	if code, body := reloadTestRequest(r, "GET", "/health"); code != 200 || body != "ok" {
		t.Errorf("old route broken after reload: %d %q", code, body)
	}
}

// TestReloadConcurrent hammers the mux with requests while routes are
// reloaded in a loop. Every request must observe either the complete old
// tree or the complete new one - run with -race to validate the swap.
func TestReloadConcurrent(t *testing.T) {
	r := NewRouter()
	r.Get("/a", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("a1"))
	})
	r.Get("/b", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("b1"))
	})

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			path := fmt.Sprintf("/%c", 'a'+i%2)
			for {
				select {
				case <-stop:
					return
				default:
				}
				code, body := reloadTestRequest(r, "GET", path)
				want1, want2 := path[1:]+"1", path[1:]+"2"
				if code != 200 || (body != want1 && body != want2) {
					t.Errorf("inconsistent response for %s: %d %q", path, code, body)
					return
				}
			}
		}(i)
	}

	for i := 0; i < 100; i++ {
		v := fmt.Sprintf("%d", i%2+1)
		err := r.Reload(func(rt Router) error {
			rt.Get("/a", func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte("a" + v))
			})
			rt.Get("/b", func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte("b" + v))
			})
			return nil
		})
		if err != nil {
			t.Fatalf("reload failed: %v", err)
		}
	}

	close(stop)
	wg.Wait()
}

// TestReloadConcurrentMount swaps in a mounted subrouter while requests hit
// the mount path; a request must never observe a half-mounted tree (e.g. the
// mount stub without its wildcard).
func TestReloadConcurrentMount(t *testing.T) {
	r := NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {})

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				code, body := reloadTestRequest(r, "GET", "/api/users/1")
				// Before the swap the path is a plain 404; after, it must be
				// served by the mounted subrouter. Nothing in between.
				if code == 200 && body != "user:1" {
					t.Errorf("half-mounted response: %d %q", code, body)
					return
				}
				if code != 200 && code != 404 {
					t.Errorf("unexpected status: %d", code)
					return
				}
			}
		}()
	}

	sub := NewRouter()
	sub.Get("/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("user:" + URLParam(r, "id")))
	})
	for i := 0; i < 50; i++ {
		if err := r.Reload(func(rt Router) error { return nil }); err != nil {
			t.Fatalf("reload failed: %v", err)
		}
	}
	if err := r.Reload(func(rt Router) error {
		rt.Mount("/api", sub)
		return nil
	}); err != nil {
		t.Fatalf("reload failed: %v", err)
	}

	close(stop)
	wg.Wait()

	if code, body := reloadTestRequest(r, "GET", "/api/users/1"); code != 200 || body != "user:1" {
		t.Errorf("mounted route not served after reload: %d %q", code, body)
	}
}

func TestReloadSerialized(t *testing.T) {
	r := NewRouter()
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {})

	// Concurrent reloads must serialize and each build on the previous tree.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			p := fmt.Sprintf("/r%d", i)
			if err := r.Reload(func(rt Router) error {
				rt.Get(p, func(w http.ResponseWriter, r *http.Request) {
					w.Write([]byte(p))
				})
				return nil
			}); err != nil {
				t.Errorf("reload failed: %v", err)
			}
		}(i)
	}
	wg.Wait()

	for i := 0; i < 10; i++ {
		p := fmt.Sprintf("/r%d", i)
		if code, body := reloadTestRequest(r, "GET", p); code != 200 || body != p {
			t.Errorf("route %s lost across concurrent reloads: %d %q", p, code, body)
		}
	}
}
