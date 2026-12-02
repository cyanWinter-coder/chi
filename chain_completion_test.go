package chi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// completionCountingWriter wraps a ResponseWriter and counts every
// WriteHeader call that reaches the underlying writer. It is used to prove
// that a committed response is never rewritten by a second error status.
type completionCountingWriter struct {
	http.ResponseWriter
	writeHeaderCalls int
}

func (w *completionCountingWriter) WriteHeader(code int) {
	w.writeHeaderCalls++
	w.ResponseWriter.WriteHeader(code)
}

func (w *completionCountingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// completionRecorder collects the single FinalState delivered by the
// root finalizer.
type completionRecorder struct {
	mu     sync.Mutex
	states []FinalState
}

func (c *completionRecorder) middleware() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			OnFinalize(r.Context(), func(s FinalState) {
				c.mu.Lock()
				c.states = append(c.states, s)
				c.mu.Unlock()
			})
			next.ServeHTTP(w, r)
		})
	}
}

func (c *completionRecorder) snapshot() []FinalState {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]FinalState, len(c.states))
	copy(out, c.states)
	return out
}

func newCompletionRequest(method, target string) (*httptest.ResponseRecorder, *http.Request) {
	return httptest.NewRecorder(), httptest.NewRequest(method, target, nil)
}

func TestCompletionNormalRequestFinalizesOnce(t *testing.T) {
	rec := &completionRecorder{}
	r := NewRouter()
	r.Use(rec.middleware())
	r.Get("/ok", func(w http.ResponseWriter, r *http.Request) {
		if got := ResponsePhase(r.Context()); got != PhaseUnwritten {
			t.Errorf("phase before write = %v, want PhaseUnwritten", got)
		}
		w.WriteHeader(http.StatusCreated)
		if got := ResponsePhase(r.Context()); got != PhaseHeadersWritten {
			t.Errorf("phase after WriteHeader = %v, want PhaseHeadersWritten", got)
		}
		_, _ = w.Write([]byte("created"))
		if got := ResponsePhase(r.Context()); got != PhaseBodyWritten {
			t.Errorf("phase after Write = %v, want PhaseBodyWritten", got)
		}
	})

	w, req := newCompletionRequest("GET", "/ok")
	r.ServeHTTP(w, req)

	if w.Code != http.StatusCreated || w.Body.String() != "created" {
		t.Fatalf("response = %d %q, want %d %q", w.Code, w.Body.String(), http.StatusCreated, "created")
	}
	states := rec.snapshot()
	if len(states) != 1 {
		t.Fatalf("final states = %d, want exactly 1: %+v", len(states), states)
	}
	s := states[0]
	if s.Reason != ReasonCompleted || s.Status != http.StatusCreated || s.Phase != PhaseBodyWritten {
		t.Fatalf("unexpected final state: %+v", s)
	}
	if s.Method != "GET" || s.Pattern != "/ok" {
		t.Fatalf("final state routing = method %q pattern %q, want GET /ok", s.Method, s.Pattern)
	}
}

func TestCompletionShortCircuitFinalizesOnce(t *testing.T) {
	rec := &completionRecorder{}
	endpointCalled := false
	shortCircuit := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte("handled-by-middleware"))
			// Deliberately do not call next: the chain short-circuits.
		})
	}

	r := NewRouter()
	r.Use(rec.middleware(), shortCircuit)
	r.Get("/never", func(w http.ResponseWriter, r *http.Request) {
		endpointCalled = true
		w.Write([]byte("endpoint"))
	})

	w, req := newCompletionRequest("GET", "/never")
	r.ServeHTTP(w, req)

	if endpointCalled {
		t.Fatal("endpoint handler must not run after a middleware short-circuit")
	}
	if w.Code != http.StatusAccepted || w.Body.String() != "handled-by-middleware" {
		t.Fatalf("response = %d %q", w.Code, w.Body.String())
	}
	states := rec.snapshot()
	if len(states) != 1 {
		t.Fatalf("final states = %d, want exactly 1", len(states))
	}
	if s := states[0]; s.Reason != ReasonCompleted || s.Status != http.StatusAccepted {
		t.Fatalf("short-circuit final state = %+v, want completed/202", s)
	}
}

func TestCompletionPanicBeforeWriteProducesSingle500(t *testing.T) {
	rec := &completionRecorder{}
	r := NewRouter()
	r.Use(rec.middleware())
	r.Get("/boom", func(w http.ResponseWriter, r *http.Request) {
		panic("kaboom")
	})

	recorder := httptest.NewRecorder()
	cw := &completionCountingWriter{ResponseWriter: recorder}
	r.ServeHTTP(cw, httptest.NewRequest("GET", "/boom", nil))

	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", recorder.Code)
	}
	if recorder.Body.Len() != 0 {
		t.Fatalf("body = %q, want empty", recorder.Body.String())
	}
	if cw.writeHeaderCalls != 1 {
		t.Fatalf("underlying WriteHeader calls = %d, want exactly 1 (single terminal error)", cw.writeHeaderCalls)
	}
	states := rec.snapshot()
	if len(states) != 1 {
		t.Fatalf("final states = %d, want exactly 1", len(states))
	}
	s := states[0]
	if s.Reason != ReasonPanic || s.Panic != "kaboom" || s.Status != http.StatusInternalServerError {
		t.Fatalf("panic final state = %+v, want panic/kaboom/500", s)
	}
}

func TestCompletionPanicAfterCommitDoesNotRewrite(t *testing.T) {
	rec := &completionRecorder{}
	r := NewRouter()
	r.Use(rec.middleware())
	r.Get("/partial", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial-body"))
		panic("late panic")
	})

	recorder := httptest.NewRecorder()
	cw := &completionCountingWriter{ResponseWriter: recorder}
	r.ServeHTTP(cw, httptest.NewRequest("GET", "/partial", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (committed status preserved)", recorder.Code)
	}
	if recorder.Body.String() != "partial-body" {
		t.Fatalf("body = %q, want %q", recorder.Body.String(), "partial-body")
	}
	if cw.writeHeaderCalls != 1 {
		t.Fatalf("underlying WriteHeader calls = %d, want exactly 1 (handler's 200 only)", cw.writeHeaderCalls)
	}
	states := rec.snapshot()
	if len(states) != 1 {
		t.Fatalf("final states = %d, want exactly 1", len(states))
	}
	if s := states[0]; s.Reason != ReasonPanic || s.Status != http.StatusOK || s.Phase != PhaseBodyWritten {
		t.Fatalf("late-panic final state = %+v, want panic/200/body-written", s)
	}
}

func TestCompletionDuplicateWriteHeaderFirstStatusWins(t *testing.T) {
	r := NewRouter()
	r.Get("/dup", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		w.WriteHeader(http.StatusInternalServerError) // must be swallowed
		_, _ = w.Write([]byte("done"))
	})

	recorder := httptest.NewRecorder()
	cw := &completionCountingWriter{ResponseWriter: recorder}
	r.ServeHTTP(cw, httptest.NewRequest("GET", "/dup", nil))

	if recorder.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", recorder.Code)
	}
	if recorder.Body.String() != "done" {
		t.Fatalf("body = %q, want done", recorder.Body.String())
	}
	if cw.writeHeaderCalls != 1 {
		t.Fatalf("underlying WriteHeader calls = %d, want 1", cw.writeHeaderCalls)
	}
}

func TestCompletionHookRunsOnceAcrossModes(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	hookMW := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			OnFinalize(r.Context(), func(FinalState) {
				mu.Lock()
				calls++
				mu.Unlock()
			})
			next.ServeHTTP(w, r)
		})
	}

	r := NewRouter()
	r.Use(hookMW)
	r.Get("/ok", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	r.Get("/short", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	r.Get("/panic", func(w http.ResponseWriter, r *http.Request) { panic("x") })

	for _, target := range []string{"/ok", "/short", "/panic"} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest("GET", target, nil))
	}

	mu.Lock()
	defer mu.Unlock()
	if calls != 3 {
		t.Fatalf("OnFinalize hook calls = %d, want 3 (one per request)", calls)
	}
}

func TestCompletionNestedMountFinalizesOnce(t *testing.T) {
	parent := &completionRecorder{}
	subHookCalls := 0
	var subMu sync.Mutex

	sub := NewRouter()
	sub.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			OnFinalize(r.Context(), func(FinalState) {
				subMu.Lock()
				subHookCalls++
				subMu.Unlock()
			})
			next.ServeHTTP(w, r)
		})
	})
	sub.Get("/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("user " + URLParam(r, "id")))
	})

	r := NewRouter()
	r.Use(parent.middleware())
	r.Mount("/api", sub)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/users/42", nil))

	if w.Body.String() != "user 42" {
		t.Fatalf("body = %q, want %q", w.Body.String(), "user 42")
	}
	states := parent.snapshot()
	if len(states) != 1 {
		t.Fatalf("parent final states = %d, want 1", len(states))
	}
	s := states[0]
	if s.Pattern != "/api/users/{id}" || s.Method != "GET" || s.Status != http.StatusOK {
		t.Fatalf("nested final state = %+v", s)
	}
	subMu.Lock()
	got := subHookCalls
	subMu.Unlock()
	if got != 1 {
		t.Fatalf("subrouter OnFinalize hook calls = %d, want 1 (root finalizes once)", got)
	}
}

func TestCompletionErrAbortHandlerPropagates(t *testing.T) {
	r := NewRouter()
	r.Get("/abort", func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	})

	defer func() {
		if recover() != http.ErrAbortHandler {
			t.Fatal("http.ErrAbortHandler must propagate out of ServeHTTP")
		}
	}()
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/abort", nil))
}

func TestCompletionNotFoundAndMethodNotAllowed(t *testing.T) {
	rec := &completionRecorder{}
	r := NewRouter()
	r.Use(rec.middleware())
	r.Get("/exists", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/missing", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing status = %d, want 404", w.Code)
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/exists", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("post status = %d, want 405", w.Code)
	}

	states := rec.snapshot()
	if len(states) != 2 {
		t.Fatalf("final states = %d, want 2", len(states))
	}
	if states[0].Reason != ReasonCompleted || states[0].Status != http.StatusNotFound {
		t.Fatalf("404 state = %+v", states[0])
	}
	if states[1].Reason != ReasonCompleted || states[1].Status != http.StatusMethodNotAllowed {
		t.Fatalf("405 state = %+v", states[1])
	}
}

func TestCompletionConcurrentRequestsAreIndependent(t *testing.T) {
	var mu sync.Mutex
	panicStates := map[string]int{}
	observe := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			OnFinalize(r.Context(), func(s FinalState) {
				if s.Reason == ReasonPanic {
					mu.Lock()
					panicStates[fmt.Sprintf("%v:%s", s.Panic, s.Pattern)]++
					mu.Unlock()
				}
			})
			next.ServeHTTP(w, r)
		})
	}

	r := NewRouter()
	r.Use(observe)
	r.Get("/ok/{id}", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(URLParam(r, "id")))
	})
	r.Get("/panic/{id}", func(w http.ResponseWriter, r *http.Request) {
		panic(URLParam(r, "id"))
	})

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/ok/%d", i), nil))
			if w.Body.String() != fmt.Sprint(i) {
				t.Errorf("ok body = %q, want %d", w.Body.String(), i)
			}
		}(i)
		go func(i int) {
			defer wg.Done()
			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/panic/%d", i), nil))
			if w.Code != http.StatusInternalServerError {
				t.Errorf("panic status = %d, want 500", w.Code)
			}
		}(i)
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	total := 0
	for key, n := range panicStates {
		if !strings.HasSuffix(key, ":/panic/{id}") {
			t.Errorf("unexpected panic state key %q", key)
		}
		total += n
	}
	if total != 50 {
		t.Fatalf("panic final states = %d, want 50", total)
	}
}

func TestCompletionWithoutRootRouterContext(t *testing.T) {
	ctx := context.Background()
	if got := ResponsePhase(ctx); got != PhaseUnwritten {
		t.Fatalf("ResponsePhase background = %v, want PhaseUnwritten", got)
	}
	if s, ok := FinalStateOf(ctx); ok || s != (FinalState{}) {
		t.Fatalf("FinalStateOf background = %+v,%v want zero,false", s, ok)
	}
	if OnFinalize(ctx, func(FinalState) { t.Fatal("hook must not run without a root finalizer") }) {
		t.Fatal("OnFinalize on a context without a finalizer must return false")
	}
}

// TestCompletionPreservesContextValues ensures the added finalizer context
// value does not disturb chi's routing context or values set by ordinary
// middleware.
func TestCompletionPreservesContextValues(t *testing.T) {
	type ctxKey string
	const customKey ctxKey = "custom-middleware-value"

	r := NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r = r.WithContext(context.WithValue(r.Context(), customKey, "same-value"))
			next.ServeHTTP(w, r)
		})
	})
	r.Get("/ctx", func(w http.ResponseWriter, r *http.Request) {
		if RouteContext(r.Context()) == nil {
			t.Error("chi RouteCtxKey must still be present")
		}
		if v, _ := r.Context().Value(customKey).(string); v != "same-value" {
			t.Errorf("middleware context value = %q, want same-value", v)
		}
		// The finalizer is reachable through the context (ResponsePhase
		// reads it); the request has not finalized yet, so FinalStateOf's
		// second return is false during chain execution.
		if got := ResponsePhase(r.Context()); got != PhaseUnwritten {
			t.Errorf("ResponsePhase = %v, want PhaseUnwritten", got)
		}
		if _, finalized := FinalStateOf(r.Context()); finalized {
			t.Error("FinalStateOf must report not-yet-finalized inside the handler")
		}
		_, _ = w.Write([]byte("ctx-ok"))
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/ctx", nil))
	if w.Body.String() != "ctx-ok" {
		t.Fatalf("body = %q", w.Body.String())
	}
}

// TestCompletionClientCancelRefusesLateWrite verifies that once the client
// context is canceled, middleware can still observe the cancellation and run
// cleanup, but a late write can no longer produce a successful response; the
// single final state records the cancellation.
func TestCompletionClientCancelRefusesLateWrite(t *testing.T) {
	rec := &completionRecorder{}
	var writeErr error
	var loggedAfterCancel bool

	ctx, cancel := context.WithCancel(context.Background())

	r := NewRouter()
	r.Use(rec.middleware())
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r)
			if r.Context().Err() != nil {
				loggedAfterCancel = true
			}
			_, writeErr = w.Write([]byte("too-late"))
		})
	})
	r.Get("/slow", func(w http.ResponseWriter, r *http.Request) {
		cancel() // simulate the client going away mid-request
	})

	req := httptest.NewRequest("GET", "/slow", nil).WithContext(ctx)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if !loggedAfterCancel {
		t.Fatal("middleware must still be able to observe the canceled context")
	}
	if writeErr == nil {
		t.Fatal("write after client cancel succeeded, want an error")
	}
	if w.Body.Len() != 0 {
		t.Fatalf("body written after cancel: %q", w.Body.String())
	}
	states := rec.snapshot()
	if len(states) != 1 {
		t.Fatalf("final states = %d, want exactly 1", len(states))
	}
	if s := states[0]; s.Reason != ReasonClientCanceled {
		t.Fatalf("reason = %v, want %v", s.Reason, ReasonClientCanceled)
	}
}

// TestCompletionCancelDoesNotBlockNormalRequests ensures the per-request
// cancel context is released and normal responses are unaffected.
func TestCompletionCancelDoesNotBlockNormalRequests(t *testing.T) {
	r := NewRouter()
	r.Get("/ok", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
			t.Error("request context must not be canceled while the handler runs")
		case <-time.After(10 * time.Millisecond):
		}
		_, _ = w.Write([]byte("fine"))
	})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/ok", nil))
	if w.Code != http.StatusOK || w.Body.String() != "fine" {
		t.Fatalf("response = %d %q", w.Code, w.Body.String())
	}
}
