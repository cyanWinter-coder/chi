package chi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// finalizeRecorder captures the FinalState via OnFinalize from within a
// middleware, the way an observability middleware would.
func finalizeRecorder(states *[]FinalState) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			OnFinalize(r.Context(), func(s FinalState) {
				*states = append(*states, s)
			})
			next.ServeHTTP(w, r)
		})
	}
}

func TestFinalizePhases(t *testing.T) {
	var phases []Phase
	record := func(label string) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				phases = append(phases, ResponsePhase(r.Context()))
				next.ServeHTTP(w, r)
				phases = append(phases, ResponsePhase(r.Context()))
			})
		}
	}

	r := NewRouter()
	r.Use(record("mw"))
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		phases = append(phases, ResponsePhase(r.Context())) // unwritten
		w.WriteHeader(http.StatusCreated)
		phases = append(phases, ResponsePhase(r.Context())) // headers
		w.Write([]byte("hi"))
		phases = append(phases, ResponsePhase(r.Context())) // body
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))

	want := []Phase{
		PhaseUnwritten,      // middleware before next
		PhaseUnwritten,      // handler before WriteHeader
		PhaseHeadersWritten, // handler after WriteHeader
		PhaseBodyWritten,    // handler after Write
		PhaseBodyWritten,    // middleware after next
	}
	if fmt.Sprint(phases) != fmt.Sprint(want) {
		t.Fatalf("phases = %v, want %v", phases, want)
	}
	if w.Code != http.StatusCreated || w.Body.String() != "hi" {
		t.Fatalf("unexpected response: %d %q", w.Code, w.Body.String())
	}
}

func TestFinalizePanicBeforeWrite(t *testing.T) {
	var states []FinalState

	r := NewRouter()
	r.Use(finalizeRecorder(&states))
	r.Get("/boom", func(w http.ResponseWriter, r *http.Request) {
		panic("kaboom")
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/boom", nil))

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
	if w.Body.Len() != 0 {
		t.Fatalf("expected empty body, got %q", w.Body.String())
	}
	if len(states) != 1 {
		t.Fatalf("expected exactly 1 final state, got %d", len(states))
	}
	s := states[0]
	if s.Reason != ReasonPanic {
		t.Fatalf("reason = %v, want %v", s.Reason, ReasonPanic)
	}
	if s.Panic != "kaboom" {
		t.Fatalf("panic value = %v, want %q", s.Panic, "kaboom")
	}
	if s.Status != http.StatusInternalServerError {
		t.Fatalf("final status = %d, want 500", s.Status)
	}
	if s.Method != "GET" || s.Pattern != "/boom" {
		t.Fatalf("final state = %+v, want method GET pattern /boom", s)
	}
}

func TestFinalizePanicAfterHeaders(t *testing.T) {
	var states []FinalState

	r := NewRouter()
	r.Use(finalizeRecorder(&states))
	r.Get("/partial", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("partial-body"))
		panic("late panic")
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/partial", nil))

	// Headers were already committed: the status must stay 200 and no
	// error body may be mixed in.
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	if w.Body.String() != "partial-body" {
		t.Fatalf("body = %q, want %q", w.Body.String(), "partial-body")
	}
	if len(states) != 1 {
		t.Fatalf("expected exactly 1 final state, got %d", len(states))
	}
	s := states[0]
	if s.Reason != ReasonPanic || s.Status != http.StatusOK {
		t.Fatalf("final state = %+v, want reason panic status 200", s)
	}
}

func TestFinalizeClientCancel(t *testing.T) {
	var states []FinalState
	var writeErr error
	var loggedAfterCancel bool

	ctx, cancel := context.WithCancel(context.Background())

	r := NewRouter()
	r.Use(finalizeRecorder(&states))
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r)
			// After cancellation a middleware may still log...
			if r.Context().Err() != nil {
				loggedAfterCancel = true
			}
			// ...but it must not be able to write a successful response.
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
		t.Fatal("middleware could not observe the canceled context")
	}
	if writeErr == nil {
		t.Fatal("write after client cancel succeeded, want error")
	}
	if w.Body.Len() != 0 {
		t.Fatalf("body written after cancel: %q", w.Body.String())
	}
	if len(states) != 1 {
		t.Fatalf("expected exactly 1 final state, got %d", len(states))
	}
	if s := states[0]; s.Reason != ReasonClientCanceled {
		t.Fatalf("reason = %v, want %v", s.Reason, ReasonClientCanceled)
	}
}

func TestFinalizeNestedMount(t *testing.T) {
	var states []FinalState
	var mu sync.Mutex
	calls := 0
	countHook := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			OnFinalize(r.Context(), func(s FinalState) {
				mu.Lock()
				calls++
				mu.Unlock()
			})
			next.ServeHTTP(w, r)
		})
	}

	sub := NewRouter()
	sub.Use(countHook) // hook registered from within the mounted router
	sub.Get("/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("user " + URLParam(r, "id")))
	})

	r := NewRouter()
	r.Use(finalizeRecorder(&states))
	r.Mount("/api", sub)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/api/users/42", nil))

	if w.Body.String() != "user 42" {
		t.Fatalf("body = %q", w.Body.String())
	}
	if len(states) != 1 {
		t.Fatalf("expected exactly 1 final state, got %d", len(states))
	}
	s := states[0]
	if s.Method != "GET" {
		t.Fatalf("method = %q, want GET", s.Method)
	}
	if s.Pattern != "/api/users/{id}" {
		t.Fatalf("pattern = %q, want /api/users/{id}", s.Pattern)
	}
	if s.Reason != ReasonCompleted || s.Status != http.StatusOK {
		t.Fatalf("final state = %+v, want completed 200", s)
	}
	// The request passed through two muxes but must be finalized once:
	// the subrouter's hook fired exactly once.
	if calls != 1 {
		t.Fatalf("subrouter finalize hook called %d times, want 1", calls)
	}
}

func TestFinalizeCustomRecovererCompat(t *testing.T) {
	var states []FinalState

	// A user-defined recovery middleware, as a stand-in for
	// middleware.Recoverer (which lives in a subpackage).
	customRecoverer := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if recover() != nil {
					http.Error(w, "custom recovery", http.StatusBadGateway)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}

	r := NewRouter()
	r.Use(finalizeRecorder(&states))
	r.Use(customRecoverer)
	r.Get("/boom", func(w http.ResponseWriter, r *http.Request) {
		panic("handled downstream")
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/boom", nil))

	// The custom recoverer owns the response: a single 502, and the root
	// router does not add a second error response on top.
	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", w.Code)
	}
	if w.Body.String() != "custom recovery\n" {
		t.Fatalf("body = %q", w.Body.String())
	}
	if len(states) != 1 {
		t.Fatalf("expected exactly 1 final state, got %d", len(states))
	}
	if s := states[0]; s.Status != http.StatusBadGateway {
		t.Fatalf("final status = %d, want 502", s.Status)
	}
}

func TestFinalizeCustomResponseWriterCompat(t *testing.T) {
	// A middleware wrapping the ResponseWriter must still observe the
	// writes, and the finalizer must still track the phases through it.
	var sawStatus, sawPhase int
	var phaseAfterNext Phase
	wrap := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sw := &statusWriter{ResponseWriter: w}
			next.ServeHTTP(sw, r)
			sawStatus = sw.status
			phaseAfterNext = ResponsePhase(r.Context())
			sawPhase++
		})
	}

	r := NewRouter()
	r.Use(wrap)
	r.Get("/tea", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
		w.Write([]byte("tea"))
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/tea", nil))

	if w.Code != http.StatusTeapot || w.Body.String() != "tea" {
		t.Fatalf("unexpected response: %d %q", w.Code, w.Body.String())
	}
	if sawPhase != 1 || sawStatus != http.StatusTeapot {
		t.Fatalf("wrapper saw status %d, want 418", sawStatus)
	}
	if phaseAfterNext != PhaseBodyWritten {
		t.Fatalf("phase after next = %v, want body-written", phaseAfterNext)
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func TestFinalizeConcurrentRequests(t *testing.T) {
	r := NewRouter()
	r.Get("/ok/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(URLParam(r, "id")))
	})
	r.Get("/panic/{id}", func(w http.ResponseWriter, r *http.Request) {
		panic(URLParam(r, "id"))
	})

	var mu sync.Mutex
	states := map[string]FinalState{}
	observe := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			OnFinalize(r.Context(), func(s FinalState) {
				mu.Lock()
				states[fmt.Sprintf("%v", s.Panic)+s.Pattern] = s
				mu.Unlock()
			})
			next.ServeHTTP(w, r)
		})
	}
	r2 := NewRouter()
	r2.Use(observe)
	r2.Mount("/", r)

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			w := httptest.NewRecorder()
			r2.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/ok/%d", i), nil))
			if w.Body.String() != fmt.Sprint(i) {
				t.Errorf("body = %q, want %d", w.Body.String(), i)
			}
		}(i)
		go func(i int) {
			defer wg.Done()
			w := httptest.NewRecorder()
			r2.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/panic/%d", i), nil))
			if w.Code != http.StatusInternalServerError {
				t.Errorf("status = %d, want 500", w.Code)
			}
		}(i)
	}
	wg.Wait()

	// Each panicking request produced its own final state with its own
	// panic value - no state is shared between concurrent requests.
	mu.Lock()
	defer mu.Unlock()
	panics := 0
	for _, s := range states {
		if s.Reason == ReasonPanic {
			panics++
			if s.Pattern != "/panic/{id}" {
				t.Errorf("panic state pattern = %q", s.Pattern)
			}
		}
	}
	if panics != 50 {
		t.Fatalf("recorded %d panic states, want 50", panics)
	}
}

func TestFinalizeErrAbortHandlerPassthrough(t *testing.T) {
	r := NewRouter()
	r.Get("/abort", func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	})

	defer func() {
		if recover() != http.ErrAbortHandler {
			t.Fatal("expected http.ErrAbortHandler to propagate")
		}
	}()
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/abort", nil))
}

func TestFinalizeNotFoundAndMethodNotAllowed(t *testing.T) {
	var states []FinalState

	r := NewRouter()
	r.Use(finalizeRecorder(&states))
	r.Get("/exists", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/missing", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}

	w = httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("POST", "/exists", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want 405", w.Code)
	}

	if len(states) != 2 {
		t.Fatalf("expected 2 final states, got %d", len(states))
	}
	for _, s := range states {
		if s.Reason != ReasonCompleted {
			t.Fatalf("reason = %v, want completed", s.Reason)
		}
	}
	if states[0].Status != http.StatusNotFound || states[1].Status != http.StatusMethodNotAllowed {
		t.Fatalf("statuses = %d, %d; want 404, 405", states[0].Status, states[1].Status)
	}
}

func TestFinalizeDerivedContextCanceled(t *testing.T) {
	// The context a handler derives from r.Context() must be canceled
	// when the client goes away.
	ctx, cancel := context.WithCancel(context.Background())
	derivedErr := make(chan error, 1)

	r := NewRouter()
	r.Get("/watch", func(w http.ResponseWriter, r *http.Request) {
		derived, derivedCancel := context.WithCancel(r.Context())
		defer derivedCancel()
		cancel() // client goes away
		derivedErr <- derived.Err()
	})

	req := httptest.NewRequest("GET", "/watch", nil).WithContext(ctx)
	r.ServeHTTP(httptest.NewRecorder(), req)

	if err := <-derivedErr; err == nil {
		t.Fatal("derived context was not canceled after client cancel")
	}
}

func TestFinalizeImplicitWriteHeaderOnce(t *testing.T) {
	// Duplicate WriteHeader calls must not reach the client twice; the
	// first status wins and is the one recorded in the final state.
	var states []FinalState

	r := NewRouter()
	r.Use(finalizeRecorder(&states))
	r.Get("/dup", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		w.WriteHeader(http.StatusInternalServerError) // superfluous, swallowed
		w.Write([]byte("done"))
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", "/dup", nil))

	if w.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", w.Code)
	}
	if !strings.Contains(w.Body.String(), "done") {
		t.Fatalf("body = %q", w.Body.String())
	}
	if len(states) != 1 || states[0].Status != http.StatusAccepted {
		t.Fatalf("states = %+v", states)
	}
}
