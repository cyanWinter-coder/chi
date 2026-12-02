package middleware

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

func waitAtomicInt32(t *testing.T, v *atomic.Int32, want int32, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if v.Load() == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("atomic counter = %d, want %d within %v", v.Load(), want, within)
}

// TestThrottleAlreadyCanceledHardening ensures a request whose context is
// already canceled (or past its deadline) is rejected before throttle
// admission: it must not run the handler, must not consume a slot, and the
// throttler must still serve a live request afterwards. A select alone can
// choose an available token over a ready Done channel, so the middleware
// checks the context explicitly first.
func TestThrottleAlreadyCanceledHardening(t *testing.T) {
	for _, tc := range []struct {
		name       string
		deadline   bool
		statusCode int
	}{
		{name: "canceled", statusCode: http.StatusTooManyRequests},
		{name: "deadline", deadline: true, statusCode: http.StatusTooManyRequests},
		{name: "custom-status", statusCode: http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ctx context.Context
			var cancel context.CancelFunc
			if tc.deadline {
				ctx, cancel = context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			} else {
				ctx, cancel = context.WithCancel(context.Background())
			}
			cancel()

			calls, retries := 0, 0
			handler := ThrottleWithOpts(ThrottleOpts{
				Limit:          1,
				BacklogLimit:   1,
				BacklogTimeout: time.Second,
				StatusCode:     tc.statusCode,
				RetryAfterFn: func(ctxDone bool) time.Duration {
					retries++
					if !ctxDone {
						t.Error("expected the cancellation retry path")
					}
					return 2 * time.Second
				},
			})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.WriteHeader(http.StatusNoContent)
			}))

			// Both cancellation and an admission token are ready; a select
			// could pick the token, so exercise admission repeatedly.
			for range 100 {
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
				handler.ServeHTTP(rec, req)
				if rec.Code != tc.statusCode {
					t.Errorf("status = %d, want %d", rec.Code, tc.statusCode)
				}
				if got := strings.TrimSpace(rec.Body.String()); got != errContextCanceled {
					t.Errorf("body = %q, want %q", got, errContextCanceled)
				}
				if got := rec.Header().Get("Retry-After"); got != "2" {
					t.Errorf("Retry-After = %q, want %q", got, "2")
				}
			}
			if calls != 0 || retries != 100 {
				t.Errorf("handler calls = %d, retry callbacks = %d, want 0 and 100", calls, retries)
			}

			// Rejected requests must leave capacity available for a live request.
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			if calls != 1 || rec.Code != http.StatusNoContent || retries != 100 {
				t.Errorf("live request: calls = %d, status = %d, retries = %d, want 1, 204, 100",
					calls, rec.Code, retries)
			}
		})
	}
}

// slowChunkBody emits one byte per Read with a small delay and reports how
// many bytes were actually produced.
type slowChunkBody struct {
	remaining int
	delay     time.Duration
	delivered atomic.Int32
}

func (b *slowChunkBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, io.EOF
	}
	time.Sleep(b.delay)
	p[0] = 'a'
	b.remaining--
	b.delivered.Add(1)
	return 1, nil
}

// TestRequestSizeSlowReadEnforcedAtLimit verifies the size cap is enforced
// while the body is being read: a slow, much larger body is rejected with
// *http.MaxBytesError right at the limit instead of being buffered in full.
func TestRequestSizeSlowReadEnforcedAtLimit(t *testing.T) {
	t.Parallel()

	const limit = 10
	body := &slowChunkBody{remaining: 1000, delay: 2 * time.Millisecond}

	r := chi.NewRouter()
	r.Use(RequestSize(limit))
	r.Post("/", func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if !errors.As(err, &maxErr) {
				t.Errorf("expected *http.MaxBytesError, got %T: %v", err, err)
			}
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", body)
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
	if got := body.delivered.Load(); got > limit+1 {
		t.Fatalf("the slow reader produced %d bytes before the limit fired, want at most %d", got, limit+1)
	}
}

// TestComboTimeoutCancelsThrottleWaitAndRestoresCapacity exercises the
// canonical ordering (Timeout outer, Throttle inner, as in _examples/limits):
// a request waiting for a throttle permit is canceled by the timeout, returns
// the throttle's cancellation response exactly once, and the throttler keeps
// serving after the holder releases its permit.
func TestComboTimeoutCancelsThrottleWaitAndRestoresCapacity(t *testing.T) {
	t.Parallel()

	throttler := ThrottleWithOpts(ThrottleOpts{
		Limit:          1,
		BacklogLimit:   2,
		BacklogTimeout: 5 * time.Second,
	})

	hold := make(chan struct{})
	var holderCalls atomic.Int32
	holderDone := make(chan struct{})
	holderChain := throttler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		holderCalls.Add(1)
		<-hold
		w.WriteHeader(http.StatusOK)
	}))

	rec1 := httptest.NewRecorder()
	go func() {
		defer close(holderDone)
		holderChain.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	waitAtomicInt32(t, &holderCalls, 1, time.Second)
	// Let the holder park on its processing token.
	time.Sleep(30 * time.Millisecond)

	waiterReachedHandler := atomic.Bool{}
	waiterChain := Timeout(120 * time.Millisecond)(throttler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		waiterReachedHandler.Store(true)
		w.WriteHeader(http.StatusOK)
	})))

	cw := newTimeoutCountingWriter()
	start := time.Now()
	waiterChain.ServeHTTP(cw, httptest.NewRequest(http.MethodGet, "/", nil))
	elapsed := time.Since(start)

	if waiterReachedHandler.Load() {
		t.Fatal("timed-out waiter must not reach the handler")
	}
	if elapsed > time.Second {
		t.Fatalf("throttle wait was not canceled promptly: took %v", elapsed)
	}
	if cw.Code != http.StatusTooManyRequests {
		t.Errorf("waiter status = %d, want %d (throttle cancellation)", cw.Code, http.StatusTooManyRequests)
	}
	if calls := cw.writeHeaderCalls.Load(); calls != 1 {
		t.Errorf("WriteHeader calls = %d, want exactly 1 (no extra 504)", calls)
	}
	if got := strings.TrimSpace(cw.Body.String()); got != errContextCanceled {
		t.Errorf("waiter body = %q, want %q", got, errContextCanceled)
	}

	// The timeout must only affect the waiter: release the holder and confirm
	// a fresh request acquires the freed permit.
	close(hold)
	select {
	case <-holderDone:
	case <-time.After(3 * time.Second):
		t.Fatal("holder did not finish after release")
	}

	fastChain := throttler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	rec3 := httptest.NewRecorder()
	fastDone := make(chan struct{})
	go func() {
		defer close(fastDone)
		fastChain.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	select {
	case <-fastDone:
	case <-time.After(3 * time.Second):
		t.Fatal("follow-up request never completed: throttle permit leaked")
	}
	if rec3.Code != http.StatusNoContent {
		t.Errorf("follow-up status = %d, want %d", rec3.Code, http.StatusNoContent)
	}
}

// TestComboSlowBodyTimeoutReleasesThrottlePermit covers the reported combination
// in the order RequestSize -> Throttle -> Timeout: a request stalled on a slow
// body is terminated by the timeout (504, single header) and the single throttle
// permit is released immediately, so a small fast request is served at once.
func TestComboSlowBodyTimeoutReleasesThrottlePermit(t *testing.T) {
	t.Parallel()

	body := &blockedTimeoutBody{
		release: make(chan struct{}),
		done:    make(chan struct{}),
	}

	r := chi.NewRouter()
	r.Use(RequestSize(1 << 20))
	r.Use(ThrottleWithOpts(ThrottleOpts{
		Limit:          1,
		BacklogLimit:   0,
		BacklogTimeout: time.Second,
	}))
	r.Use(Timeout(100 * time.Millisecond))
	r.Post("/", func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		if err != nil {
			// The read was interrupted by the deadline; return without
			// writing so the Timeout middleware emits the 504.
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	slowCW := newTimeoutCountingWriter()
	slowStart := time.Now()
	r.ServeHTTP(slowCW, httptest.NewRequest(http.MethodPost, "/", body))
	slowElapsed := time.Since(slowStart)

	if slowCW.Code != http.StatusGatewayTimeout {
		t.Errorf("slow request status = %d, want %d", slowCW.Code, http.StatusGatewayTimeout)
	}
	if calls := slowCW.writeHeaderCalls.Load(); calls != 1 {
		t.Errorf("slow request WriteHeader calls = %d, want 1", calls)
	}
	if slowElapsed > 700*time.Millisecond {
		t.Errorf("slow request took %v, want prompt timeout (~100ms)", slowElapsed)
	}

	// The permit held by the timed-out request must be available now.
	fastRec := httptest.NewRecorder()
	fastReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("ok"))
	fastReq.ContentLength = 2
	fastStart := time.Now()
	r.ServeHTTP(fastRec, fastReq)
	fastElapsed := time.Since(fastStart)

	if fastRec.Code != http.StatusOK {
		t.Errorf("fast follow-up status = %d, want 200", fastRec.Code)
	}
	if fastElapsed > time.Second {
		t.Errorf("fast follow-up took %v; throttle permit was not released", fastElapsed)
	}

	// Clean up the stalled body reader's helper goroutine.
	close(body.release)
	select {
	case <-body.done:
	case <-time.After(time.Second):
		t.Fatal("blocked body Read did not return after release")
	}
}

// TestComboFullStackConcurrentSmallRequests ensures normal small requests and
// concurrent execution through all three middlewares keep working and never
// share per-request state.
func TestComboFullStackConcurrentSmallRequests(t *testing.T) {
	t.Parallel()

	r := chi.NewRouter()
	r.Use(RequestSize(1 << 20))
	r.Use(ThrottleWithOpts(ThrottleOpts{
		Limit:          32,
		BacklogLimit:   64,
		BacklogTimeout: time.Second,
	}))
	r.Use(Timeout(2 * time.Second))
	r.Post("/echo", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	})

	const n = 32
	var wg sync.WaitGroup
	errCh := make(chan error, n)
	payload := strings.Repeat("x", 64)

	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cw := newTimeoutCountingWriter()
			req := httptest.NewRequest(http.MethodPost, "/echo", strings.NewReader(payload))
			r.ServeHTTP(cw, req)
			if cw.Code != http.StatusOK {
				errCh <- fmt.Errorf("request %d: status = %d, want 200", i, cw.Code)
				return
			}
			if got := cw.Body.String(); got != payload {
				errCh <- fmt.Errorf("request %d: body length = %d, want %d", i, len(got), len(payload))
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}
