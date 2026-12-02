package middleware

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// timeoutCountingWriter wraps a ResponseRecorder and counts every
// WriteHeader call that reaches it, so tests can detect duplicate status
// writes (for example a 504 emitted after the handler already responded).
type timeoutCountingWriter struct {
	*httptest.ResponseRecorder
	writeHeaderCalls atomic.Int32
	flushes          atomic.Int32
}

func newTimeoutCountingWriter() *timeoutCountingWriter {
	return &timeoutCountingWriter{ResponseRecorder: httptest.NewRecorder()}
}

func (w *timeoutCountingWriter) WriteHeader(code int) {
	w.writeHeaderCalls.Add(1)
	w.ResponseRecorder.WriteHeader(code)
}

func (w *timeoutCountingWriter) Flush() {
	w.flushes.Add(1)
	w.ResponseRecorder.Flush()
}

func TestTimeoutHardeningFastRequest(t *testing.T) {
	t.Parallel()

	const body = "hello"
	cw := newTimeoutCountingWriter()
	h := Timeout(time.Second)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The wrapper must expose the underlying writer through Unwrap so
		// ResponseController and other wrappers keep working.
		if u, ok := w.(interface{ Unwrap() http.ResponseWriter }); !ok || u.Unwrap() != cw {
			t.Errorf("timeout writer must Unwrap to the original ResponseWriter")
		}
		_, _ = w.Write([]byte(body))
	}))

	h.ServeHTTP(cw, httptest.NewRequest(http.MethodGet, "/", nil))

	if cw.Code != http.StatusOK {
		t.Fatalf("code = %d, want %d", cw.Code, http.StatusOK)
	}
	if got := cw.Body.String(); got != body {
		t.Fatalf("body = %q, want %q", got, body)
	}
	if calls := cw.writeHeaderCalls.Load(); calls != 1 {
		t.Fatalf("WriteHeader calls = %d, want 1", calls)
	}
}

func TestTimeoutHardeningSilentDeadlineWrites504Once(t *testing.T) {
	t.Parallel()

	const timeout = 40 * time.Millisecond
	cw := newTimeoutCountingWriter()
	h := Timeout(timeout)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Cooperative handler: stop as soon as the deadline is signaled and
		// leave the status to the Timeout middleware.
		<-r.Context().Done()
	}))

	start := time.Now()
	h.ServeHTTP(cw, httptest.NewRequest(http.MethodGet, "/", nil))
	elapsed := time.Since(start)

	if cw.Code != http.StatusGatewayTimeout {
		t.Fatalf("code = %d, want %d", cw.Code, http.StatusGatewayTimeout)
	}
	if calls := cw.writeHeaderCalls.Load(); calls != 1 {
		t.Fatalf("WriteHeader calls = %d, want exactly 1 (the 504)", calls)
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("Timeout took %v to return, want ~%v", elapsed, timeout)
	}
}

// TestTimeoutHardeningDoesNotDoubleWriteAfterHandlerResponse pins the fix for
// the middleware's deferred 504 overwriting a response the handler already
// committed. The handler observes the deadline, then writes its own 200; the
// Timeout middleware must not emit a second status.
func TestTimeoutHardeningDoesNotDoubleWriteAfterHandlerResponse(t *testing.T) {
	t.Parallel()

	cw := newTimeoutCountingWriter()
	h := Timeout(20 * time.Millisecond)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial"))
	}))

	h.ServeHTTP(cw, httptest.NewRequest(http.MethodGet, "/", nil))

	if calls := cw.writeHeaderCalls.Load(); calls != 1 {
		t.Fatalf("WriteHeader calls = %d, want 1 (handler only, no extra 504)", calls)
	}
	if cw.Code != http.StatusOK {
		t.Fatalf("code = %d, want %d (handler response must win)", cw.Code, http.StatusOK)
	}
	if got := cw.Body.String(); got != "partial" {
		t.Fatalf("body = %q, want %q", got, "partial")
	}
}

// TestTimeoutHardeningKeepsHandlerTimeoutStatus covers handlers that follow
// the documented pattern and write their own 504 after the context deadline
// (as the limits example does). The middleware must not add another header.
func TestTimeoutHardeningKeepsHandlerTimeoutStatus(t *testing.T) {
	t.Parallel()

	cw := newTimeoutCountingWriter()
	h := Timeout(20 * time.Millisecond)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		w.WriteHeader(http.StatusGatewayTimeout)
		_, _ = w.Write([]byte("slow"))
	}))

	h.ServeHTTP(cw, httptest.NewRequest(http.MethodGet, "/", nil))

	if calls := cw.writeHeaderCalls.Load(); calls != 1 {
		t.Fatalf("WriteHeader calls = %d, want 1", calls)
	}
	if cw.Code != http.StatusGatewayTimeout {
		t.Fatalf("code = %d, want 504", cw.Code)
	}
	if got := cw.Body.String(); got != "slow" {
		t.Fatalf("body = %q, want %q", got, "slow")
	}
}

func TestTimeoutHardeningForwardsFlush(t *testing.T) {
	t.Parallel()

	cw := newTimeoutCountingWriter()
	h := Timeout(time.Second)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("chunk"))
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Errorf("timeout writer must implement http.Flusher")
			return
		}
		flusher.Flush()
	}))

	h.ServeHTTP(cw, httptest.NewRequest(http.MethodGet, "/", nil))

	if cw.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200", cw.Code)
	}
	if got := cw.flushes.Load(); got != 1 {
		t.Fatalf("Flush calls = %d, want 1", got)
	}
}

func TestTimeoutHardeningPropagatesPanic(t *testing.T) {
	t.Parallel()

	h := Timeout(time.Second)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("timeout-test-panic")
	}))

	defer func() {
		if recover() == nil {
			t.Fatal("expected handler panic to propagate through Timeout")
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
}

// blockedTimeoutBody blocks every Read until release is closed and signals
// done once its Read has returned, letting tests clean up the helper goroutine
// spawned by the context-interruptible body reader.
type blockedTimeoutBody struct {
	release chan struct{}
	done    chan struct{}
	once    sync.Once
}

func (b *blockedTimeoutBody) Read(p []byte) (int, error) {
	<-b.release
	b.once.Do(func() { close(b.done) })
	return 0, io.EOF
}

// TestTimeoutHardeningInterruptsBlockedBody verifies that a request body read
// stalled on a slow/non-responding client is interrupted by the deadline: the
// handler chain unwinds promptly and the middleware emits the 504 instead of
// waiting for the body.
func TestTimeoutHardeningInterruptsBlockedBody(t *testing.T) {
	t.Parallel()

	body := &blockedTimeoutBody{
		release: make(chan struct{}),
		done:    make(chan struct{}),
	}
	cw := newTimeoutCountingWriter()
	h := Timeout(80 * time.Millisecond)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		// On read error the handler returns without writing; Timeout emits 504.
	}))

	req := httptest.NewRequest(http.MethodPost, "/", body)
	start := time.Now()
	h.ServeHTTP(cw, req)
	elapsed := time.Since(start)

	if cw.Code != http.StatusGatewayTimeout {
		t.Fatalf("code = %d, want 504", cw.Code)
	}
	if calls := cw.writeHeaderCalls.Load(); calls != 1 {
		t.Fatalf("WriteHeader calls = %d, want 1", calls)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("blocked body was not interrupted promptly: %v", elapsed)
	}

	// Unblock the stalled reader and wait for its helper goroutine to exit so
	// the test leaves no background work behind.
	close(body.release)
	select {
	case <-body.done:
	case <-time.After(time.Second):
		t.Fatal("blocked body Read did not return after release")
	}
}
