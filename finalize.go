package chi

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
)

// Phase describes how far the response for a request has progressed.
// A request moves monotonically through the phases: nothing written,
// headers written, body written.
type Phase int

const (
	// PhaseUnwritten means neither headers nor body have been written yet.
	// An error response may still be generated at this point.
	PhaseUnwritten Phase = iota
	// PhaseHeadersWritten means the response status line and headers have
	// been committed, but no body bytes have been written yet.
	PhaseHeadersWritten
	// PhaseBodyWritten means body bytes have been written to the client.
	PhaseBodyWritten
)

func (p Phase) String() string {
	switch p {
	case PhaseUnwritten:
		return "unwritten"
	case PhaseHeadersWritten:
		return "headers-written"
	case PhaseBodyWritten:
		return "body-written"
	default:
		return "unknown"
	}
}

// FinalizeReason is the cause that terminated the request's response.
type FinalizeReason int

const (
	// ReasonCompleted means the handler chain returned normally.
	ReasonCompleted FinalizeReason = iota
	// ReasonPanic means the handler chain panicked and the root router
	// recovered it.
	ReasonPanic
	// ReasonClientCanceled means the client went away before the response
	// completed; the derived request context was canceled and further
	// writes were refused.
	ReasonClientCanceled
)

func (r FinalizeReason) String() string {
	switch r {
	case ReasonCompleted:
		return "completed"
	case ReasonPanic:
		return "panic"
	case ReasonClientCanceled:
		return "client-canceled"
	default:
		return "unknown"
	}
}

// FinalState is the single, deterministic terminal state of a request,
// computed exactly once by the root router after the handler chain
// finishes (normally, by panic, or by client cancellation).
type FinalState struct {
	// Method is the HTTP method matched during routing.
	Method string
	// Pattern is the full routing pattern across all nested routers,
	// e.g. "/api/users/{id}". It is empty if no route matched.
	Pattern string
	// Status is the HTTP status code written to the client, or 0 if the
	// response never left the PhaseUnwritten phase.
	Status int
	// Reason is the cause that terminated the response.
	Reason FinalizeReason
	// Panic is the recovered panic value when Reason is ReasonPanic.
	Panic any
}

// finalizeCtxKey is the context.Context key holding the per-request
// response finalizer installed by the root router.
var finalizeCtxKey = &contextKey{"ResponseFinalizer"}

// finalizer coordinates the terminal state of a single request. It is
// installed once by the root Mux and shared (via the request context)
// with every nested router, middleware and handler of that request.
// Nested mounts observe it but never finalize it themselves.
type finalizer struct {
	mu       sync.Mutex
	phase    Phase
	status   int
	reason   FinalizeReason
	panicVal any
	method   string
	pattern  string
	done     bool
	hooks    []func(FinalState)
}

func newFinalizer() *finalizer {
	return &finalizer{}
}

// writeHeader records the first non-informational status code and moves
// the response to PhaseHeadersWritten. It reports whether the caller
// should forward the WriteHeader call to the underlying writer.
func (f *finalizer) writeHeader(code int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.phase != PhaseUnwritten {
		return false
	}
	f.phase = PhaseHeadersWritten
	f.status = code
	return true
}

// wroteBody moves the response from PhaseHeadersWritten to PhaseBodyWritten.
func (f *finalizer) wroteBody() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.phase == PhaseHeadersWritten {
		f.phase = PhaseBodyWritten
	}
}

// markCanceled records that a write was refused because the client
// went away. A later panic still takes precedence as the final reason.
func (f *finalizer) markCanceled() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.done && f.reason == ReasonCompleted {
		f.reason = ReasonClientCanceled
	}
}

func (f *finalizer) currentPhase() Phase {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.phase
}

// finalize computes the terminal state exactly once and runs the
// registered hooks. Subsequent calls (e.g. from nested routers) are
// no-ops, so a request is never finalized twice.
func (f *finalizer) finalize(r *http.Request, rctx *Context, reason FinalizeReason, panicVal any) {
	f.mu.Lock()
	if f.done {
		f.mu.Unlock()
		return
	}
	f.done = true
	if reason == ReasonCompleted {
		// A refused write earlier, or a canceled derived context at the
		// end of the chain, means the client went away.
		if f.reason == ReasonClientCanceled || r.Context().Err() != nil {
			reason = ReasonClientCanceled
		}
	}
	f.reason = reason
	f.panicVal = panicVal
	f.method = rctx.RouteMethod
	if f.method == "" {
		f.method = r.Method
	}
	f.pattern = rctx.RoutePattern()
	state := FinalState{
		Method:  f.method,
		Pattern: f.pattern,
		Status:  f.status,
		Reason:  f.reason,
		Panic:   f.panicVal,
	}
	hooks := f.hooks
	f.hooks = nil
	f.mu.Unlock()

	for _, hook := range hooks {
		hook(state)
	}
}

// state returns a snapshot of the final state, and whether the request
// has been finalized yet.
func (f *finalizer) state() (FinalState, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return FinalState{
		Method:  f.method,
		Pattern: f.pattern,
		Status:  f.status,
		Reason:  f.reason,
		Panic:   f.panicVal,
	}, f.done
}

// addHook registers fn to run once at finalization. If the request was
// already finalized, fn runs immediately with the computed state.
func (f *finalizer) addHook(fn func(FinalState)) {
	f.mu.Lock()
	if !f.done {
		f.hooks = append(f.hooks, fn)
		f.mu.Unlock()
		return
	}
	state := FinalState{
		Method:  f.method,
		Pattern: f.pattern,
		Status:  f.status,
		Reason:  f.reason,
		Panic:   f.panicVal,
	}
	f.mu.Unlock()
	fn(state)
}

// ResponsePhase returns how far the response for the request has
// progressed: PhaseUnwritten, PhaseHeadersWritten or PhaseBodyWritten.
// Middleware and ResponseWriter wrappers can use it to know whether the
// response has already started. It returns PhaseUnwritten for requests
// that did not pass through a chi root router.
func ResponsePhase(ctx context.Context) Phase {
	if f, ok := ctx.Value(finalizeCtxKey).(*finalizer); ok {
		return f.currentPhase()
	}
	return PhaseUnwritten
}

// FinalStateOf returns the terminal state of the request, and whether
// the request has been finalized by the root router yet. During request
// handling the second return value is typically false; use OnFinalize to
// observe the state the moment it is determined.
func FinalStateOf(ctx context.Context) (FinalState, bool) {
	if f, ok := ctx.Value(finalizeCtxKey).(*finalizer); ok {
		return f.state()
	}
	return FinalState{}, false
}

// OnFinalize registers fn to be called exactly once with the request's
// FinalState when the root router finalizes the request. It reports
// whether a chi root router is coordinating this request. If the request
// was already finalized, fn is invoked immediately.
func OnFinalize(ctx context.Context, fn func(FinalState)) bool {
	f, ok := ctx.Value(finalizeCtxKey).(*finalizer)
	if !ok {
		return false
	}
	f.addHook(fn)
	return true
}

// finalizeWriter wraps the http.ResponseWriter of the root router. It
// tracks the response phase in the request's finalizer and refuses
// writes once the client has gone away, so that after a cancellation
// middleware may still log, but can no longer write a successful
// response.
type finalizeWriter struct {
	http.ResponseWriter
	fin *finalizer
	ctx context.Context
}

func (w *finalizeWriter) canceled() bool {
	select {
	case <-w.ctx.Done():
		return true
	default:
		return false
	}
}

func (w *finalizeWriter) WriteHeader(code int) {
	// 1xx informational headers (except 101) don't commit the response.
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(code)
		return
	}
	if w.canceled() {
		w.fin.markCanceled()
		return
	}
	if w.fin.writeHeader(code) {
		w.ResponseWriter.WriteHeader(code)
	}
}

func (w *finalizeWriter) Write(b []byte) (int, error) {
	if w.canceled() {
		w.fin.markCanceled()
		return 0, w.ctx.Err()
	}
	if w.fin.writeHeader(http.StatusOK) {
		w.ResponseWriter.WriteHeader(http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(b)
	if n > 0 {
		w.fin.wroteBody()
	}
	return n, err
}

// Unwrap returns the underlying http.ResponseWriter, so that
// http.ResponseController and middleware wrappers can reach the
// original writer.
func (w *finalizeWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Flush sends any buffered data. A flush commits the response headers
// with an implicit 200 status if none were written yet.
func (w *finalizeWriter) Flush() {
	fl, ok := w.ResponseWriter.(http.Flusher)
	if !ok {
		return
	}
	if !w.canceled() && w.fin.writeHeader(http.StatusOK) {
		w.ResponseWriter.WriteHeader(http.StatusOK)
	}
	fl.Flush()
}

// Hijack passes through to the underlying writer if it supports
// hijacking, and reports an error otherwise.
func (w *finalizeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("chi: underlying ResponseWriter does not implement http.Hijacker")
	}
	return hj.Hijack()
}

// Push passes through to the underlying writer if it supports HTTP/2
// server push, and reports http.ErrNotSupported otherwise.
func (w *finalizeWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

// ReadFrom uses the underlying writer's io.ReaderFrom when available,
// while still tracking the response phase.
func (w *finalizeWriter) ReadFrom(r io.Reader) (int64, error) {
	if w.canceled() {
		w.fin.markCanceled()
		return 0, w.ctx.Err()
	}
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		if w.fin.writeHeader(http.StatusOK) {
			w.ResponseWriter.WriteHeader(http.StatusOK)
		}
		n, err := rf.ReadFrom(r)
		if n > 0 {
			w.fin.wroteBody()
		}
		return n, err
	}
	return io.Copy(struct{ io.Writer }{w}, r)
}
