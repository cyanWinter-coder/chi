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

// Phase describes how far a request's response has progressed through the
// chain lifecycle. A request moves monotonically through the phases:
// nothing written, response headers committed, response body written.
//
// The phase is tracked by the per-request finalizer installed by the root
// Mux and exposed through ResponsePhase. Middleware and ResponseWriter
// wrappers can use it to decide whether an error response may still be
// written.
type Phase int

const (
	// PhaseUnwritten means neither a final status code nor any body bytes
	// have been written yet. An error response may still be generated.
	PhaseUnwritten Phase = iota
	// PhaseHeadersWritten means the response status line and headers have
	// been committed (or the connection was hijacked), but no body bytes
	// have been written through the tracked writer yet.
	PhaseHeadersWritten
	// PhaseBodyWritten means body bytes have been written to the client.
	PhaseBodyWritten
)

// String returns the stable textual name of the phase.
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

// FinalizeReason is the single cause that terminated a request's chain
// execution. Every request reaches exactly one reason: the chain returned
// normally (including a short-circuiting middleware or a canceled client),
// or it panicked and was recovered by the root router. http.ErrAbortHandler
// is not recorded as a panic; it is finalized as a completion and re-raised
// so the net/http server can abort the connection.
type FinalizeReason int

const (
	// ReasonCompleted means the middleware chain and endpoint returned
	// normally. A middleware that short-circuits the request by writing a
	// response and not calling the next handler is a normal completion.
	ReasonCompleted FinalizeReason = iota
	// ReasonPanic means the chain panicked and the root router recovered
	// the panic after the chain unwound.
	ReasonPanic
	// ReasonClientCanceled means the request context was canceled (the
	// client went away) before the response completed, so further writes
	// were refused. It takes precedence over a plain completion when the
	// terminal context is already canceled.
	ReasonClientCanceled
)

// String returns the stable textual name of the termination reason.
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

// FinalState is the unique, deterministic terminal state of one request.
// It is computed exactly once by the root Mux after the chain finishes
// (normally, by short-circuit, or by panic) and delivered to OnFinalize
// hooks.
type FinalState struct {
	// Method is the HTTP method used for routing, falling back to the
	// request method when routing did not record one.
	Method string
	// Pattern is the full matched route pattern across nested routers,
	// e.g. "/api/users/{id}". It is empty when no route matched.
	Pattern string
	// Status is the first committed HTTP status code, or 0 when the
	// response never left PhaseUnwritten.
	Status int
	// Phase is the response commit phase reached at finalization.
	Phase Phase
	// Reason is the cause that terminated the chain.
	Reason FinalizeReason
	// Panic is the recovered panic value when Reason is ReasonPanic.
	Panic any
}

// finalizeCtxKey is the context.Context key holding the per-request
// finalizer installed by the root Mux. It is a pointer so it fits in an
// interface{} without an allocation, matching the rest of chi's keys.
var finalizeCtxKey = &contextKey{"RequestFinalizer"}

// finalizer coordinates the unique completion state of a single request.
// It is created once by the root Mux, shared through the request context
// with every middleware, nested router and handler, and finalized exactly
// once. Nested Muxes observe the finalizer but never create or finalize
// their own, so a mounted router cannot trigger a second wrap-up.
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
// the response to PhaseHeadersWritten. It reports whether the caller is
// allowed to forward WriteHeader to the underlying writer: only the first
// committed status wins; later calls are suppressed so an error handler
// cannot rewrite an already committed response.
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

// wroteBody advances the phase from headers-committed to body-written.
func (f *finalizer) wroteBody() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.phase == PhaseHeadersWritten {
		f.phase = PhaseBodyWritten
	}
}

// hijacked records that the underlying connection was hijacked. The
// response is committed from the chain's perspective even though no
// status line was written through the tracked writer.
func (f *finalizer) hijacked() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.phase == PhaseUnwritten {
		f.phase = PhaseHeadersWritten
		f.status = http.StatusSwitchingProtocols
	}
}

// markCanceled records that a write was refused because the request context
// was canceled. A later panic still takes precedence as the final reason.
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

// state returns a snapshot of the state recorded so far and whether the
// request has been finalized.
func (f *finalizer) state() (FinalState, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snapshotLocked(), f.done
}

func (f *finalizer) snapshotLocked() FinalState {
	return FinalState{
		Method:  f.method,
		Pattern: f.pattern,
		Status:  f.status,
		Phase:   f.phase,
		Reason:  f.reason,
		Panic:   f.panicVal,
	}
}

// finalize computes the terminal FinalState and runs the registered hooks
// exactly once. Every termination path (normal return, short-circuit or
// recovered panic) funnels through this method; repeat calls are no-ops,
// which guarantees cleanup/finalization never runs twice for a request.
func (f *finalizer) finalize(r *http.Request, rctx *Context, reason FinalizeReason, panicVal any) {
	f.mu.Lock()
	if f.done {
		f.mu.Unlock()
		return
	}
	f.done = true
	if reason == ReasonCompleted {
		// A refused write earlier, or a canceled request context at the
		// end of the chain, means the client went away.
		if f.reason == ReasonClientCanceled || (r != nil && r.Context().Err() != nil) {
			reason = ReasonClientCanceled
		}
	}
	f.reason = reason
	f.panicVal = panicVal
	if rctx != nil {
		f.method = rctx.RouteMethod
		f.pattern = rctx.RoutePattern()
	}
	if f.method == "" && r != nil {
		f.method = r.Method
	}
	state := f.snapshotLocked()
	hooks := f.hooks
	f.hooks = nil
	f.mu.Unlock()

	for _, hook := range hooks {
		hook(state)
	}
}

// addHook registers fn to run exactly once when the request finalizes.
// If the request has already been finalized, fn is invoked immediately
// with the terminal state.
func (f *finalizer) addHook(fn func(FinalState)) {
	f.mu.Lock()
	if !f.done {
		f.hooks = append(f.hooks, fn)
		f.mu.Unlock()
		return
	}
	state := f.snapshotLocked()
	f.mu.Unlock()
	fn(state)
}

// ResponsePhase returns the response commit phase for the request carried
// by ctx. It returns PhaseUnwritten for requests that did not pass through
// a chi root Mux (for example a handler invoked directly in a unit test).
func ResponsePhase(ctx context.Context) Phase {
	if f, ok := ctx.Value(finalizeCtxKey).(*finalizer); ok {
		return f.currentPhase()
	}
	return PhaseUnwritten
}

// FinalStateOf returns the current terminal-state snapshot and whether the
// root Mux has finalized the request yet. During chain execution the
// second return value is typically false; use OnFinalize to observe the
// state at the single moment it is determined.
func FinalStateOf(ctx context.Context) (FinalState, bool) {
	if f, ok := ctx.Value(finalizeCtxKey).(*finalizer); ok {
		return f.state()
	}
	return FinalState{}, false
}

// OnFinalize registers fn to be called exactly once with the request's
// FinalState when the root Mux completes the chain, regardless of whether
// the chain returned normally, short-circuited or panicked. It reports
// whether a chi root Mux is coordinating the request. If the request was
// already finalized, fn runs immediately.
//
// Middleware can use OnFinalize to release request-scoped resources or
// record metrics without scattering completion logic across multiple
// return paths.
func OnFinalize(ctx context.Context, fn func(FinalState)) bool {
	f, ok := ctx.Value(finalizeCtxKey).(*finalizer)
	if !ok {
		return false
	}
	f.addHook(fn)
	return true
}

// finalizeWriter wraps the ResponseWriter of the root Mux. It tracks the
// response phase in the request finalizer and enforces a single committed
// status, so a panic recovery or a late error write cannot rewrite a
// response whose headers (or body) already reached the client.
//
// It implements the optional net/http writer interfaces and Unwrap so
// that http.ResponseController, middleware wrappers and handlers can reach
// the underlying writer and preserve Flush/Hijack/Push/ReadFrom behavior.
type finalizeWriter struct {
	http.ResponseWriter
	fin *finalizer
	ctx context.Context
}

// canceled reports whether the request context has been canceled (for
// example because the client went away).
func (w *finalizeWriter) canceled() bool {
	if w.ctx == nil {
		return false
	}
	select {
	case <-w.ctx.Done():
		return true
	default:
		return false
	}
}

// WriteHeader records and forwards the first final status code. 1xx
// informational responses (other than 101 Switching Protocols) do not
// commit the response and are forwarded untouched. Writes after the request
// context was canceled are refused so a middleware can still log or run
// cleanup, but cannot produce a fresh response for a gone client.
func (w *finalizeWriter) WriteHeader(code int) {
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

// Write commits an implicit 200 status on the first body write, forwards
// the bytes and advances the phase once body bytes were written.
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

// Unwrap returns the underlying ResponseWriter, enabling
// http.ResponseController and wrapper chains to reach it.
func (w *finalizeWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Flush commits an implicit 200 status if none was written yet and then
// flushes the underlying writer when it supports flushing.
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

// Hijack delegates to the underlying writer when supported and marks the
// response committed because the connection is taken over.
func (w *finalizeWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("chi: underlying ResponseWriter does not implement http.Hijacker")
	}
	w.fin.hijacked()
	return hj.Hijack()
}

// Push delegates HTTP/2 server push to the underlying writer when
// supported and reports http.ErrNotSupported otherwise.
func (w *finalizeWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

// ReadFrom uses the underlying writer's io.ReaderFrom fast path when
// available while still tracking the response phase; otherwise it copies
// through Write so tracking and status semantics apply.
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
