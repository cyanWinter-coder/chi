package middleware

import (
	"context"
	"io"
	"net/http"
	"time"
)

// Timeout is a middleware that cancels ctx after a given timeout and return
// a 504 Gateway Timeout error to the client.
//
// It's required that you select the ctx.Done() channel to check for the signal
// if the context has reached its deadline and return, otherwise the timeout
// signal will be just ignored.
//
// ie. a route/handler may look like:
//
//	r.Get("/long", func(w http.ResponseWriter, r *http.Request) {
//		ctx := r.Context()
//		processTime := time.Duration(rand.Intn(4)+1) * time.Second
//
//		select {
//		case <-ctx.Done():
//			return
//
//		case <-time.After(processTime):
//			// The above channel simulates some hard work.
//		}
//
//		w.Write([]byte("done"))
//	})
//
// The deadline context is also attached to the request body: a blocked body
// read (for example a slow client sending a large request body) is interrupted
// as soon as the deadline is reached, so the handler chain unwinds and permits
// held by outer concurrency limiters such as Throttle are released.
//
// The response writer is wrapped so the 504 is only written when the handler
// has not already committed a response; a handler that produced its own status
// (including a timeout status) keeps that response instead of triggering a
// superfluous WriteHeader.
func Timeout(timeout time.Duration) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		fn := func(w http.ResponseWriter, r *http.Request) {
			ctx, cancel := context.WithTimeout(r.Context(), timeout)
			defer cancel()

			tw := &timeoutWriter{ResponseWriter: w}
			r = r.WithContext(ctx)
			if r.Body != nil {
				r.Body = &contextBodyReadCloser{ctx: ctx, ReadCloser: r.Body}
			}

			next.ServeHTTP(tw, r)

			// Only the middleware itself may emit the timeout status, and
			// only if nothing was written to the response yet. If the handler
			// (or an inner middleware such as Throttle) already committed a
			// status, that response wins.
			if ctx.Err() == context.DeadlineExceeded && !tw.wroteHeader {
				tw.WriteHeader(http.StatusGatewayTimeout)
			}
		}
		return http.HandlerFunc(fn)
	}
}

// timeoutWriter tracks whether the response status has been committed so the
// Timeout middleware does not write a second status after the handler has
// already responded. It is a pass-through writer and forwards Flush and
// Unwrap so streaming and response-controller integrations keep working.
type timeoutWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (w *timeoutWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *timeoutWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
		w.ResponseWriter.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (w *timeoutWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		if !w.wroteHeader {
			w.wroteHeader = true
			w.ResponseWriter.WriteHeader(http.StatusOK)
		}
		f.Flush()
	}
}

// Unwrap returns the wrapped ResponseWriter so http.ResponseController and
// other unwrapping wrappers can reach the underlying writer capabilities.
func (w *timeoutWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// contextBodyReadCloser interrupts a blocked Read as soon as ctx is canceled
// or reaches its deadline. The underlying read continues in a short-lived
// helper goroutine until the reader unblocks; the caller observes the context
// error promptly and the request chain can unwind.
type contextBodyReadCloser struct {
	ctx context.Context
	io.ReadCloser
}

func (b *contextBodyReadCloser) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}

	type readResult struct {
		n   int
		err error
	}
	results := make(chan readResult, 1)
	go func() {
		n, err := b.ReadCloser.Read(p)
		results <- readResult{n: n, err: err}
	}()

	select {
	case res := <-results:
		return res.n, res.err
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	}
}
