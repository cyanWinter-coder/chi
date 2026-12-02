package middleware

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

// recovererCountingWriter counts WriteHeader calls reaching the underlying
// recorder and exposes the recorder's status.
type recovererCountingWriter struct {
	http.ResponseWriter
	writeHeaderCalls int
}

func (w *recovererCountingWriter) WriteHeader(code int) {
	w.writeHeaderCalls++
	w.ResponseWriter.WriteHeader(code)
}

func (w *recovererCountingWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// silenceRecovererStack redirects the pretty stack printer away from stderr
// for the duration of a test.
func silenceRecovererStack(t *testing.T) *bytes.Buffer {
	t.Helper()
	old := recovererErrorWriter
	buf := &bytes.Buffer{}
	recovererErrorWriter = buf
	t.Cleanup(func() { recovererErrorWriter = old })
	return buf
}

func TestRecovererWrites500WhenNothingCommitted(t *testing.T) {
	silenceRecovererStack(t)

	h := Recoverer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("boom before write")
	}))

	recorder := httptest.NewRecorder()
	cw := &recovererCountingWriter{ResponseWriter: recorder}
	h.ServeHTTP(cw, httptest.NewRequest("GET", "/", nil))

	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", recorder.Code)
	}
	if cw.writeHeaderCalls != 1 {
		t.Fatalf("WriteHeader calls = %d, want exactly 1 (the 500)", cw.writeHeaderCalls)
	}
}

func TestRecovererDoesNotAppendErrorAfterHeadersCommitted(t *testing.T) {
	silenceRecovererStack(t)

	h := Recoverer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial-body"))
		panic("late panic after commit")
	}))

	recorder := httptest.NewRecorder()
	cw := &recovererCountingWriter{ResponseWriter: recorder}
	h.ServeHTTP(cw, httptest.NewRequest("GET", "/", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (committed status preserved)", recorder.Code)
	}
	if recorder.Body.String() != "partial-body" {
		t.Fatalf("body = %q, want %q", recorder.Body.String(), "partial-body")
	}
	if cw.writeHeaderCalls != 1 {
		t.Fatalf("WriteHeader calls = %d, want exactly 1 (handler's 200 only; no second 500)", cw.writeHeaderCalls)
	}
}

func TestRecovererPreservesCommittedErrorStatus(t *testing.T) {
	silenceRecovererStack(t)

	h := Recoverer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("bad request"))
		panic("after 400")
	}))

	recorder := httptest.NewRecorder()
	cw := &recovererCountingWriter{ResponseWriter: recorder}
	h.ServeHTTP(cw, httptest.NewRequest("GET", "/", nil))

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 preserved", recorder.Code)
	}
	if cw.writeHeaderCalls != 1 {
		t.Fatalf("WriteHeader calls = %d, want exactly 1 (the 400 only)", cw.writeHeaderCalls)
	}
}

func TestRecovererNoRewriteAfterImplicitWriteHeader(t *testing.T) {
	silenceRecovererStack(t)

	// A plain Write without an explicit WriteHeader commits an implicit 200.
	h := Recoverer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("hello"))
		panic("after body write")
	}))

	recorder := httptest.NewRecorder()
	cw := &recovererCountingWriter{ResponseWriter: recorder}
	h.ServeHTTP(cw, httptest.NewRequest("GET", "/", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	if recorder.Body.String() != "hello" {
		t.Fatalf("body = %q", recorder.Body.String())
	}
	if cw.writeHeaderCalls != 1 {
		// The implicit 200 is flushed through one WriteHeader; the
		// recoverer must not add a second one.
		t.Fatalf("WriteHeader calls = %d, want exactly 1", cw.writeHeaderCalls)
	}
}

// TestRecovererWithChiRouterLatePanic exercises Recoverer through a real
// chi router together with the root completion coordinator, mirroring the
// production middleware ordering.
func TestRecovererWithChiRouterLatePanic(t *testing.T) {
	silenceRecovererStack(t)

	r := chi.NewRouter()
	r.Use(Recoverer)
	r.Get("/partial", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("accepted-partial"))
		panic("router late panic")
	})

	recorder := httptest.NewRecorder()
	r.ServeHTTP(recorder, httptest.NewRequest("GET", "/partial", nil))

	if recorder.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", recorder.Code)
	}
	if recorder.Body.String() != "accepted-partial" {
		t.Fatalf("body = %q", recorder.Body.String())
	}
}
