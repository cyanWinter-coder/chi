package middleware

import (
	"compress/flate"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestCompressor(t *testing.T) {
	r := chi.NewRouter()

	compressor := NewCompressor(5, "text/html", "text/css")
	if len(compressor.encoders) != 0 || len(compressor.pooledEncoders) != 2 {
		t.Errorf("gzip and deflate should be pooled")
	}

	compressor.SetEncoder("nop", func(w io.Writer, _ int) io.Writer {
		return w
	})

	if len(compressor.encoders) != 1 {
		t.Errorf("nop encoder should be stored in the encoders map")
	}

	r.Use(compressor.Handler)

	r.Get("/gethtml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("textstring"))
	})

	r.Get("/getcss", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("textstring"))
	})

	r.Get("/getplain", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("textstring"))
	})

	ts := httptest.NewServer(r)
	defer ts.Close()

	tests := []struct {
		name              string
		path              string
		expectedEncoding  string
		acceptedEncodings []string
	}{
		{
			name:              "no expected encodings due to no accepted encodings",
			path:              "/gethtml",
			acceptedEncodings: nil,
			expectedEncoding:  "",
		},
		{
			name:              "no expected encodings due to content type",
			path:              "/getplain",
			acceptedEncodings: nil,
			expectedEncoding:  "",
		},
		{
			name:              "gzip is only encoding",
			path:              "/gethtml",
			acceptedEncodings: []string{"gzip"},
			expectedEncoding:  "gzip",
		},
		{
			name:              "gzip is preferred over deflate",
			path:              "/getcss",
			acceptedEncodings: []string{"gzip", "deflate"},
			expectedEncoding:  "gzip",
		},
		{
			name:              "deflate is used",
			path:              "/getcss",
			acceptedEncodings: []string{"deflate"},
			expectedEncoding:  "deflate",
		},
		{

			name:              "nop is preferred",
			path:              "/getcss",
			acceptedEncodings: []string{"nop, gzip, deflate"},
			expectedEncoding:  "nop",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, respString := testRequestWithAcceptedEncodings(t, ts, "GET", tc.path, tc.acceptedEncodings...)
			if respString != "textstring" {
				t.Errorf("response text doesn't match; expected:%q, got:%q", "textstring", respString)
			}
			if got := resp.Header.Get("Content-Encoding"); got != tc.expectedEncoding {
				t.Errorf("expected encoding %q but got %q", tc.expectedEncoding, got)
			}

		})

	}
}

func TestCompressorDefaultTextTypes(t *testing.T) {
	for _, contentType := range []string{"text/markdown", "text/csv", "text/vtt"} {
		t.Run(contentType, func(t *testing.T) {
			r := chi.NewRouter()
			r.Use(Compress(5))
			r.Get("/", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", contentType)
				w.Write([]byte("textstring"))
			})

			ts := httptest.NewServer(r)
			defer ts.Close()

			resp, body := testRequestWithAcceptedEncodings(t, ts, "GET", "/", "gzip")
			if body != "textstring" {
				t.Errorf("response text doesn't match; expected:%q, got:%q", "textstring", body)
			}
			if got := resp.Header.Get("Content-Encoding"); got != "gzip" {
				t.Errorf("expected encoding %q but got %q", "gzip", got)
			}
		})
	}
}

func TestCompressorWildcards(t *testing.T) {
	tests := []struct {
		name       string
		recover    string
		types      []string
		typesCount int
		wcCount    int
	}{
		{
			name:       "defaults",
			typesCount: len(defaultCompressibleContentTypes),
		},
		{
			name:       "no wildcard",
			types:      []string{"text/plain", "text/html"},
			typesCount: 2,
		},
		{
			name:    "invalid wildcard #1",
			types:   []string{"audio/*wav"},
			recover: "middleware/compress: Unsupported content-type wildcard pattern 'audio/*wav'. Only '<type>/*' supported",
		},
		{
			name:    "invalid wildcard #2",
			types:   []string{"application*/*"},
			recover: "middleware/compress: Unsupported content-type wildcard pattern 'application*/*'. Only '<type>/*' supported",
		},
		{
			name:    "catch-all wildcard #1",
			types:   []string{"*/*"},
			recover: "middleware/compress: Unsupported content-type wildcard pattern '*/*'. Only '<type>/*' supported",
		},
		{
			name:    "catch-all wildcard #2",
			types:   []string{"/*"},
			recover: "middleware/compress: Unsupported content-type wildcard pattern '/*'. Only '<type>/*' supported",
		},
		{
			name:    "valid wildcard",
			types:   []string{"text/*"},
			wcCount: 1,
		},
		{
			name:       "mixed",
			types:      []string{"audio/wav", "text/*"},
			typesCount: 1,
			wcCount:    1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer func() {
				if tt.recover == "" {
					tt.recover = "<nil>"
				}
				if r := recover(); tt.recover != fmt.Sprintf("%v", r) {
					t.Errorf("Unexpected value recovered: %v", r)
				}
			}()
			compressor := NewCompressor(5, tt.types...)
			if len(compressor.allowedTypes) != tt.typesCount {
				t.Errorf("expected %d allowedTypes, got %d", tt.typesCount, len(compressor.allowedTypes))
			}
			if len(compressor.allowedWildcards) != tt.wcCount {
				t.Errorf("expected %d allowedWildcards, got %d", tt.wcCount, len(compressor.allowedWildcards))
			}
		})
	}
}

func testRequestWithAcceptedEncodings(t *testing.T, ts *httptest.Server, method, path string, encodings ...string) (*http.Response, string) {
	req, err := http.NewRequest(method, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
		return nil, ""
	}
	if len(encodings) > 0 {
		encodingsString := strings.Join(encodings, ",")
		req.Header.Set("Accept-Encoding", encodingsString)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
		return nil, ""
	}

	respBody := decodeResponseBody(t, resp)
	defer resp.Body.Close()

	return resp, respBody
}

func decodeResponseBody(t *testing.T, resp *http.Response) string {
	var reader io.ReadCloser
	switch resp.Header.Get("Content-Encoding") {
	case "gzip":
		var err error
		reader, err = gzip.NewReader(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
	case "deflate":
		reader = flate.NewReader(resp.Body)
	default:
		reader = resp.Body
	}
	respBody, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
		return ""
	}
	reader.Close()

	return string(respBody)
}

func TestParseAcceptEncoding(t *testing.T) {
	tests := []struct {
		name     string
		header   string
		encoding string
		present  bool
		allowed  bool
	}{
		{name: "missing header", header: "", present: false, encoding: "gzip"},
		{name: "blank header", header: "   ", present: false, encoding: "gzip"},
		{name: "exact match", header: "gzip", encoding: "gzip", present: true, allowed: true},
		{name: "case insensitive", header: "GZIP", encoding: "gzip", present: true, allowed: true},
		{name: "whitespace padded", header: "  gzip  ", encoding: "gzip", present: true, allowed: true},
		{name: "list match", header: "deflate, gzip", encoding: "gzip", present: true, allowed: true},
		{name: "positive quality", header: "gzip;q=0.5", encoding: "gzip", present: true, allowed: true},
		{name: "full quality", header: "gzip;q=1.0", encoding: "gzip", present: true, allowed: true},
		{name: "zero quality refused", header: "gzip;q=0", encoding: "gzip", present: true, allowed: false},
		{name: "zero decimal quality refused", header: "gzip;q=0.0", encoding: "gzip", present: true, allowed: false},
		{name: "substring is not a token", header: "xgzip", encoding: "gzip", present: true, allowed: false},
		{name: "bgzip does not match gzip", header: "bgzip", encoding: "gzip", present: true, allowed: false},
		{name: "wildcard accepts", header: "*", encoding: "gzip", present: true, allowed: true},
		{name: "wildcard zero refused", header: "*;q=0", encoding: "gzip", present: true, allowed: false},
		{name: "explicit zero wins over wildcard", header: "gzip;q=0, *", encoding: "gzip", present: true, allowed: false},
		{name: "other token does not imply gzip", header: "identity", encoding: "gzip", present: true, allowed: false},
		{name: "identity plus wildcard", header: "identity, *", encoding: "gzip", present: true, allowed: true},
		{name: "deflate available while gzip refused", header: "gzip;q=0, deflate", encoding: "deflate", present: true, allowed: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			accepted, present := parseAcceptEncoding(tt.header)
			if present != tt.present {
				t.Fatalf("present = %v, want %v", present, tt.present)
			}
			if !present {
				return
			}
			if got := accepted.allows(tt.encoding); got != tt.allowed {
				t.Errorf("allows(%q) = %v, want %v", tt.encoding, got, tt.allowed)
			}
		})
	}
}

// newCompressTestRouter builds a router with the Compress middleware and a
// set of handlers exercising the response shapes that must not be encoded.
func newCompressTestRouter(t *testing.T) *chi.Mux {
	t.Helper()
	r := chi.NewRouter()
	r.Use(Compress(5, "text/html", "application/json"))

	r.Get("/plain", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("textstring"))
	})
	r.Get("/preencoded", func(w http.ResponseWriter, r *http.Request) {
		var buf strings.Builder
		gw := gzip.NewWriter(&buf)
		if _, err := gw.Write([]byte("textstring")); err != nil {
			t.Fatal(err)
		}
		if err := gw.Close(); err != nil {
			t.Fatal(err)
		}
		encoded := buf.String()
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(len(encoded)))
		w.Write([]byte(encoded))
	})
	r.Method("HEAD", "/head", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", "10")
		w.Write([]byte("textstring"))
	}))
	r.Get("/no-content", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNoContent)
	})
	r.Get("/not-modified", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotModified)
	})
	r.Get("/empty", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
	})
	r.Get("/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		flusher := w.(http.Flusher)
		if _, err := w.Write([]byte("chunk1")); err != nil {
			t.Fatal(err)
		}
		flusher.Flush()
		if _, err := w.Write([]byte("chunk2")); err != nil {
			t.Fatal(err)
		}
	})
	r.Get("/charset", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte("textstring"))
	})
	r.Get("/explicit-header", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write([]byte("textstring")); err != nil {
			t.Fatal(err)
		}
	})
	return r
}

func TestCompressPreEncodedPassthrough(t *testing.T) {
	ts := httptest.NewServer(newCompressTestRouter(t))
	defer ts.Close()

	// Build the exact pre-encoded payload the handler sends, so the raw
	// response bytes can be compared byte-for-byte. A second compression pass
	// would produce a different, doubly-encoded stream.
	var buf strings.Builder
	gw := gzip.NewWriter(&buf)
	gw.Write([]byte("textstring"))
	gw.Close()
	wantRaw := buf.String()

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/preencoded", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept-Encoding", "gzip")
	// Disable transparent decompression so the raw on-wire bytes are visible.
	resp, err := noAutoDecompressTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}

	if got := resp.Header.Get("Content-Encoding"); got != "gzip" {
		t.Errorf("pre-encoded Content-Encoding = %q, want gzip (unchanged)", got)
	}
	if got := resp.Header.Get("Vary"); got != "" {
		t.Errorf("pre-encoded Vary = %q, want empty (no negotiation)", got)
	}
	if string(raw) != wantRaw {
		t.Errorf("pre-encoded body was re-encoded: got %d bytes, want the original %d-byte gzip stream", len(raw), len(wantRaw))
	}

	// Sanity check: those raw bytes decode once, proving there is exactly one
	// encoding layer.
	gr, err := gzip.NewReader(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatalf("pre-encoded body is not a valid single gzip stream: %v", err)
	}
	decoded, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("reading pre-encoded body: %v", err)
	}
	if string(decoded) != "textstring" {
		t.Errorf("pre-encoded decoded body = %q, want textstring", string(decoded))
	}
}

// noAutoDecompressTransport behaves like the default transport but does not
// advertise or transparently decode Content-Encoding, so tests can inspect the
// raw response framing.
var noAutoDecompressTransport = &http.Transport{
	DisableCompression: true,
}

func TestCompressHeadAndBodyless(t *testing.T) {
	ts := httptest.NewServer(newCompressTestRouter(t))
	defer ts.Close()

	t.Run("HEAD keeps headers and has no body", func(t *testing.T) {
		resp, body := testRequestWithAcceptedEncodings(t, ts, http.MethodHead, "/head", "gzip")
		if got := resp.Header.Get("Content-Encoding"); got != "" {
			t.Errorf("HEAD Content-Encoding = %q, want empty", got)
		}
		if got := resp.Header.Get("Content-Length"); got != "10" {
			t.Errorf("HEAD Content-Length = %q, want handler-provided 10", got)
		}
		if body != "" {
			t.Errorf("HEAD body = %q, want empty", body)
		}
	})

	for _, tc := range []struct {
		name       string
		path       string
		wantStatus int
	}{
		{name: "204 No Content", path: "/no-content", wantStatus: http.StatusNoContent},
		{name: "304 Not Modified", path: "/not-modified", wantStatus: http.StatusNotModified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := testRequestWithAcceptedEncodings(t, ts, http.MethodGet, tc.path, "gzip")
			if resp.StatusCode != tc.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			if got := resp.Header.Get("Content-Encoding"); got != "" {
				t.Errorf("Content-Encoding = %q, want empty", got)
			}
			if body != "" {
				t.Errorf("body = %q, want empty", body)
			}
		})
	}

	t.Run("empty 200 keeps length and has no framing", func(t *testing.T) {
		resp, body := testRequestWithAcceptedEncodings(t, ts, http.MethodGet, "/empty", "gzip")
		if got := resp.Header.Get("Content-Encoding"); got != "" {
			t.Errorf("empty body Content-Encoding = %q, want empty", got)
		}
		if got := resp.Header.Get("Content-Length"); got != "0" {
			t.Errorf("empty body Content-Length = %q, want 0", got)
		}
		if body != "" {
			t.Errorf("empty body = %q, want empty", body)
		}
	})
}

func TestCompressNegotiation(t *testing.T) {
	ts := httptest.NewServer(newCompressTestRouter(t))
	defer ts.Close()

	t.Run("q=0 refuses gzip and sends plain body", func(t *testing.T) {
		resp, body := testRequestWithAcceptedEncodings(t, ts, http.MethodGet, "/plain", "gzip;q=0")
		if got := resp.Header.Get("Content-Encoding"); got != "" {
			t.Errorf("Content-Encoding = %q, want empty", got)
		}
		if body != "textstring" {
			t.Errorf("body = %q, want plain textstring", body)
		}
	})

	t.Run("unknown token does not match", func(t *testing.T) {
		resp, body := testRequestWithAcceptedEncodings(t, ts, http.MethodGet, "/plain", "xgzip")
		if got := resp.Header.Get("Content-Encoding"); got != "" {
			t.Errorf("Content-Encoding = %q, want empty", got)
		}
		if body != "textstring" {
			t.Errorf("body = %q, want plain textstring", body)
		}
	})

	t.Run("wildcard selects gzip", func(t *testing.T) {
		resp, body := testRequestWithAcceptedEncodings(t, ts, http.MethodGet, "/plain", "*")
		if got := resp.Header.Get("Content-Encoding"); got != "gzip" {
			t.Errorf("Content-Encoding = %q, want gzip", got)
		}
		if body != "textstring" {
			t.Errorf("decoded body = %q, want textstring", body)
		}
	})

	t.Run("no Accept-Encoding sends unencoded", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodGet, ts.URL+"/plain", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if got := resp.Header.Get("Content-Encoding"); got != "" {
			t.Errorf("Content-Encoding = %q, want empty", got)
		}
		if string(body) != "textstring" {
			t.Errorf("body = %q, want textstring", string(body))
		}
	})
}

func TestCompressStreamingAndCharset(t *testing.T) {
	ts := httptest.NewServer(newCompressTestRouter(t))
	defer ts.Close()

	t.Run("streaming flushes produce one valid gzip stream", func(t *testing.T) {
		resp, body := testRequestWithAcceptedEncodings(t, ts, http.MethodGet, "/stream", "gzip")
		if got := resp.Header.Get("Content-Encoding"); got != "gzip" {
			t.Errorf("Content-Encoding = %q, want gzip", got)
		}
		if body != "chunk1chunk2" {
			t.Errorf("decoded stream = %q, want chunk1chunk2", body)
		}
	})

	t.Run("charset parameter still compresses", func(t *testing.T) {
		resp, body := testRequestWithAcceptedEncodings(t, ts, http.MethodGet, "/charset", "gzip")
		if got := resp.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
			t.Errorf("Content-Type = %q, want unchanged", got)
		}
		if got := resp.Header.Get("Content-Encoding"); got != "gzip" {
			t.Errorf("Content-Encoding = %q, want gzip", got)
		}
		if body != "textstring" {
			t.Errorf("decoded body = %q, want textstring", body)
		}
	})

	t.Run("explicit WriteHeader followed by a body still compresses", func(t *testing.T) {
		resp, body := testRequestWithAcceptedEncodings(t, ts, http.MethodGet, "/explicit-header", "gzip")
		if got := resp.Header.Get("Content-Encoding"); got != "gzip" {
			t.Errorf("Content-Encoding = %q, want gzip", got)
		}
		if body != "textstring" {
			t.Errorf("decoded body = %q, want textstring", body)
		}
	})
}

func TestCompressWriteEdgeCases(t *testing.T) {
	t.Run("zero-length writes never start an encoding", func(t *testing.T) {
		r := chi.NewRouter()
		r.Use(Compress(5, "text/html"))
		r.Get("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			if n, err := w.Write(nil); err != nil || n != 0 {
				t.Fatalf("nil Write = (%d, %v), want (0, nil)", n, err)
			}
			if n, err := w.Write([]byte{}); err != nil || n != 0 {
				t.Fatalf("empty Write = (%d, %v), want (0, nil)", n, err)
			}
		})

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if got := rec.Header().Get("Content-Encoding"); got != "" {
			t.Errorf("Content-Encoding = %q, want empty for an all-empty body", got)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("body length = %d, want 0", rec.Body.Len())
		}
	})

	t.Run("second WriteHeader after commit is harmless", func(t *testing.T) {
		r := chi.NewRouter()
		r.Use(Compress(5, "text/html"))
		r.Get("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			w.WriteHeader(http.StatusTeapot) // must not panic or corrupt the response
			w.Write([]byte("textstring"))
		})

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Errorf("status = %d, want the first status 200", rec.Code)
		}
		if got := rec.Header().Get("Content-Encoding"); got != "gzip" {
			t.Errorf("Content-Encoding = %q, want gzip", got)
		}
	})

	t.Run("non-compressible type passes through", func(t *testing.T) {
		r := chi.NewRouter()
		r.Use(Compress(5, "text/html"))
		r.Get("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "image/png")
			w.Header().Set("Content-Length", "4")
			w.Write([]byte("png!"))
		})

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if got := rec.Header().Get("Content-Encoding"); got != "" {
			t.Errorf("Content-Encoding = %q, want empty", got)
		}
		if got := rec.Header().Get("Content-Length"); got != "4" {
			t.Errorf("Content-Length = %q, want preserved 4", got)
		}
		if rec.Body.String() != "png!" {
			t.Errorf("body = %q, want png!", rec.Body.String())
		}
	})
}
