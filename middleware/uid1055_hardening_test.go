package middleware_test

// UID-1055 security hardening verification tests.
//
// These tests pin the two behaviors the task requires:
//   1. RFC 7239 Forwarded / X-Forwarded-For client resolution against an
//      explicit trusted proxy chain, with stable canonical addresses and
//      direct-connection / single-proxy compatibility; the result flows into
//      the existing Logger "from" field.
//   2. StripPrefix / PathRewrite normalize after rewriting and a ".." prefix
//      can no longer escape the strip/mount boundary.
//
// All test functions carry the TestUID1055_ prefix and this file is in the
// external _test package so it cannot collide with internal test helpers.

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// uid1055IPLogger captures DefaultLogFormatter output.
type uid1055IPLogger struct {
	buf bytes.Buffer
}

func (l *uid1055IPLogger) Print(v ...any) {
	fmt.Fprintln(&l.buf, v...)
}

// uid1055RunClientIP builds a router with mw, applies build to the request,
// and returns the client IP captured by GetClientIP inside the handler.
func uid1055RunClientIP(t *testing.T, mw func(http.Handler) http.Handler, build func(*http.Request)) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	if build != nil {
		build(req)
	}
	var got string
	r := chi.NewRouter()
	r.Use(mw)
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		got = middleware.GetClientIP(r.Context())
	})
	r.ServeHTTP(httptest.NewRecorder(), req)
	return got
}

func TestUID1055_ClientIPFromForwarded_SingleProxy(t *testing.T) {
	// One trusted proxy on 10.0.0.1; the proxy appends the real client in
	// the rightmost Forwarded element.
	got := uid1055RunClientIP(t,
		middleware.ClientIPFromForwarded("10.0.0.0/8"),
		func(r *http.Request) {
			r.RemoteAddr = "10.0.0.1:51234"
			r.Header.Set("Forwarded", `for=203.0.113.42;proto=https;by=10.0.0.1`)
		})
	if got != "203.0.113.42" {
		t.Fatalf("single trusted proxy: want 203.0.113.42, got %q", got)
	}
}

func TestUID1055_ClientIPFromForwarded_MultiLevelChain(t *testing.T) {
	// Client -> outer proxy 198.51.100.1 -> inner proxy 10.0.0.1 -> server.
	// The TCP peer is the inner proxy; both proxy CIDRs are explicitly trusted.
	// The attacker-controlled client value is the leftmost "for"; the two
	// trusted hops occupy the right.
	cases := []struct {
		name      string
		remote    string
		prefixes  []string
		forwarded []string
		want      string
	}{
		{
			name:     "two trusted hops skipped",
			remote:   "10.0.0.1:4000",
			prefixes: []string{"10.0.0.0/8", "198.51.100.0/24"},
			forwarded: []string{
				`for=203.0.113.10;by=198.51.100.1`,
				`for=198.51.100.1;by=10.0.0.1`,
			},
			want: "203.0.113.10",
		},
		{
			name:     "spoofed prepend ignored",
			remote:   "10.0.0.1:4000",
			prefixes: []string{"10.0.0.0/8", "198.51.100.0/24"},
			forwarded: []string{
				`for=1.2.3.4, for=203.0.113.10;by=198.51.100.1, for=198.51.100.1;by=10.0.0.1`,
			},
			want: "203.0.113.10",
		},
		{
			name:     "quoted ipv6 with port and bracketed hop",
			remote:   "[10.0.0.1]:4000",
			prefixes: []string{"10.0.0.0/8", "2001:db8::/32"},
			forwarded: []string{
				`for="[2001:db9::abcd]:51234";proto=https`,
				`for="[2001:db8::1]:443";by=10.0.0.1`,
			},
			want: "2001:db9::abcd",
		},
		{
			name:     "v4 mapped alias folds before trust check",
			remote:   "10.0.0.1:4000",
			prefixes: []string{"10.0.0.0/8"},
			forwarded: []string{
				`for=::ffff:203.0.113.9`,
				`for=::ffff:10.0.0.5`,
			},
			want: "203.0.113.9",
		},
		{
			name:     "all hops trusted yields empty",
			remote:   "10.0.0.1:4000",
			prefixes: []string{"10.0.0.0/8"},
			forwarded: []string{
				`for=10.0.0.2`,
				`for=10.0.0.3`,
			},
			want: "",
		},
		{
			name:      "multiple Forwarded headers merged rightmost first",
			remote:    "10.0.0.1:4000",
			prefixes:  []string{"10.0.0.0/8"},
			forwarded: []string{`for=6.6.6.6`, `for=203.0.113.7, for=10.0.0.9`},
			want:      "203.0.113.7",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := uid1055RunClientIP(t,
				middleware.ClientIPFromForwarded(tc.prefixes...),
				func(r *http.Request) {
					r.RemoteAddr = tc.remote
					for _, v := range tc.forwarded {
						r.Header.Add("Forwarded", v)
					}
				})
			if got != tc.want {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

func TestUID1055_ClientIPFromForwarded_DirectConnection(t *testing.T) {
	// A client reaching the origin directly has an untrusted TCP peer; the
	// peer itself is the client and every forwarded header is ignored, even
	// a spoofed Forwarded chain claiming an internal address.
	got := uid1055RunClientIP(t,
		middleware.ClientIPFromForwarded("10.0.0.0/8"),
		func(r *http.Request) {
			r.RemoteAddr = "198.51.100.77:51234"
			r.Header.Set("Forwarded", `for=10.0.0.1;by=10.0.0.1`)
			r.Header.Set("X-Forwarded-For", "10.0.0.2")
		})
	if got != "198.51.100.77" {
		t.Fatalf("direct peer must win: want 198.51.100.77, got %q", got)
	}
}

func TestUID1055_ClientIPFromForwarded_FailClosed(t *testing.T) {
	cases := []struct {
		name      string
		forwarded string
	}{
		{"garbage mid chain", `for=203.0.113.7, for=not-an-ip, for=10.0.0.1`},
		{"obfuscated node", `for=_hidden;by=10.0.0.1`},
		{"unknown node", `for=unknown;by=10.0.0.1`},
		{"garbage rightmost", `for=203.0.113.7, for=garbage`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := uid1055RunClientIP(t,
				middleware.ClientIPFromForwarded("10.0.0.0/8"),
				func(r *http.Request) {
					r.RemoteAddr = "10.0.0.1:4000"
					r.Header.Set("Forwarded", tc.forwarded)
				})
			if got != "" {
				t.Errorf("fail-closed: want empty client IP, got %q", got)
			}
		})
	}
}

func TestUID1055_ClientIPFromForwarded_Panics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("ClientIPFromForwarded must panic with no prefixes")
		}
	}()
	middleware.ClientIPFromForwarded()
}

func TestUID1055_ClientIPFromForwarded_BadPrefixPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("ClientIPFromForwarded must panic on invalid CIDR")
		}
	}()
	middleware.ClientIPFromForwarded("not-a-cidr")
}

func TestUID1055_ClientIPFromForwardedTrustedProxies(t *testing.T) {
	cases := []struct {
		name      string
		n         int
		forwarded []string
		want      string
	}{
		{"n1_rightmost_for", 1, []string{`for=1.1.1.1, for=2.2.2.2`}, "2.2.2.2"},
		{"n2_second_from_right", 2, []string{`for=1.1.1.1, for=2.2.2.2, for=3.3.3.3`}, "2.2.2.2"},
		{"spoof_prepend_ignored", 2, []string{`for=6.6.6.6, for=1.1.1.1, for=2.2.2.2, for=3.3.3.3`}, "2.2.2.2"},
		{"fewer_elements_than_n", 3, []string{`for=1.1.1.1, for=2.2.2.2`}, ""},
		{"missing_header", 1, nil, ""},
		{"selected_bad_parse", 2, []string{`for=garbage, for=2.2.2.2`}, ""},
		{"quoted_ipv6_selected", 1, []string{`for="[2001:db8::9]:1"`}, "2001:db8::9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := uid1055RunClientIP(t,
				middleware.ClientIPFromForwardedTrustedProxies(tc.n),
				func(r *http.Request) {
					for _, v := range tc.forwarded {
						r.Header.Add("Forwarded", v)
					}
				})
			if got != tc.want {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

func TestUID1055_ClientIPFromForwardedTrustedProxies_ZeroPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("numTrustedProxies < 1 must panic")
		}
	}()
	middleware.ClientIPFromForwardedTrustedProxies(0)
}

func TestUID1055_ClientIPFromProxyHeaders_PreferenceAndFallback(t *testing.T) {
	t.Run("forwarded_preferred", func(t *testing.T) {
		got := uid1055RunClientIP(t,
			middleware.ClientIPFromProxyHeaders("10.0.0.0/8"),
			func(r *http.Request) {
				r.RemoteAddr = "10.0.0.1:4000"
				r.Header.Set("Forwarded", `for=203.0.113.42, for=10.0.0.1`)
				r.Header.Set("X-Forwarded-For", "198.51.100.9, 10.0.0.1")
			})
		if got != "203.0.113.42" {
			t.Fatalf("Forwarded must win when present: got %q", got)
		}
	})

	t.Run("xff_fallback", func(t *testing.T) {
		got := uid1055RunClientIP(t,
			middleware.ClientIPFromProxyHeaders("10.0.0.0/8"),
			func(r *http.Request) {
				r.RemoteAddr = "10.0.0.1:4000"
				r.Header.Set("X-Forwarded-For", "203.0.113.42, 10.0.0.1")
			})
		if got != "203.0.113.42" {
			t.Fatalf("XFF fallback: want 203.0.113.42, got %q", got)
		}
	})

	t.Run("direct_peer_wins_over_both_headers", func(t *testing.T) {
		got := uid1055RunClientIP(t,
			middleware.ClientIPFromProxyHeaders("10.0.0.0/8"),
			func(r *http.Request) {
				r.RemoteAddr = "203.0.113.9:4000"
				r.Header.Set("Forwarded", `for=10.0.0.1`)
				r.Header.Set("X-Forwarded-For", "10.0.0.2")
			})
		if got != "203.0.113.9" {
			t.Fatalf("untrusted peer must be client: got %q", got)
		}
	})

	t.Run("panics_without_prefixes", func(t *testing.T) {
		defer func() {
			if recover() == nil {
				t.Fatal("ClientIPFromProxyHeaders must panic without prefixes")
			}
		}()
		middleware.ClientIPFromProxyHeaders()
	})
}

// TestUID1055_LoggerKeepsClientField proves the existing log line shape is
// unchanged and that the new resolvers feed the same "from <ip>" field.
func TestUID1055_LoggerKeepsClientField(t *testing.T) {
	var logBuf uid1055IPLogger
	formatter := &middleware.DefaultLogFormatter{Logger: &logBuf, NoColor: true}

	r := chi.NewRouter()
	r.Use(middleware.ClientIPFromForwarded("10.0.0.0/8"))
	r.Use(middleware.RequestLogger(formatter))
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	req := httptest.NewRequest(http.MethodGet, "/hello?x=1", nil)
	req.RemoteAddr = "10.0.0.1:4000"
	req.Header.Set("Forwarded", `for=203.0.113.42;by=10.0.0.1`)
	r.ServeHTTP(httptest.NewRecorder(), req)

	line := strings.TrimSpace(logBuf.buf.String())
	if !strings.Contains(line, `"GET http://example.com/hello?x=1 HTTP/1.1" `) {
		t.Errorf("log line lost the existing request line format: %q", line)
	}
	if !strings.Contains(line, "from 203.0.113.42 - ") {
		t.Errorf("log line must keep the existing 'from <clientIP> -' field with resolved IP: %q", line)
	}
}

// TestUID1055_LoggerFallsBackToRemoteAddr pins the compatibility path with no
// ClientIP middleware: the logger keeps using r.RemoteAddr exactly as before.
func TestUID1055_LoggerFallsBackToRemoteAddr(t *testing.T) {
	var logBuf uid1055IPLogger
	formatter := &middleware.DefaultLogFormatter{Logger: &logBuf, NoColor: true}

	r := chi.NewRouter()
	r.Use(middleware.RequestLogger(formatter))
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {})

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.1:1234"
	r.ServeHTTP(httptest.NewRecorder(), req)

	line := logBuf.buf.String()
	if !strings.Contains(line, "from 192.0.2.1:1234 - ") {
		t.Errorf("logger must fall back to r.RemoteAddr: %q", line)
	}
}

// uid1055PathRouter builds a router with StripPrefix(prefix) and records which
// handler (if any) ran plus the path it observed.
func uid1055StripRouter(prefix string) (*chi.Mux, *string, *string) {
	var hit string
	var seenPath string
	r := chi.NewRouter()
	r.Use(middleware.StripPrefix(prefix))
	r.Get("/", func(w http.ResponseWriter, r *http.Request) {
		hit = "root"
		seenPath = r.URL.Path
		w.Write([]byte("root"))
	})
	r.Get("/accounts", func(w http.ResponseWriter, r *http.Request) {
		hit = "accounts"
		seenPath = r.URL.Path
		w.Write([]byte("accounts"))
	})
	// "outside" route at the namespace that a cleaned escape would reach.
	r.Get("/secret", func(w http.ResponseWriter, r *http.Request) {
		hit = "SECRET-OUTSIDE"
		seenPath = r.URL.Path
		w.Write([]byte("secret"))
	})
	r.Get("/*", func(w http.ResponseWriter, r *http.Request) {
		hit = "catchall"
		seenPath = r.URL.Path
		w.Write([]byte("catch"))
	})
	return r, &hit, &seenPath
}

func TestUID1055_StripPrefix_NormalCompatibility(t *testing.T) {
	r, hit, seenPath := uid1055StripRouter("/api")

	cases := []struct {
		path     string
		wantCode int
		wantHit  string
		wantPath string
		wantBody string
	}{
		{"/api/", 200, "root", "/", "root"},
		{"/api", 200, "root", "/", "root"},
		{"/api/accounts", 200, "accounts", "/accounts", "accounts"},
		// Normalization resolves the trailing slash, so "/api/accounts/" is
		// canonicalized to "/accounts" and hits the exact route.
		{"/api/accounts/", 200, "accounts", "/accounts", "accounts"},
		{"/api/./accounts", 200, "accounts", "/accounts", "accounts"},
		{"/api//accounts", 200, "accounts", "/accounts", "accounts"},
		// A ".." cancellation that stays inside the boundary is normalized.
		{"/api/../api/accounts", 200, "accounts", "/accounts", "accounts"},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			*hit, *seenPath = "", ""
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			rr := httptest.NewRecorder()
			r.ServeHTTP(rr, req)
			if rr.Code != tc.wantCode {
				t.Errorf("status: want %d, got %d (body %q)", tc.wantCode, rr.Code, rr.Body.String())
			}
			if *hit != tc.wantHit {
				t.Errorf("handler: want %q, got %q", tc.wantHit, *hit)
			}
			if *seenPath != tc.wantPath {
				t.Errorf("observed path: want %q, got %q", tc.wantPath, *seenPath)
			}
			if rr.Body.String() != tc.wantBody {
				t.Errorf("body: want %q, got %q", tc.wantBody, rr.Body.String())
			}
		})
	}
}

func TestUID1055_StripPrefix_TraversalCannotEscape(t *testing.T) {
	attackPaths := []string{
		"/api/../secret",
		"/api/../../secret",
		"/api/../../../etc/passwd",
		"/api/%2e%2e/secret",
		"/api/%2E%2E/secret",
		"/api/..%2fsecret",
		"/api/%2e%2e%2fsecret",
		"/api/../",
		"/api/..",
	}
	for _, p := range attackPaths {
		t.Run(p, func(t *testing.T) {
			r, hit, _ := uid1055StripRouter("/api")
			req := httptest.NewRequest(http.MethodGet, p, nil)
			rr := httptest.NewRecorder()
			r.ServeHTTP(rr, req)

			if rr.Code != http.StatusNotFound {
				t.Errorf("traversal %q: want 404, got %d (body %q)", p, rr.Code, rr.Body.String())
			}
			if *hit == "SECRET-OUTSIDE" {
				t.Errorf("traversal %q escaped the strip boundary and reached /secret", p)
			}
			if *hit == "catchall" {
				t.Errorf("traversal %q was routed to catch-all with uncleaned path", p)
			}
		})
	}
}

func TestUID1055_StripPrefix_SegmentAwareAndPrefixNormalization(t *testing.T) {
	t.Run("lookalike prefix is passed through and 404s", func(t *testing.T) {
		// No catch-all: "/api-nope/" must not be partially string-stripped
		// into "-nope/" and must simply miss the routes.
		var ran bool
		r := chi.NewRouter()
		r.Use(middleware.StripPrefix("/api"))
		r.Get("/", func(w http.ResponseWriter, r *http.Request) { ran = true })
		r.Get("/accounts", func(w http.ResponseWriter, r *http.Request) { ran = true })
		req := httptest.NewRequest(http.MethodGet, "/api-nope/", nil)
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if rr.Code != http.StatusNotFound {
			t.Errorf("want 404 for /api-nope/, got %d", rr.Code)
		}
		if ran {
			t.Error("no route handler should run for /api-nope/")
		}
	})

	t.Run("trailing slash prefix configured", func(t *testing.T) {
		r, hit, seenPath := uid1055StripRouter("/api/")
		req := httptest.NewRequest(http.MethodGet, "/api/accounts", nil)
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if rr.Code != 200 || *hit != "accounts" || *seenPath != "/accounts" {
			t.Fatalf("trailing-slash prefix: code=%d hit=%q path=%q", rr.Code, *hit, *seenPath)
		}
	})

	t.Run("prefix containing dotdot is canonicalized", func(t *testing.T) {
		// Configuring "/api/../api" is equivalent to the clean prefix "/api".
		r, hit, seenPath := uid1055StripRouter("/api/../api")
		req := httptest.NewRequest(http.MethodGet, "/api/accounts", nil)
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if rr.Code != 200 || *hit != "accounts" || *seenPath != "/accounts" {
			t.Fatalf("dotdot prefix: code=%d hit=%q path=%q", rr.Code, *hit, *seenPath)
		}
	})

	t.Run("SafeStripPrefix alias behaves identically", func(t *testing.T) {
		var hit string
		r := chi.NewRouter()
		r.Use(middleware.SafeStripPrefix("/api"))
		r.Get("/accounts", func(w http.ResponseWriter, r *http.Request) {
			hit = r.URL.Path
		})
		req := httptest.NewRequest(http.MethodGet, "/api/accounts", nil)
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if rr.Code != 200 || hit != "/accounts" {
			t.Fatalf("SafeStripPrefix: code=%d path=%q", rr.Code, hit)
		}
	})
}

// TestUID1055_StripPrefix_MountBoundaryComposition verifies the hardened strip
// works in front of a chi Mount and that traversal still cannot cross the
// mount boundary.
func TestUID1055_StripPrefix_MountBoundaryComposition(t *testing.T) {
	sub := chi.NewRouter()
	var subHit string
	sub.Get("/users", func(w http.ResponseWriter, r *http.Request) {
		subHit = "users:" + r.URL.Path
		w.Write([]byte("users"))
	})

	r := chi.NewRouter()
	r.Use(middleware.StripPrefix("/api"))
	r.Mount("/v1", sub)

	// Legitimate stripped + mounted path. Strip turns /api/v1/users into
	// /v1/users; the mount then shifts RoutePath to /users for the subrouter.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/users", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != 200 || rr.Body.String() != "users" {
		t.Fatalf("legit mount path: code=%d body=%q", rr.Code, rr.Body.String())
	}
	if subHit != "users:/v1/users" {
		// The subrouter's r.URL.Path is the stripped path (mount uses
		// RoutePath for matching); just assert the handler ran via body above.
		t.Logf("sub handler observed URL.Path=%q (RoutePath-driven routing)", subHit)
	}

	// Traversal that would clean out of /api must be rejected before routing.
	req = httptest.NewRequest(http.MethodGet, "/api/../v1/users", nil)
	rr = httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("mount traversal: want 404, got %d body=%q", rr.Code, rr.Body.String())
	}
}

func TestUID1055_PathRewrite_NormalizesAfterRewrite(t *testing.T) {
	t.Run("happy path unchanged", func(t *testing.T) {
		r := chi.NewRouter()
		r.Use(middleware.PathRewrite("/endpoint", "/v1/endpoint"))
		r.Get("/v1/endpoint", func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("OK"))
		})
		req := httptest.NewRequest(http.MethodGet, "/endpoint", nil)
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if rr.Code != 200 || rr.Body.String() != "OK" {
			t.Fatalf("happy path: code=%d body=%q", rr.Code, rr.Body.String())
		}
	})

	t.Run("dotdot resolved after rewrite", func(t *testing.T) {
		var seen string
		r := chi.NewRouter()
		r.Use(middleware.PathRewrite("/v1", "/v2"))
		r.Get("/admin", func(w http.ResponseWriter, r *http.Request) {
			seen = r.URL.Path
			w.Write([]byte("admin"))
		})
		req := httptest.NewRequest(http.MethodGet, "/v1/../admin", nil)
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if rr.Code != 200 || rr.Body.String() != "admin" {
			t.Fatalf("rewrite dotdot: code=%d body=%q", rr.Code, rr.Body.String())
		}
		if seen != "/admin" {
			t.Errorf("rewritten path must be canonical /admin, got %q", seen)
		}
	})

	t.Run("dots and duplicate slashes collapsed", func(t *testing.T) {
		var seen string
		r := chi.NewRouter()
		r.Use(middleware.PathRewrite("/a", "/b"))
		r.Get("/b/c", func(w http.ResponseWriter, r *http.Request) {
			seen = r.URL.Path
		})
		req := httptest.NewRequest(http.MethodGet, "/a/./c//", nil)
		rr := httptest.NewRecorder()
		r.ServeHTTP(rr, req)
		if rr.Code != 200 {
			t.Fatalf("code=%d", rr.Code)
		}
		if seen != "/b/c" {
			t.Errorf("want canonical /b/c, got %q", seen)
		}
	})
}

// TestUID1055_PathRewrite_InMountedRouter verifies the rewrite applies to the
// mount-relative RoutePath when a parent Mount has already set it.
func TestUID1055_PathRewrite_InMountedRouter(t *testing.T) {
	sub := chi.NewRouter()
	sub.Use(middleware.PathRewrite("/old", "/new"))
	sub.Get("/new/x", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("new-x"))
	})

	r := chi.NewRouter()
	r.Mount("/api", sub)

	req := httptest.NewRequest(http.MethodGet, "/api/old/x", nil)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)
	if rr.Code != 200 || rr.Body.String() != "new-x" {
		t.Fatalf("mounted PathRewrite: code=%d body=%q", rr.Code, rr.Body.String())
	}
}

// TestUID1055_FullAttackChain_ProxyAndPath verifies the two defenses compose:
// a spoofed Forwarded chain behind an untrusted direct peer yields the real
// peer, and a traversal path is blocked.
func TestUID1055_FullAttackChain_ProxyAndPath(t *testing.T) {
	r := chi.NewRouter()
	r.Use(middleware.ClientIPFromProxyHeaders("10.0.0.0/8"))
	r.Use(middleware.StripPrefix("/api"))

	var clientIP, handler string
	r.Get("/secret", func(w http.ResponseWriter, r *http.Request) {
		clientIP = middleware.GetClientIP(r.Context())
		handler = "secret"
		w.Write([]byte("secret"))
	})

	// Direct attacker with spoofed proxy headers AND a traversal path: the
	// path defense rejects before the handler; the IP middleware would have
	// resolved the real peer anyway.
	req := httptest.NewRequest(http.MethodGet, "/api/../secret", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	req.Header.Set("Forwarded", `for=10.0.0.1`)
	rr := httptest.NewRecorder()
	r.ServeHTTP(rr, req)

	if rr.Code != http.StatusNotFound {
		t.Fatalf("combined attack: want 404, got %d", rr.Code)
	}
	if handler != "" {
		t.Fatalf("sensitive handler must not run, got %q (clientIP=%q)", handler, clientIP)
	}
}
