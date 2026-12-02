package middleware

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// forwardedHeader is the canonical RFC 7239 "Forwarded" header name.
const forwardedHeader = "Forwarded"

// ClientIPFromForwarded stores the client IP read from the RFC 7239
// [Forwarded] header, walking the proxy chain right-to-left and skipping
// any hop whose "for" address falls within one of the given trusted CIDR
// prefixes. The first address that is not trusted is the client. Read it
// with [GetClientIP].
//
// This is the structured-header counterpart of [ClientIPFromXFF]:
//
//	Forwarded: for=203.0.113.7;proto=https;by=198.51.100.1
//
// Each comma-separated element is one proxy hop; its "for" parameter is the
// node that connected to that hop. Parameters other than "for" (by, host,
// proto) are ignored for client-IP resolution. Quoted node values, ports,
// bracketed IPv6 literals and v4-mapped IPv6 (::ffff:a.b.c.d) are all
// normalized before the trust check, so an attacker cannot alias a trusted
// address past the prefix match.
//
// The TCP peer in r.RemoteAddr is treated as the rightmost hop, exactly as
// in [ClientIPFromXFF]: if it is not within a trusted prefix, it is the
// client IP and the Forwarded header is ignored. A client reaching this
// server directly therefore cannot spoof its IP through Forwarded. If
// r.RemoteAddr doesn't parse, no client IP is set (fail-closed).
//
// An unparseable "for" node (e.g. a malformed value) mid-chain aborts the
// walk and leaves no client IP set (fail-closed) — we can't safely trust
// anything left of garbage. Legitimate privacy obfuscation such as
// "for=_hidden" or "for=unknown" is not an IP and therefore also yields no
// client IP rather than a guessed one.
//
// At least one prefix is required; pass the address(es) of every proxy in
// the explicit chain, e.g. a single nginx on loopback:
//
//	r.Use(middleware.ClientIPFromForwarded("127.0.0.1/32", "::1/128"))
//
// For a fixed number of trusted proxies whose IPs are dynamic, use
// [ClientIPFromForwardedTrustedProxies] instead. When proxies emit
// X-Forwarded-For rather than Forwarded, use [ClientIPFromXFF]. To support
// both header families behind one explicit chain, use
// [ClientIPFromProxyHeaders].
//
// Panics at startup if no prefix is given or any prefix is invalid.
//
// [Forwarded]: https://www.rfc-editor.org/rfc/rfc7239
func ClientIPFromForwarded(trustedIPPrefixes ...string) func(http.Handler) http.Handler {
	if len(trustedIPPrefixes) == 0 {
		panic("middleware.ClientIPFromForwarded: at least one trusted IP prefix is required; use ClientIPFromForwardedTrustedProxies(1) to trust any peer")
	}
	prefixes := mustParsePrefixes(trustedIPPrefixes)
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var found netip.Addr
			if peer, untrusted := untrustedPeer(r, prefixes); untrusted {
				found = peer
			} else {
				walkForwarded(r.Header.Values(forwardedHeader), newChainSelector(prefixes, &found, parseForwardedAddr))
			}
			r = withClientIP(r, found)
			h.ServeHTTP(w, r)
		})
	}
}

// ClientIPFromForwardedTrustedProxies stores the client IP read from the
// RFC 7239 [Forwarded] header, given the exact number of trusted reverse
// proxies between this server and the public internet. It is the
// counting variant of [ClientIPFromForwarded] and the Forwarded counterpart
// of [ClientIPFromXFFTrustedProxies]. Read it with [GetClientIP].
//
// numTrustedProxies is the total number of proxy hops in the request path
// (one LB / nginx = 1; CDN → ALB = 2; ...). The Nth "for" node counted
// from the rightmost Forwarded element is selected; any client-prepended
// elements further left are ignored.
//
// This middleware reads ONLY the Forwarded header; it does not inspect
// r.RemoteAddr. Guarantee at the network layer (security group / firewall)
// that only your proxies can reach this server.
//
// If the Forwarded chain has fewer than numTrustedProxies elements, or the
// selected "for" node doesn't parse as an IP, no client IP is set
// (fail-closed). v4-mapped IPv6 folds to plain v4 and IPv6 zones are
// stripped before storage.
//
// Panics at startup if numTrustedProxies < 1.
//
// [Forwarded]: https://www.rfc-editor.org/rfc/rfc7239
func ClientIPFromForwardedTrustedProxies(numTrustedProxies int) func(http.Handler) http.Handler {
	if numTrustedProxies < 1 {
		panic("middleware.ClientIPFromForwardedTrustedProxies: numTrustedProxies must be >= 1")
	}
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := numTrustedProxies
			var entry string
			walkForwarded(r.Header.Values(forwardedHeader), func(forValue string) bool {
				n--
				if n == 0 {
					entry = forValue
					return true
				}
				return false
			})
			if entry != "" {
				if ip, ok := parseForwardedAddr(entry); ok {
					r = withClientIP(r, ip)
				}
			}
			h.ServeHTTP(w, r)
		})
	}
}

// ClientIPFromProxyHeaders resolves the client address from the forwarding
// headers used by a multi-level proxy chain, trusting ONLY the explicit
// CIDR prefixes passed in. It is the one-middleware choice when your proxies
// may emit either the standardized RFC 7239 Forwarded header or the de-facto
// X-Forwarded-For header (or both, across different hops).
//
// Resolution is deterministic and stable across requests:
//
//   - The TCP peer (r.RemoteAddr) is the rightmost hop. A peer outside the
//     trusted prefixes is the client itself — a direct request can never
//     spoof a forwarded address. If RemoteAddr doesn't parse, no client IP
//     is set (fail-closed).
//   - When the peer is trusted and at least one Forwarded header is present,
//     the Forwarded chain is walked right-to-left with the same
//     rightmost-untrusted policy as [ClientIPFromForwarded].
//   - Otherwise X-Forwarded-For is walked with [ClientIPFromXFF]'s policy.
//
// Both chain formats share the normalization (v4-mapped IPv6 folding, zone
// stripping) and fail-closed-on-garbage rules, so the same logical client
// resolves to the same canonical IP regardless of which header the chain
// uses. The result is stored under the shared client-IP context key and is
// picked up automatically by [Logger]'s "from" field; r.RemoteAddr is never
// mutated.
//
// At least one trusted prefix is required. Panics at startup if none is given
// or any prefix is invalid.
func ClientIPFromProxyHeaders(trustedIPPrefixes ...string) func(http.Handler) http.Handler {
	if len(trustedIPPrefixes) == 0 {
		panic("middleware.ClientIPFromProxyHeaders: at least one trusted IP prefix is required")
	}
	prefixes := mustParsePrefixes(trustedIPPrefixes)
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var found netip.Addr
			if peer, untrusted := untrustedPeer(r, prefixes); untrusted {
				found = peer
			} else if forwarded := r.Header.Values(forwardedHeader); len(forwarded) > 0 {
				walkForwarded(forwarded, newChainSelector(prefixes, &found, parseForwardedAddr))
			} else {
				walkXFF(r.Header[xForwardedForHeader], newChainSelector(prefixes, &found, parseHeaderAddr))
			}
			r = withClientIP(r, found)
			h.ServeHTTP(w, r)
		})
	}
}

// withClientIP returns r carrying ip in the shared client-IP context key.
// An invalid address leaves r unchanged, matching the last-write-wins
// contract of the ClientIPFrom* family (a later resolver that finds nothing
// must not erase an earlier value).
func withClientIP(r *http.Request, ip netip.Addr) *http.Request {
	if ip.IsValid() {
		return r.WithContext(context.WithValue(r.Context(), clientIPCtxKey, ip))
	}
	return r
}

// newChainSelector builds the right-to-left walk visitor shared by the XFF
// and Forwarded CIDR resolvers. Each entry is parsed and normalized with
// parseAddr before the trust check; a trusted entry is skipped (continue
// walking left) and the first untrusted valid entry becomes the client. An
// unparseable entry stops the walk with found left unset (fail-closed).
func newChainSelector(prefixes []netip.Prefix, found *netip.Addr, parseAddr func(string) (netip.Addr, bool)) func(entry string) bool {
	return func(entry string) bool {
		ip, ok := parseAddr(entry)
		if !ok {
			return true // fail-closed; leave found unset
		}
		if inAnyPrefix(ip, prefixes) {
			return false // trusted hop; keep walking left
		}
		*found = ip
		return true
	}
}

// walkForwarded walks the merged RFC 7239 Forwarded chain RIGHT-TO-LEFT,
// invoking visit with the raw "for" node value of each element. visit
// returns true to stop the walk.
//
// Multiple Forwarded header instances are merged in receive order, and
// elements within each header are visited from the last to the first — the
// same rightmost-first ordering [walkXFF] uses for XFF, since the hop
// closest to this server appends the rightmost element. Commas and
// semicolons inside quoted-string values (e.g. for="[2001:db8::1]:443")
// do not split elements or parameters.
func walkForwarded(headers []string, visit func(forValue string) bool) {
	for _, h := range slices.Backward(headers) {
		elements := splitForwardedElements(h)
		for i := len(elements) - 1; i >= 0; i-- {
			forValue := forwardedForValue(elements[i])
			if forValue == "" {
				continue
			}
			if visit(forValue) {
				return
			}
		}
	}
}

// splitForwardedElements splits a Forwarded header value into comma-separated
// elements, respecting double-quoted strings (a comma inside quotes is part
// of the value). Backslash escapes inside quotes are honored.
func splitForwardedElements(h string) []string {
	var elements []string
	var cur strings.Builder
	inQuotes := false
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c == '"':
			inQuotes = !inQuotes
			cur.WriteByte(c)
		case c == '\\' && inQuotes && i+1 < len(h):
			cur.WriteByte(c)
			i++
			cur.WriteByte(h[i])
		case c == ',' && !inQuotes:
			elements = append(elements, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	elements = append(elements, cur.String())
	return elements
}

// forwardedForValue extracts and trims the value of the "for" parameter from
// one Forwarded element. Parameter names are matched case-insensitively.
// Returns "" when the element has no "for" parameter.
func forwardedForValue(element string) string {
	for _, param := range splitForwardedParams(element) {
		key, value, ok := strings.Cut(param, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(key), "for") {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// splitForwardedParams splits a Forwarded element into semicolon-separated
// parameter strings, respecting quoted strings.
func splitForwardedParams(element string) []string {
	var params []string
	var cur strings.Builder
	inQuotes := false
	for i := 0; i < len(element); i++ {
		c := element[i]
		switch {
		case c == '"':
			inQuotes = !inQuotes
			cur.WriteByte(c)
		case c == '\\' && inQuotes && i+1 < len(element):
			cur.WriteByte(c)
			i++
			cur.WriteByte(element[i])
		case c == ';' && !inQuotes:
			params = append(params, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	params = append(params, cur.String())
	return params
}

// parseForwardedAddr parses a Forwarded "for" node value and normalizes it
// for storage and trust-prefix checks. Accepted shapes include:
//
//   - bare IPv4:            192.0.2.1
//   - IPv4 with port:       192.0.2.1:1234
//   - bracketed IPv6:      [2001:db8::1]
//   - bracketed IPv6+port:  [2001:db8::1]:443
//   - quoted node:          "192.0.2.1:1234" or "[2001:db8::1]:443"
//
// v4-mapped IPv6 (::ffff:a.b.c.d) folds to plain v4 and IPv6 zones are
// stripped, matching [parseHeaderAddr]. Obfuscated nodes (unknown, _hidden)
// and anything unparseable return ok=false.
func parseForwardedAddr(node string) (netip.Addr, bool) {
	s := strings.TrimSpace(node)
	if s == "" {
		return netip.Addr{}, false
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if unquoted, err := strconv.Unquote(s); err == nil {
			s = unquoted
		} else {
			s = s[1 : len(s)-1]
		}
	}

	// host:port forms (IPv4:port and [IPv6]:port)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	} else if strings.HasPrefix(s, "[") {
		// Bracketed IPv6 without a port: [2001:db8::1]
		if end := strings.IndexByte(s, ']'); end > 0 {
			s = s[1:end]
		}
	}

	ip, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap().WithZone(""), true
}
