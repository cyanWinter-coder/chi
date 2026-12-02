package middleware

import (
	"bufio"
	"compress/flate"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

var defaultCompressibleContentTypes = []string{
	"text/html",
	"text/css",
	"text/plain",
	"text/javascript",
	"text/markdown",
	"text/csv",
	"text/vtt",
	"application/javascript",
	"application/x-javascript",
	"application/json",
	"application/atom+xml",
	"application/rss+xml",
	"application/xml",
	"text/xml",
	"image/svg+xml",
}

// Compress is a middleware that compresses response
// body of a given content types to a data format based
// on Accept-Encoding request header. It uses a given
// compression level.
//
// NOTE: make sure to set the Content-Type header on your response
// otherwise this middleware will not compress the response body. For ex, in
// your handler you should set w.Header().Set("Content-Type", http.DetectContentType(yourBody))
// or set it manually.
//
// Passing a compression level of 5 is sensible value
func Compress(level int, types ...string) func(next http.Handler) http.Handler {
	compressor := NewCompressor(level, types...)
	return compressor.Handler
}

// Compressor represents a set of encoding configurations.
type Compressor struct {
	// The mapping of encoder names to encoder functions.
	encoders map[string]EncoderFunc
	// The mapping of pooled encoders to pools.
	pooledEncoders map[string]*sync.Pool
	// The set of content types allowed to be compressed.
	allowedTypes     map[string]struct{}
	allowedWildcards map[string]struct{}
	// The list of encoders in order of decreasing precedence.
	encodingPrecedence []string
	level              int // The compression level.
}

// NewCompressor creates a new Compressor that will handle encoding responses.
//
// The level should be one of the ones defined in the flate package.
// The types are the content types that are allowed to be compressed.
//
// Catch-all wildcards ("*/*", "/*") are rejected: compressing every response
// wastes CPU on already-compressed types like zip, jpeg or png. Pass explicit
// types instead, e.g. "text/html" or "application/*".
func NewCompressor(level int, types ...string) *Compressor {
	// If types are provided, set those as the allowed types. If none are
	// provided, use the default list.
	allowedTypes := make(map[string]struct{})
	allowedWildcards := make(map[string]struct{})
	if len(types) > 0 {
		for _, t := range types {
			if strings.Contains(strings.TrimSuffix(t, "/*"), "*") {
				panic(fmt.Sprintf("middleware/compress: Unsupported content-type wildcard pattern '%s'. Only '<type>/*' supported", t))
			}
			if before, ok := strings.CutSuffix(t, "/*"); ok {
				if before == "" {
					panic(fmt.Sprintf("middleware/compress: Unsupported content-type wildcard pattern '%s'. Only '<type>/*' supported", t))
				}
				allowedWildcards[before] = struct{}{}
			} else {
				allowedTypes[t] = struct{}{}
			}
		}
	} else {
		for _, t := range defaultCompressibleContentTypes {
			allowedTypes[t] = struct{}{}
		}
	}

	c := &Compressor{
		level:            level,
		encoders:         make(map[string]EncoderFunc),
		pooledEncoders:   make(map[string]*sync.Pool),
		allowedTypes:     allowedTypes,
		allowedWildcards: allowedWildcards,
	}

	// Set the default encoders.  The precedence order uses the reverse
	// ordering that the encoders were added. This means adding new encoders
	// will move them to the front of the order.
	//
	// TODO:
	// lzma: Opera.
	// sdch: Chrome, Android. Gzip output + dictionary header.
	// br:   Brotli, see https://github.com/go-chi/chi/pull/326

	// HTTP 1.1 "deflate" (RFC 2616) stands for DEFLATE data (RFC 1951)
	// wrapped with zlib (RFC 1950). The zlib wrapper uses Adler-32
	// checksum compared to CRC-32 used in "gzip" and thus is faster.
	//
	// But.. some old browsers (MSIE, Safari 5.1) incorrectly expect
	// raw DEFLATE data only, without the mentioned zlib wrapper.
	// Because of this major confusion, most modern browsers try it
	// both ways, first looking for zlib headers.
	// Quote by Mark Adler: http://stackoverflow.com/a/9186091/385548
	//
	// The list of browsers having problems is quite big, see:
	// http://zoompf.com/blog/2012/02/lose-the-wait-http-compression
	// https://web.archive.org/web/20120321182910/http://www.vervestudios.co/projects/compression-tests/results
	//
	// That's why we prefer gzip over deflate. It's just more reliable
	// and not significantly slower than deflate.
	c.SetEncoder("deflate", encoderDeflate)

	// TODO: Exception for old MSIE browsers that can't handle non-HTML?
	// https://zoompf.com/blog/2012/02/lose-the-wait-http-compression
	c.SetEncoder("gzip", encoderGzip)

	// NOTE: Not implemented, intentionally:
	// case "compress": // LZW. Deprecated.
	// case "bzip2":    // Too slow on-the-fly.
	// case "zopfli":   // Too slow on-the-fly.
	// case "xz":       // Too slow on-the-fly.
	return c
}

// SetEncoder can be used to set the implementation of a compression algorithm.
//
// The encoding should be a standardised identifier. See:
// https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Accept-Encoding
//
// For example, add the Brotli algorithm:
//
//	import "github.com/google/brotli/go/cbrotli"
//
//	compressor := middleware.NewCompressor(5, "text/html")
//	compressor.SetEncoder("br", func(w io.Writer, level int) io.Writer {
//		return cbrotli.NewWriter(w, cbrotli.WriterOptions{Quality: level})
//	})
//
// Alternatively, this Cgo-free Brotli module can be used:
//
//	import "github.com/andybalholm/brotli"
//
//	compressor := middleware.NewCompressor(5, "text/html")
//
//	compressor.SetEncoder("br", func(w io.Writer, level int) io.Writer {
//		return brotli.NewWriterV2(w, level)
//	})
func (c *Compressor) SetEncoder(encoding string, fn EncoderFunc) {
	encoding = strings.ToLower(encoding)
	if encoding == "" {
		panic("the encoding can not be empty")
	}
	if fn == nil {
		panic("attempted to set a nil encoder function")
	}

	// If we are adding a new encoder that is already registered, we have to
	// clear that one out first.
	delete(c.pooledEncoders, encoding)
	delete(c.encoders, encoding)

	// If the encoder supports Resetting (IoReseterWriter), then it can be pooled.
	encoder := fn(io.Discard, c.level)
	if _, ok := encoder.(ioResetterWriter); ok {
		pool := &sync.Pool{
			New: func() any {
				return fn(io.Discard, c.level)
			},
		}
		c.pooledEncoders[encoding] = pool
	}
	// If the encoder is not in the pooledEncoders, add it to the normal encoders.
	if _, ok := c.pooledEncoders[encoding]; !ok {
		c.encoders[encoding] = fn
	}

	for i, v := range c.encodingPrecedence {
		if v == encoding {
			c.encodingPrecedence = append(c.encodingPrecedence[:i], c.encodingPrecedence[i+1:]...)
		}
	}

	c.encodingPrecedence = append([]string{encoding}, c.encodingPrecedence...)
}

// Handler returns a new middleware that will compress the response based on the
// current Compressor.
func (c *Compressor) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		encoder, encoding, cleanup := c.selectEncoder(r.Header, w)

		cw := &compressResponseWriter{
			ResponseWriter:   w,
			w:                w,
			contentTypes:     c.allowedTypes,
			contentWildcards: c.allowedWildcards,
			encoding:         encoding,
			isHead:           r.Method == http.MethodHead,
			compressible:     false, // determined when the first byte is written
		}
		if encoder != nil {
			cw.w = encoder
		}
		// Re-add the encoder to the pool if applicable.
		defer cleanup()
		defer cw.Close()

		next.ServeHTTP(cw, r)
	})
}

// selectEncoder returns the encoder, the name of the encoder, and a closer function.
// Exactly one representation is chosen: the server-side encoder with the highest
// precedence that the client accepts (per RFC 9110 quality values). If no
// configured encoder is acceptable, no encoding is selected and the response is
// written as-is.
func (c *Compressor) selectEncoder(h http.Header, w io.Writer) (io.Writer, string, func()) {
	// A request without an Accept-Encoding header expresses no encoding
	// preference, so the response is sent unencoded.
	accepted, present := parseAcceptEncoding(h.Get("Accept-Encoding"))
	if !present {
		return nil, "", func() {}
	}

	// Find supported encoder by accepted list by precedence
	for _, name := range c.encodingPrecedence {
		if !accepted.allows(name) {
			continue
		}
		if pool, ok := c.pooledEncoders[name]; ok {
			encoder := pool.Get().(ioResetterWriter)
			cleanup := func() {
				pool.Put(encoder)
			}
			encoder.Reset(w)
			return encoder, name, cleanup
		}
		if fn, ok := c.encoders[name]; ok {
			return fn(w, c.level), name, func() {}
		}
	}

	// No encoder found to match the accepted encoding
	return nil, "", func() {}
}

// acceptToken is one entry of a parsed Accept-Encoding header.
type acceptToken struct {
	q float64
}

// acceptEncodings maps lower-cased encoding names to their parsed quality
// values. starQ holds the quality of a "*" entry, when present.
type acceptEncodings struct {
	tokens map[string]acceptToken
	// star is set when the header contains a "*" entry.
	star  bool
	starQ float64
}

// parseAcceptEncoding parses an Accept-Encoding header value following
// RFC 9110 §12.5.3. Encoding names are matched case-insensitively and
// parameters other than q are ignored. The boolean result reports whether
// the request carried the header at all: a missing header expresses no
// preference and the response is then sent unencoded.
func parseAcceptEncoding(header string) (acceptEncodings, bool) {
	result := acceptEncodings{tokens: make(map[string]acceptToken)}
	if strings.TrimSpace(header) == "" {
		return result, false
	}
	for _, part := range strings.Split(header, ",") {
		name, params, found := strings.Cut(part, ";")
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}

		q := 1.0
		if found {
			for _, param := range strings.Split(params, ";") {
				key, rawValue, ok := strings.Cut(param, "=")
				if !ok || strings.TrimSpace(key) != "q" {
					continue
				}
				// Reject malformed quality values instead of silently
				// treating them as the default weight.
				if parsed, err := strconv.ParseFloat(strings.Trim(strings.TrimSpace(rawValue), `"`), 64); err == nil {
					q = parsed
				}
			}
		}

		if name == "*" {
			result.star = true
			result.starQ = q
			continue
		}
		result.tokens[name] = acceptToken{q: q}
	}
	return result, true
}

// allows reports whether the given encoding may be used according to the
// parsed Accept-Encoding header. An explicitly listed encoding is accepted
// unless it carries q=0. An unlisted encoding is governed exclusively by the
// "*" wildcard; without a wildcard it is not advertised as acceptable.
func (a acceptEncodings) allows(encoding string) bool {
	if token, ok := a.tokens[encoding]; ok {
		return token.q > 0
	}
	return a.star && a.starQ > 0
}

// An EncoderFunc is a function that wraps the provided io.Writer with a
// streaming compression algorithm and returns it.
//
// In case of failure, the function should return nil.
type EncoderFunc func(w io.Writer, level int) io.Writer

// Interface for types that allow resetting io.Writers.
type ioResetterWriter interface {
	io.Writer
	Reset(w io.Writer)
}

type compressResponseWriter struct {
	http.ResponseWriter

	// The streaming encoder writer to be used if there is one. Otherwise,
	// this is just the normal writer.
	w                io.Writer
	contentTypes     map[string]struct{}
	contentWildcards map[string]struct{}
	encoding         string
	isHead           bool
	// headerRecorded reports whether WriteHeader was called (implicitly or
	// explicitly). The status itself is held in statusCode and only sent to
	// the underlying writer when the response is committed.
	headerRecorded bool
	// committed reports whether the status and headers were already sent to
	// the underlying ResponseWriter.
	committed bool
	// compressible reports that exactly one encoded representation was
	// selected when the response was committed.
	compressible bool
	// wroteBody reports whether real body bytes reached the encoder. It lets
	// Close() skip flushing an encoder that a bare Flush() committed but no
	// Write ever fed.
	wroteBody bool
	// statusCode records the code passed to WriteHeader; it is only read
	// after headerRecorded is set.
	statusCode int
}

func (cw *compressResponseWriter) isCompressible() bool {
	// Parse the first part of the Content-Type response header.
	contentType := cw.Header().Get("Content-Type")
	contentType, _, _ = strings.Cut(contentType, ";")

	// Is the content type compressible?
	if _, ok := cw.contentTypes[contentType]; ok {
		return true
	}
	if contentType, _, hadSlash := strings.Cut(contentType, "/"); hadSlash {
		_, ok := cw.contentWildcards[contentType]
		return ok
	}
	return false
}

// shouldCompress applies the representation negotiation rules to the
// current response headers. It never mutates anything.
func (cw *compressResponseWriter) shouldCompress() bool {
	// HEAD responses never carry a body and bodyless statuses (e.g. 204,
	// 304) forbid one: no representation is selected.
	if cw.isHead || bodylessStatus(cw.statusCode) {
		return false
	}

	// The response already declares a representation: pre-encoded content
	// passes through untouched instead of being compressed a second time.
	if cw.Header().Get("Content-Encoding") != "" {
		return false
	}

	return cw.encoding != "" && cw.isCompressible()
}

func (cw *compressResponseWriter) WriteHeader(code int) {
	if cw.headerRecorded {
		// Once committed, propagate additional calls the same way the
		// standard server does; before commit, keep only the first status.
		if cw.committed {
			cw.ResponseWriter.WriteHeader(code)
		}
		return
	}
	cw.headerRecorded = true
	cw.statusCode = code

	// Bodyless responses are committed immediately: they never get a body,
	// so their headers must be sent exactly as the handler set them.
	if cw.isHead || bodylessStatus(code) {
		cw.commit()
	}
}

// commit sends the status code and the negotiated headers to the underlying
// writer. It runs at most once and only when the headers are about to become
// immutable, i.e. on the first body write or a flush of a bodyful response.
func (cw *compressResponseWriter) commit() {
	if cw.committed {
		return
	}
	cw.committed = true

	if cw.shouldCompress() {
		// Select exactly one representation while the headers are mutable.
		cw.compressible = true
		cw.Header().Set("Content-Encoding", cw.encoding)
		cw.Header().Add("Vary", "Accept-Encoding")

		// The content-length after compression is unknown.
		cw.Header().Del("Content-Length")
	}

	cw.ResponseWriter.WriteHeader(cw.statusCode)
}

// bodylessStatus reports whether the given status code forbids a message
// body, per RFC 9110 §8.6 and §15.4.
func bodylessStatus(code int) bool {
	return code == http.StatusNoContent ||
		code == http.StatusNotModified ||
		code < 200
}

func (cw *compressResponseWriter) Write(p []byte) (int, error) {
	if !cw.headerRecorded {
		cw.WriteHeader(http.StatusOK)
	}

	// HEAD responses never carry a body and bodyless statuses reject writes;
	// return the same error the standard server would and leave the response
	// headers untouched.
	if cw.isHead || bodylessStatus(cw.statusCode) {
		return 0, http.ErrBodyNotAllowed
	}

	// A zero-length write carries no bytes, so it neither commits the headers
	// nor starts an encoder. A response made exclusively of such writes stays
	// header-only with no encoding framing.
	if len(p) == 0 {
		return 0, nil
	}

	// Commit on the first byte. A response whose body is never written is
	// committed by the deferred Close() without ever selecting an encoding.
	cw.commit()
	cw.wroteBody = true
	return cw.writer().Write(p)
}

func (cw *compressResponseWriter) writer() io.Writer {
	if cw.compressible {
		return cw.w
	}
	return cw.ResponseWriter
}

type compressFlusher interface {
	Flush() error
}

func (cw *compressResponseWriter) Flush() {
	// Flushing commits the headers, applying representation negotiation
	// before they become immutable.
	if !cw.headerRecorded {
		cw.WriteHeader(http.StatusOK)
	}
	cw.commit()

	if f, ok := cw.writer().(http.Flusher); ok {
		f.Flush()
	}
	// If the underlying writer has a compression flush signature,
	// call this Flush() method instead
	if f, ok := cw.writer().(compressFlusher); ok {
		f.Flush()

		// Also flush the underlying response writer
		if f, ok := cw.ResponseWriter.(http.Flusher); ok {
			f.Flush()
		}
	}
}

func (cw *compressResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hj, ok := cw.writer().(http.Hijacker); ok {
		return hj.Hijack()
	}
	return nil, nil, errors.New("chi/middleware: http.Hijacker is unavailable on the writer")
}

func (cw *compressResponseWriter) Push(target string, opts *http.PushOptions) error {
	if ps, ok := cw.writer().(http.Pusher); ok {
		return ps.Push(target, opts)
	}
	return errors.New("chi/middleware: http.Pusher is unavailable on the writer")
}

func (cw *compressResponseWriter) Close() error {
	// A response whose body was never written (e.g. an explicit WriteHeader
	// followed by no writes) is committed without selecting an encoding: it
	// keeps exactly the headers the handler set and gets no encoding framing.
	if !cw.committed {
		cw.statusCode = cw.effectiveStatus()
		cw.committed = true
		cw.ResponseWriter.WriteHeader(cw.statusCode)
	}
	// Only flush the encoder when it actually received body bytes; closing a
	// gzip/deflate writer that a bare Flush() committed but no Write fed would
	// append an empty encoding stream to the response.
	if c, ok := cw.writer().(io.WriteCloser); ok && cw.compressible && cw.wroteBody {
		return c.Close()
	}
	return errors.New("chi/middleware: io.WriteCloser is unavailable on the writer")
}

// effectiveStatus returns the recorded status, defaulting to 200 OK when the
// handler never called WriteHeader.
func (cw *compressResponseWriter) effectiveStatus() int {
	if cw.headerRecorded {
		return cw.statusCode
	}
	return http.StatusOK
}

func (cw *compressResponseWriter) Unwrap() http.ResponseWriter {
	return cw.ResponseWriter
}

func encoderGzip(w io.Writer, level int) io.Writer {
	gw, err := gzip.NewWriterLevel(w, level)
	if err != nil {
		return nil
	}
	return gw
}

func encoderDeflate(w io.Writer, level int) io.Writer {
	dw, err := flate.NewWriter(w, level)
	if err != nil {
		return nil
	}
	return dw
}
