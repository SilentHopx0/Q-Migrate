package api

import (
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Middleware wraps http.Handler with cross-cutting concerns.
type Middleware func(http.Handler) http.Handler

// Chain combines multiple middlewares from outside in.
func Chain(h http.Handler, middlewares ...Middleware) http.Handler {
	for i := len(middlewares) - 1; i >= 0; i-- {
		h = middlewares[i](h)
	}
	return h
}

// CORSMiddleware restricts CORS headers to configured origin(s).
// Supports a single origin, comma-separated origins, wildcard "*" or prefix/suffix patterns
// such as "https://*.vercel.app". Localhost/127.0.0.1 origins are automatically allowed
// only when the configured origin list is empty or explicitly includes a local origin.
func CORSMiddleware(allowedOrigin string) Middleware {
	rawEntries := strings.Split(allowedOrigin, ",")
	var allowed []string
	allowLocalVariants := strings.TrimSpace(allowedOrigin) == ""
	for _, entry := range rawEntries {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		allowed = append(allowed, trimmed)
		if strings.HasPrefix(trimmed, "http://127.0.0.1") || strings.HasPrefix(trimmed, "http://localhost") {
			allowLocalVariants = true
		}
	}

	isOriginAllowed := func(origin string) bool {
		if allowLocalVariants && (strings.HasPrefix(origin, "http://127.0.0.1:") || strings.HasPrefix(origin, "http://localhost:")) {
			return true
		}
		for _, pattern := range allowed {
			if pattern == "*" || origin == pattern {
				return true
			}
			// Support simple subdomain wildcard like "https://*.vercel.app"
			if idx := strings.Index(pattern, "://*."); idx != -1 {
				scheme := pattern[:idx+3] // e.g. "https://"
				suffix := pattern[idx+4:] // e.g. ".vercel.app"
				if strings.HasPrefix(origin, scheme) && strings.HasSuffix(origin, suffix) {
					hostPart := strings.TrimSuffix(strings.TrimPrefix(origin, scheme), suffix)
					if hostPart != "" && !strings.Contains(hostPart, "/") {
						return true
					}
				}
			}
		}
		return false
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin != "" {
				w.Header().Add("Vary", "Origin")
				if isOriginAllowed(origin) {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
					w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Requested-With")
					w.Header().Set("Access-Control-Max-Age", "86400")
				}
			}

			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// LoggingMiddleware logs HTTP requests and latency.
func LoggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}

		next.ServeHTTP(rw, r)

		duration := time.Since(start)
		log.Printf("[HTTP] %s %s %d %s", r.Method, r.URL.Path, rw.statusCode, duration)
	})
}

// SecurityHeadersMiddleware attaches baseline security headers to every API response.
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// ipRateBucket tracks a fixed 1-minute request window for a single client IP.
type ipRateBucket struct {
	count   int
	resetAt time.Time
}

// RateLimitMiddleware enforces a bounded per-IP requests-per-minute limit.
// Setting maxPerMinute <= 0 disables rate limiting.
func RateLimitMiddleware(maxPerMinute int, trustProxyHeaders bool) Middleware {
	var (
		mu      sync.Mutex
		buckets = make(map[string]*ipRateBucket)
		lastGC  = time.Now()
	)
	const maxBuckets = 10000

	return func(next http.Handler) http.Handler {
		if maxPerMinute <= 0 {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := clientIP(r, trustProxyHeaders)
			now := time.Now()

			mu.Lock()
			// Periodically evict expired entries to keep memory bounded
			if now.Sub(lastGC) > time.Minute || len(buckets) > maxBuckets {
				for k, b := range buckets {
					if now.After(b.resetAt) {
						delete(buckets, k)
					}
				}
				lastGC = now
			}

			b, ok := buckets[ip]
			if !ok || now.After(b.resetAt) {
				b = &ipRateBucket{count: 0, resetAt: now.Add(time.Minute)}
				buckets[ip] = b
			}
			b.count++
			allowed := b.count <= maxPerMinute
			mu.Unlock()

			if !allowed {
				w.Header().Set("Retry-After", "60")
				RespondError(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many requests; please wait a minute and try again.", nil)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func clientIP(r *http.Request, trustProxyHeaders bool) string {
	if trustProxyHeaders {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if first := strings.TrimSpace(strings.Split(xff, ",")[0]); first != "" {
				return first
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

// RecoveryMiddleware catches panics and returns a structured 500 error.
func RecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[PANIC] %v", rec)
				RespondError(w, http.StatusInternalServerError, "INTERNAL_ERROR", "An unexpected server error occurred", nil)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type responseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}
