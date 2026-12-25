// redact.go strips credentials and token-shaped material from any string that
// might end up in logs, error responses, or CPAMP usage bodies. All plugin
// code that surfaces upstream error text must route through redactSecrets
// (or truncateRedacted when a length cap is also needed).
package main

import "regexp"

var (
	redactREAuthQuotedDQ = regexp.MustCompile(`(?i)(["']?Authorization["']?\s*[:=]\s*")((?:\\.|[^"\\])*)(")`)
	redactREAuthQuotedSQ = regexp.MustCompile(`(?i)(["']?Authorization["']?\s*[:=]\s*')((?:\\.|[^'\\])*)(')`)
	redactREAuthBare     = regexp.MustCompile(`(?i)(Authorization\s*[:=]\s*(?:Basic|Bearer|Digest|Negotiate|Token)\s+)([^\r\n]+)`)
	redactREAuthScheme   = regexp.MustCompile(`(?i)(Authorization\s*[:=]\s*(?:Basic|Bearer|Digest|Negotiate|Token)\s+)(\S+)`)
	redactREBearer       = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._\-+/=]{8,}`)
	redactREJWT          = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b`)
	redactRETokenKV      = regexp.MustCompile(`(?i)((?:access_token|refresh_token|id_token)\s*[=:]\s*)([A-Za-z0-9._\-+/=]{12,})`)
	// redactREKV catches non-JWT secrets (API keys, passwords, non-JWT refresh
	// tokens) under common header/field names with =, :, or ": " separators.
	// Values must be >=8 non-space/non-delimiter characters so short words like
	// "token=abc" are untouched.
	redactREKV = regexp.MustCompile(`(?i)(["']?(?:refreshToken|refresh_token|X-Refresh-Token|accessToken|access_token|x-access-token|authorization|api_key|api-key|secret|password)["']?\s*[:=]\s*["']?)[^"',\s{}]{8,}`)
	// redactREJWTLoose catches JWTs that appear bare in a JSON value or path —
	// no Bearer prefix, no access_token key. Two-segment and three-segment both
	// match (some upstreams return header.payload only when signature is empty).
	redactREJWTLoose = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}(?:\.[A-Za-z0-9_\-]{4,}){1,2}\b`)
	redactREEmail    = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	redactREAuthFile = regexp.MustCompile(`(?i)workbuddy-[A-Za-z0-9_-]{1,}\.json`)
)

// redactSecrets strips bearer tokens / JWT-like blobs from error bodies before usage publish.
func redactSecrets(s string) string {
	if s == "" {
		return s
	}
	// Authorization values: quoted whole-value (escape-aware) first, then bare header (= or : separator)
	s = redactREAuthQuotedDQ.ReplaceAllString(s, "${1}***${3}")
	s = redactREAuthQuotedSQ.ReplaceAllString(s, "${1}***${3}")
	s = redactREAuthBare.ReplaceAllString(s, "${1}***")
	s = redactREAuthScheme.ReplaceAllString(s, "${1}***")
	// Bearer tokens
	s = redactREBearer.ReplaceAllString(s, "Bearer ***")
	// long JWT-ish segments
	s = redactREJWT.ReplaceAllString(s, "***jwt***")
	// key-value secrets (refreshToken, X-Refresh-Token, api_key, password, …)
	s = redactREKV.ReplaceAllString(s, "${1}***")
	// access_token / refresh_token query-or-json fragments (best-effort)
	s = redactRETokenKV.ReplaceAllString(s, "${1}***")
	// loose JWT fallback: bare header.payload(.sig) without Bearer / kv context
	s = redactREJWTLoose.ReplaceAllString(s, "***jwt***")
	// emails and credential filenames carrying account UIDs
	s = redactREEmail.ReplaceAllString(s, "***")
	s = redactREAuthFile.ReplaceAllString(s, "workbuddy-***.json")
	return s
}

// truncateRedacted redacts secrets then truncates — use for any error body
// returned to clients / logs (A-37). publishUsage already redacts Fail.Body.
func truncateRedacted(s string, n int) string {
	return truncate(redactSecrets(s), n)
}

// truncate cuts s to at most n bytes. Caller is responsible for rune-boundary
// safety when the string may contain multi-byte UTF-8 (most callers pass
// upstream JSON which is ASCII-safe at token boundaries).
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
