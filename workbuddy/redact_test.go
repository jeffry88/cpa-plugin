package main

import "testing"

func TestRedactSecrets(t *testing.T) {
	in := `upstream 401: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig rest`
	got := redactSecrets(in)
	if got == in {
		t.Fatal("expected redaction")
	}
	if containsJWT(got) {
		t.Fatalf("jwt still present: %s", got)
	}
	if !contains(got, "Bearer ***") && !contains(got, "***jwt***") {
		t.Fatalf("expected redaction markers: %s", got)
	}
}

func TestRedactSecrets_TokenKV(t *testing.T) {
	in := `error access_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaaaaaaaaa.bbbbbbbbbb refresh_token=abcdef0123456789`
	got := redactSecrets(in)
	if contains(got, "abcdef0123456789") {
		t.Fatalf("refresh_token value not redacted: %s", got)
	}
	if !contains(got, "access_token=") || !contains(got, "refresh_token=") {
		t.Fatalf("key labels should remain: %s", got)
	}
}

func TestRedactSecrets_KeyValueVariants(t *testing.T) {
	cases := []string{
		"refreshToken=abcdefgh12345678",
		"X-Refresh-Token: 0123456789abcdef",
		`{"accessToken":"abcd1234efgh5678"}`,
		"api-key: sk-1234567890abcdef",
		"password=mypassword123",
	}
	for _, in := range cases {
		got := redactSecrets(in)
		if !contains(got, "***") {
			t.Fatalf("expected redaction marker for %q, got %q", in, got)
		}
		if got := truncateRedacted(in, 500); contains(got, "abcdefgh12345678") ||
			contains(got, "0123456789abcdef") || contains(got, "abcd1234efgh5678") ||
			contains(got, "sk-1234567890abcdef") || contains(got, "mypassword123") {
			t.Fatalf("truncateRedacted leaked value from %q: %q", in, got)
		}
	}
	if got := redactSecrets("token=abc"); got != "token=abc" {
		t.Fatalf("short token=abc must stay unchanged, got %q", got)
	}
}

func TestRedactSecrets_LeakVariants(t *testing.T) {
	cases := []struct {
		in   string
		leak []string
		want string
	}{
		{"Authorization: Basic dXNlcjpwYXNz", []string{"dXNlcjpwYXNz"}, "Authorization: Basic ***"},
		{`{"Authorization":"Basic dXNlcjpwYXNz"}`, []string{"dXNlcjpwYXNz", "Basic dXNlcjpwYXNz"}, `{"Authorization":"***"}`},
		{`Authorization: Digest username="u", realm="r", nonce="n", response="abcd"`, []string{"username", "realm", "nonce", "response", `"u"`, `"r"`, `"n"`, "abcd"}, "Authorization: Digest ***"},
		{"Authorization: Basic dXNlcjpwYXNz+/=", []string{"dXNlcjpwYXNz+/="}, "Authorization: Basic ***"},
		{"Authorization: Bearer abcdefgh", []string{"abcdefgh"}, "Authorization: Bearer ***"},
		{"Bearer 1234567890", []string{"1234567890"}, "Bearer ***"},
		{"alice@example.com", []string{"alice@example.com", "alice"}, "***"},
		{"open workbuddy-123456789012.json failed", []string{"workbuddy-123456789012.json", "123456789012"}, "open workbuddy-***.json failed"},
		{"open workbuddy-123456789012-2.json failed", []string{"workbuddy-123456789012-2.json", "123456789012"}, "open workbuddy-***.json failed"},
		{"open workbuddy-ab_cd12.json failed", []string{"workbuddy-ab_cd12.json", "ab_cd12"}, "open workbuddy-***.json failed"},
		{"open workbuddy-abcd1234-user_example.test.json failed", []string{"user_example.test", "abcd1234"}, "open workbuddy-***.json failed"},
		{`{"Authorization":"Digest username=\"u\", nonce=\"n\", response=\"abcd\""}`, []string{"nonce", "response", "abcd", `\"u\"`}, `{"Authorization":"***"}`},
		{`Authorization=Digest username="u", nonce="n"`, []string{"nonce", `"u"`, `"n"`}, "Authorization=Digest ***"},
		{"workbuddy-abc.json", []string{"workbuddy-abc.json", "abc"}, "workbuddy-***.json"},
		{"workbuddy-ab_cd12-2.json", []string{"ab_cd12", "workbuddy-ab_cd12-2.json"}, "workbuddy-***.json"},
		{`{"authorization":"Basic dXNlcjpwYXNz","x":1}`, []string{"dXNlcjpwYXNz", "Basic dXNlcjpwYXNz"}, `{"authorization":"***","x":1}`},
	}
	for _, tc := range cases {
		got := redactSecrets(tc.in)
		for _, leak := range tc.leak {
			if contains(got, leak) {
				t.Fatalf("redactSecrets(%q) = %q, still contains %q", tc.in, got, leak)
			}
		}
		if tc.want != "" && got != tc.want {
			t.Fatalf("redactSecrets(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if twice := redactSecrets(got); twice != got {
			t.Fatalf("redactSecrets not idempotent for %q: once=%q twice=%q", tc.in, got, twice)
		}
	}
	if got := redactSecrets("workbuddy.json"); got != "workbuddy.json" {
		t.Fatalf("legacy workbuddy.json must stay unchanged, got %q", got)
	}
}

func TestTruncateRedacted(t *testing.T) {
	// Long body with bearer must redact before truncation (A-37).
	tok := "Bearer " + "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0." + "sigsigsigsig"
	in := "upstream 401: " + tok + " " + repeat("x", 300)
	got := truncateRedacted(in, 80)
	if contains(got, "eyJhbGci") {
		t.Fatalf("token leaked after truncateRedacted: %s", got)
	}
	if len(got) > 80 {
		t.Fatalf("len=%d want <=80: %s", len(got), got)
	}
}

func repeat(s string, n int) string {
	out := make([]byte, 0, len(s)*n)
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
func containsJWT(s string) bool {
	// crude: three base64url-ish segments starting with eyJ
	return indexOf(s, "eyJ") >= 0 && indexOf(s, ".eyJ") >= 0
}
