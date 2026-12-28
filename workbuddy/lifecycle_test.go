package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

func TestShouldActOnCredits(t *testing.T) {
	cases := []struct {
		name string
		cr   *creditsSummary
		want bool
	}{
		{"nil unknown", nil, false},
		{"empty unknown", &creditsSummary{}, false},
		{"remain>0", &creditsSummary{TotalRemain: 1}, false},
		{"exhausted used", &creditsSummary{TotalRemain: 0, TotalUsed: 10}, true},
		{"exhausted packages", &creditsSummary{TotalRemain: 0, Packages: []packageSummary{{Name: "p"}}}, true},
	}
	for _, tc := range cases {
		if got := shouldActOnCredits(tc.cr); got != tc.want {
			t.Fatalf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestIsHardCreditError(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   bool
	}{
		{200, "", false},
		{500, "internal", false},
		{429, "too many requests", false}, // soft unless credit semantics
		{403, "insufficient credit", true},
		{400, "积分不足", true},
		{402, "payment required", true},
		{403, "额度不足", true},
		{400, "no credit left", true},
		{400, "余额不足", true},
		{403, "credit exhausted", true},
		{429, "rate limit exceeded", false},
		{400, "invalid request", false},
	}
	for _, tc := range cases {
		if got := isHardCreditError(tc.status, tc.body); got != tc.want {
			t.Fatalf("status=%d body=%q: got %v want %v", tc.status, tc.body, got, tc.want)
		}
	}
}

func TestHardCreditErrorRecognizesQuotaAlreadyExhausted(t *testing.T) {
	// Production shape: "积分不足" arrives with a 402 (measured in the
	// request-log bodies), which stays hard credit — the balance really is
	// spent.
	if !isHardCreditError(402, `{"message":"积分不足"}`) {
		t.Fatal("402 积分不足 not recognized")
	}
	if !isHardCreditError(400, `{"message":"额度已用尽"}`) {
		t.Fatal("额度已用尽 on a non-429 status not recognized")
	}
	// A 429 is throttling regardless of the wording it carries: upstream
	// attaches quota/credit phrasing to throttle bodies, and treating those as
	// spent balance would park a healthy account in a hard cooldown.
	if isHardCreditError(429, `{"message":"额度已用尽"}`) {
		t.Fatal("429 with credit wording must not be hard credit")
	}
	if isHardCreditError(429, `{"message":"too many requests"}`) {
		t.Fatal("pure 429 classified as hard credit")
	}
}

func TestIsSoftRateLimit(t *testing.T) {
	if !isSoftRateLimit(429, "too many requests") {
		t.Fatal("429 should be soft")
	}
	if isSoftRateLimit(403, "insufficient credit") {
		t.Fatal("hard credit must not be soft")
	}
	if isSoftRateLimit(500, "error") {
		t.Fatal("5xx not soft rate limit")
	}
}

func TestLifecycleActionFor(t *testing.T) {
	ex := &creditsSummary{TotalRemain: 0, TotalUsed: 5}
	ok := &creditsSummary{TotalRemain: 10, TotalUsed: 1}
	cases := []struct {
		name   string
		region string
		cr     *creditsSummary
		want   lifecycleAction
	}{
		{"cn exhausted", "cn", ex, lifecycleDisable},
		{"global exhausted", "global", ex, lifecycleDelete},
		{"cn ok", "cn", ok, lifecycleNone},
		{"global ok", "global", ok, lifecycleNone},
		{"unknown", "cn", nil, lifecycleNone},
	}
	for _, tc := range cases {
		if got := lifecycleActionFor(tc.region, tc.cr); got != tc.want {
			t.Fatalf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestShouldReenableCN(t *testing.T) {
	if shouldReenableCN(false, &creditsSummary{TotalRemain: 10}) {
		t.Fatal("enabled account should not reenable")
	}
	if shouldReenableCN(true, nil) {
		t.Fatal("unknown credits must not reenable")
	}
	if shouldReenableCN(true, &creditsSummary{TotalRemain: 0, TotalUsed: 5}) {
		t.Fatal("exhausted must not reenable")
	}
	if !shouldReenableCN(true, &creditsSummary{TotalRemain: 3}) {
		t.Fatal("disabled + remain should reenable")
	}
}

func TestDisplayNote(t *testing.T) {
	cn := &storedAuth{Auth: storedTokens{Domain: "www.codebuddy.cn"}}
	gl := &storedAuth{Auth: storedTokens{Domain: "www.workbuddy.ai"}}
	note := displayNote(cn, &creditsSummary{TotalRemain: 12, TotalUsed: 8, TotalSize: 20}, false)
	if !strings.Contains(note, "CN") || !strings.Contains(note, "12") || !strings.Contains(note, "8") {
		t.Fatalf("cn note = %q", note)
	}
	note = displayNote(gl, &creditsSummary{TotalRemain: 0, TotalUsed: 250, TotalSize: 250}, false)
	if !strings.Contains(note, "Global") || !strings.Contains(note, "耗尽") {
		t.Fatalf("global note = %q", note)
	}
	note = displayNote(cn, &creditsSummary{TotalRemain: 0, TotalUsed: 5}, true)
	if !strings.Contains(note, "禁用") && !strings.Contains(strings.ToLower(note), "disabled") {
		t.Fatalf("disabled note = %q", note)
	}
}

func TestBuildAuthFileJSON_ContainsDisabledAndNote(t *testing.T) {
	sa := &storedAuth{
		Auth:    storedTokens{AccessToken: "at", RefreshToken: "rt", Domain: "www.codebuddy.cn"},
		Account: storedAccount{UID: "u1", Nickname: "nick"},
	}
	raw, err := buildAuthFileJSON(nil, sa, true, "CN · test", nil)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["type"] != providerName {
		t.Fatalf("type=%v", m["type"])
	}
	if m["disabled"] != true {
		t.Fatalf("disabled=%v", m["disabled"])
	}
	if m["note"] != "CN · test" {
		t.Fatalf("note=%v", m["note"])
	}
	if m["logo"] == nil || m["logo"] == "" {
		t.Fatal("logo missing")
	}
	auth, _ := m["auth"].(map[string]any)
	if auth == nil || auth["accessToken"] != "at" {
		t.Fatalf("auth tokens lost: %v", m["auth"])
	}
}

func TestSafeWorkbuddyAuthPath(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "workbuddy-abc.json")
	if err := os.WriteFile(ok, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !isSafeWorkbuddyAuthPath(ok) {
		t.Fatalf("expected safe: %s", ok)
	}
	if isSafeWorkbuddyAuthPath(filepath.Join(dir, "other.json")) {
		t.Fatal("other.json must be rejected")
	}
	if isSafeWorkbuddyAuthPath("") {
		t.Fatal("empty rejected")
	}
	if isSafeWorkbuddyAuthPath("/etc/passwd") {
		t.Fatal("passwd rejected")
	}
}

func TestDeleteAuthFile_Idempotent(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "workbuddy-x.json")
	if err := os.WriteFile(p, []byte(`{"type":"workbuddy"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := deleteAuthFileAt(p); err != nil {
		t.Fatalf("first delete: %v", err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("file should be gone")
	}
	if err := deleteAuthFileAt(p); err != nil {
		t.Fatalf("second delete should be idempotent: %v", err)
	}
}

func TestAuthFileNameFor(t *testing.T) {
	sa := &storedAuth{Account: storedAccount{UID: "uid-1"}}
	if got := authFileNameFor(sa); got != "workbuddy-uid-1.json" {
		t.Fatalf("got %q", got)
	}
	if got := authFileNameFor(nil); got != authFileName {
		t.Fatalf("nil got %q", got)
	}
}

func TestParseDisabledFromAuthJSON(t *testing.T) {
	if parseDisabledFromAuthJSON([]byte(`{"disabled":true}`)) != true {
		t.Fatal("want true")
	}
	if parseDisabledFromAuthJSON([]byte(`{"disabled":false}`)) != false {
		t.Fatal("want false")
	}
	if parseDisabledFromAuthJSON([]byte(`{"auth":{}}`)) != false {
		t.Fatal("missing defaults false")
	}
}

func TestLabelForAuth(t *testing.T) {
	sa := &storedAuth{
		Auth:    storedTokens{Domain: "www.workbuddy.ai"},
		Account: storedAccount{Nickname: "Bob"},
	}
	got := labelForAuth(sa)
	if !strings.Contains(got, "Bob") || !strings.Contains(got, "Global") {
		t.Fatalf("label=%q", got)
	}
}

func TestIsSafeWorkbuddyAuthPath(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "workbuddy-safe.json")
	if !isSafeWorkbuddyAuthPath(ok) {
		t.Fatalf("want safe: %s", ok)
	}
	legacy := filepath.Join(dir, "workbuddy.json")
	if !isSafeWorkbuddyAuthPath(legacy) {
		t.Fatalf("want legacy safe: %s", legacy)
	}
	bad := filepath.Join(dir, "evil.json")
	if isSafeWorkbuddyAuthPath(bad) {
		t.Fatalf("want unsafe: %s", bad)
	}
	if isSafeWorkbuddyAuthPath("") {
		t.Fatal("empty path must be unsafe")
	}
	// Traversal: explicit ".." in the raw string before filepath.Join cleans it.
	if isSafeWorkbuddyAuthPath("/auth/../workbuddy-x.json") {
		t.Fatal("path with .. must be rejected")
	}
	// /etc/workbuddy-evil.json has valid basename but is NOT under auth dir.
	// isSafeWorkbuddyAuthPath only validates basename + traversal; the
	// directory confinement is enforced by deleteAuthFileInDir + isPathUnder.
	// So this path PASSES isSafe (baseline) but must FAIL deleteAuthFileInDir.
	// (Tested in TestDeleteAuthFileInDir.)
}

func TestIsPathUnder(t *testing.T) {
	dir := t.TempDir()
	ok := filepath.Join(dir, "workbuddy-uid.json")
	if !isPathUnder(ok, dir) {
		t.Fatalf("path under dir should pass: %s", ok)
	}
	// Sibling dir
	other := filepath.Join(dir, "..", "other", "workbuddy-uid.json")
	if isPathUnder(other, dir) {
		t.Fatalf("path outside dir should fail: %s", other)
	}
	// Empty dir = no constraint
	if !isPathUnder("/anywhere/workbuddy.json", "") {
		t.Fatal("empty dir should allow")
	}
	// Path is dir itself
	if isPathUnder(dir, dir) {
		t.Fatal("dir itself is not 'under' dir")
	}
}

func TestDeleteAuthFileInDir(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "workbuddy-x.json")
	if err := os.WriteFile(target, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Delete under correct dir — succeeds.
	if err := deleteAuthFileInDir(target, dir); err != nil {
		t.Fatalf("delete in dir: %v", err)
	}
	// Delete outside dir — rejected (A-23: basename-only was insufficient).
	outside := "/etc/workbuddy-evil.json"
	if err := deleteAuthFileInDir(outside, dir); err == nil {
		t.Fatal("delete outside dir should fail (A-23)")
	}
	// Traversal outside dir
	traversal := filepath.Join(dir, "..", "workbuddy-evil.json")
	if err := deleteAuthFileInDir(traversal, dir); err == nil {
		t.Fatal("delete with .. traversal should fail")
	}
	// Relative path — rejected (A-27: CWD deletion hazard).
	if err := deleteAuthFileInDir("workbuddy-evil.json", ""); err == nil {
		t.Fatal("relative path should fail (A-27)")
	}
	// Unsafe name — rejected.
	if err := deleteAuthFileInDir(filepath.Join(dir, "evil.json"), dir); err == nil {
		t.Fatal("unsafe name should fail")
	}
}

func TestLifecycleActionFor_IdempotentPolicy(t *testing.T) {
	// Applying action twice with same inputs must stay disable/delete (not flip).
	ex := &creditsSummary{TotalRemain: 0, TotalUsed: 1}
	if lifecycleActionFor("cn", ex) != lifecycleDisable {
		t.Fatal("cn")
	}
	if lifecycleActionFor("global", ex) != lifecycleDelete {
		t.Fatal("global")
	}
	// Soft rate limit body never hard-credit alone.
	if isHardCreditError(429, "too many requests") {
		t.Fatal("429 body without credit markers is not hard")
	}
	if !isSoftRateLimit(429, "rate limit") {
		t.Fatal("429 soft")
	}
}

func TestParseDisabledFromAuthJSON_StringTruth(t *testing.T) {
	// Only JSON boolean true counts; string "true" is false for strict parse.
	if parseDisabledFromAuthJSON([]byte(`{"disabled":"true"}`)) {
		t.Fatal("string true should not parse as bool true with current schema")
	}
}

func TestListEntryMatchesUID(t *testing.T) {
	uid := "00e26541-1884-4916-9c26-253a325d64ac"
	want := "workbuddy-" + uid + ".json"
	cases := []struct {
		name string
		f    pluginapi.HostAuthFileEntry
		want bool
	}{
		{"name exact", pluginapi.HostAuthFileEntry{Name: want}, true},
		{"id exact", pluginapi.HostAuthFileEntry{ID: want}, true},
		{"basename id", pluginapi.HostAuthFileEntry{Name: "workbuddy-" + uid}, true},
		{"case", pluginapi.HostAuthFileEntry{Name: strings.ToUpper(want)}, true},
		{"short UID with identity", pluginapi.HostAuthFileEntry{Name: "workbuddy-00e26541-user_example.com.json"}, true},
		{"short UID in ID", pluginapi.HostAuthFileEntry{ID: "WORKBUDDY-00E26541-123456-2.JSON"}, true},
		{"short UID only", pluginapi.HostAuthFileEntry{Name: "workbuddy-00e26541.json"}, true},
		{"other uid", pluginapi.HostAuthFileEntry{Name: "workbuddy-other.json"}, false},
		{"different prefix boundary", pluginapi.HostAuthFileEntry{Name: "workbuddy-00e265410-user.json"}, false},
		{"legacy bare needs content", pluginapi.HostAuthFileEntry{Name: "workbuddy.json"}, false},
		{"empty uid", pluginapi.HostAuthFileEntry{Name: want}, false},
	}
	for _, tc := range cases {
		u := uid
		if tc.name == "empty uid" {
			u = ""
		}
		got := listEntryMatchesUID(tc.f, u)
		if got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestDeleteAuthWithoutPhysicalPathKeepsExistingName(t *testing.T) {
	oldGet, oldPersist := lifecycleHostAuthGetPhysical, lifecyclePersistMigrate
	t.Cleanup(func() {
		lifecycleHostAuthGetPhysical, lifecyclePersistMigrate = oldGet, oldPersist
	})
	const id = "test-delete-pathless"
	t.Cleanup(func() { lifecycleState.Delete(id) })
	sa := identityTestAuth(testIdentityUID, "", "user@example.test")
	for _, name := range []string{"", "workbuddy.json"} {
		lifecycleHostAuthGetPhysical = func(string) (*hostAuthPhysical, error) {
			return &hostAuthPhysical{Name: name, JSON: mustJSON(sa)}, nil
		}
		calls := 0
		lifecyclePersistMigrate = func(got, path, legacy string, raw []byte) error {
			calls++
			if got != name || path != "" || legacy != "" || !parseDisabledFromAuthJSON(raw) {
				t.Error("pathless fallback must disable the reported file in place")
			}
			return nil
		}
		err := deleteAuth(id, id, sa)
		if name == "" && (err == nil || calls != 0) {
			t.Errorf("unnamed auth must not save: err=%v calls=%d", err, calls)
		} else if name != "" && (err != nil || calls != 1) {
			t.Errorf("named auth must be disabled in place: err=%v calls=%d", err, calls)
		}
	}
}

func TestDeleteAuthWithoutPathVerifiesCandidateUID(t *testing.T) {
	oldGet, oldPersist, oldDir := lifecycleHostAuthGetPhysical, lifecyclePersistMigrate, lifecyclePeerAuthDir
	t.Cleanup(func() {
		lifecycleHostAuthGetPhysical, lifecyclePersistMigrate, lifecyclePeerAuthDir = oldGet, oldPersist, oldDir
	})
	const name = "workbuddy-abcd1234-user_example.test.json"
	const id = "test-delete-pathless-candidate"
	t.Cleanup(func() { lifecycleState.Delete(id) })
	sa := identityTestAuth(testIdentityUID, "", "user@example.test")
	lifecycleHostAuthGetPhysical = func(string) (*hostAuthPhysical, error) {
		return &hostAuthPhysical{Name: name, JSON: mustJSON(sa)}, nil
	}
	for _, tc := range []struct {
		name, candidateUID string
		wantRefusal        bool
		wantSaves          int
	}{
		{name: "different UID", candidateUID: "another-account", wantRefusal: true},
		{name: "same UID", candidateUID: testIdentityUID},
		{name: "missing candidate", wantSaves: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			lifecyclePeerAuthDir = func() string { return dir }
			candidate := filepath.Join(dir, name)
			var original []byte
			if tc.candidateUID != "" {
				original = mustJSON(identityTestAuth(tc.candidateUID, "", "user@example.test"))
				if err := os.WriteFile(candidate, original, 0600); err != nil {
					t.Fatal(err)
				}
			}
			saves := 0
			lifecyclePersistMigrate = func(got, path, legacy string, raw []byte) error {
				saves++
				if got != name || path != "" || legacy != "" || !parseDisabledFromAuthJSON(raw) {
					t.Error("missing candidate must disable the reported file in place")
				}
				return nil
			}
			err := deleteAuth(id, id, sa)
			if tc.wantRefusal {
				if err == nil || !strings.Contains(err.Error(), "UID could not be verified") {
					t.Errorf("expected a UID error, got %v", err)
				}
				if got, err := os.ReadFile(candidate); err != nil || string(got) != string(original) {
					t.Error("candidate with another UID must remain untouched")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Stat(candidate); !os.IsNotExist(err) {
					t.Errorf("expected no candidate file, got stat error %v", err)
				}
			}
			if saves != tc.wantSaves {
				t.Errorf("saves=%d, want %d", saves, tc.wantSaves)
			}
		})
	}
}
