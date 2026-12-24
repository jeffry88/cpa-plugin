package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

type loginPollStubState struct {
	getCalls int
}

func stubLoginPollHostAuth(t *testing.T, files []pluginapi.HostAuthFileEntry, physical map[string]string, listErr error, physNames ...map[string]string) *loginPollStubState {
	t.Helper()
	st := &loginPollStubState{}
	overrideNames := map[string]string{}
	if len(physNames) > 0 && physNames[0] != nil {
		overrideNames = physNames[0]
	}
	oldList, oldGet := loginPollHostAuthList, loginPollHostAuthGetPhysical
	loginPollHostAuthList = func() ([]pluginapi.HostAuthFileEntry, error) {
		return files, listErr
	}
	loginPollHostAuthGetPhysical = func(authIndex string) (*hostAuthPhysical, error) {
		st.getCalls++
		if strings.TrimSpace(authIndex) == "" {
			return nil, errors.New("empty auth_index must not trigger RPC")
		}
		raw, ok := physical[authIndex]
		if !ok {
			return nil, errors.New("unknown auth_index " + authIndex)
		}
		name := ""
		if overrideName, ok := overrideNames[authIndex]; ok {
			name = overrideName
		} else {
			for _, f := range files {
				if f.AuthIndex == authIndex {
					name = f.Name
					break
				}
			}
		}
		return &hostAuthPhysical{AuthIndex: authIndex, Name: name, JSON: []byte(raw)}, nil
	}
	t.Cleanup(func() {
		loginPollHostAuthList = oldList
		loginPollHostAuthGetPhysical = oldGet
	})
	return st
}
func runMockLoginPoll(t *testing.T, state, uid string) pluginapi.AuthData {
	t.Helper()
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body := `{"code":0,"data":{"accessToken":"new-at","refreshToken":"new-rt","expiresIn":3600}}`
		if strings.Contains(req.URL.Path, "account") {
			body = `{"code":0,"data":{"uid":"` + uid + `","nickname":"nick"}}`
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	})}
	loginStates.Store(state, &loginCtx{client: client, expires: time.Now().Add(time.Minute)})
	t.Cleanup(func() { loginStates.Delete(state) })

	raw, err := handlePollLogin(mustJSON(map[string]any{"state": state}))
	if err != nil {
		t.Fatalf("handlePollLogin: %v", err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil || !env.OK {
		t.Fatalf("poll envelope not OK: err=%v raw=%s", err, raw)
	}
	var resp pluginapi.AuthLoginPollResponse
	if err := json.Unmarshal(env.Result, &resp); err != nil {
		t.Fatalf("unmarshal poll response: %v", err)
	}
	if resp.Status != pluginapi.AuthLoginStatusSuccess {
		t.Fatalf("poll status = %q, want success (raw=%s)", resp.Status, raw)
	}
	return resp.Auth
}

func TestPollLoginOverwritesExistingCanonicalFilePreservingMetadata(t *testing.T) {
	existingJSON := `{"type":"workbuddy","disabled":true,"note":"Session revoked (401): re-login required","weight":5,"priority":42,"proxy_url":"http://127.0.0.1:7890","prefix":"team","headers":{"X-Test":"1"},"request_retry":3,"auth":{"accessToken":"old-at","refreshToken":"old-rt","expiresAt":1},"account":{"uid":"u1","nickname":"nick"}}`
	stubLoginPollHostAuth(t,
		[]pluginapi.HostAuthFileEntry{{AuthIndex: "idx-1", ID: "workbuddy-u1.json", Name: "workbuddy-u1.json", Type: "workbuddy", Disabled: true}},
		map[string]string{"idx-1": existingJSON}, nil)

	ad := runMockLoginPoll(t, "relogin-canonical", "u1")
	if ad.FileName != "workbuddy-u1.json" {
		t.Fatalf("FileName = %q, want workbuddy-u1.json", ad.FileName)
	}
	if ad.ID != "" {
		t.Fatalf("ID = %q, want empty for host path-based ID", ad.ID)
	}
	if ad.Disabled || ad.Metadata["disabled"] != false {
		t.Fatalf("disabled = %v (meta=%v), want false", ad.Disabled, ad.Metadata["disabled"])
	}
	if note, _ := ad.Metadata["note"].(string); strings.Contains(note, "re-login required") {
		t.Fatalf("note retained fault text: %q", note)
	}
	for key, want := range map[string]any{
		"weight":        float64(5),
		"priority":      float64(42),
		"proxy_url":     "http://127.0.0.1:7890",
		"prefix":        "team",
		"request_retry": float64(3),
	} {
		if got := ad.Metadata[key]; got != want {
			t.Fatalf("Metadata[%q] = %#v, want %#v", key, got, want)
		}
	}
	if h, ok := ad.Metadata["headers"].(map[string]any); !ok || h["X-Test"] != "1" {
		t.Fatalf("Metadata headers = %#v, want X-Test=1", ad.Metadata["headers"])
	}
	if !strings.Contains(string(ad.StorageJSON), `"accessToken":"new-at"`) ||
		!strings.Contains(string(ad.StorageJSON), `"refreshToken":"new-rt"`) ||
		strings.Contains(string(ad.StorageJSON), "old-at") {
		t.Fatalf("StorageJSON missing new tokens: %s", ad.StorageJSON)
	}
}

func TestPollLoginOverwritesExistingLegacyWorkbuddyFile(t *testing.T) {
	existingJSON := `{"type":"workbuddy","disabled":true,"note":"Session revoked: re-login required","weight":7,"auth":{"accessToken":"old-at"},"account":{"uid":"u-legacy"}}`
	stubLoginPollHostAuth(t,
		[]pluginapi.HostAuthFileEntry{{AuthIndex: "idx-legacy", ID: "workbuddy.json", Name: "workbuddy.json", Disabled: true}},
		map[string]string{"idx-legacy": existingJSON}, nil)

	ad := runMockLoginPoll(t, "relogin-legacy", "u-legacy")
	if ad.FileName != "workbuddy.json" {
		t.Fatalf("FileName = %q, want legacy workbuddy.json", ad.FileName)
	}
	if ad.ID != "" || ad.Disabled {
		t.Fatalf("ID=%q disabled=%v, want empty/false", ad.ID, ad.Disabled)
	}
	if got := ad.Metadata["weight"]; got != float64(7) {
		t.Fatalf("Metadata weight = %#v, want 7", got)
	}
}

func TestPollLoginWithoutExistingFileUsesDefaultCanonicalName(t *testing.T) {
	stubLoginPollHostAuth(t,
		[]pluginapi.HostAuthFileEntry{{AuthIndex: "idx-other", Name: "workbuddy-other.json"}},
		map[string]string{"idx-other": `{"auth":{"accessToken":"x"},"account":{"uid":"other"}}`}, nil)

	ad := runMockLoginPoll(t, "relogin-none", "u-fresh")
	if ad.FileName != "workbuddy-u-fresh.json" {
		t.Fatalf("FileName = %q, want workbuddy-u-fresh.json", ad.FileName)
	}
}

func TestPollLoginFallsBackWhenHostAuthListFails(t *testing.T) {
	stubLoginPollHostAuth(t, nil, nil, errors.New("host auth list unavailable"))

	ad := runMockLoginPoll(t, "relogin-list-fail", "u-list-fail")
	if ad.FileName != "workbuddy-u-list-fail.json" {
		t.Fatalf("FileName = %q, want default workbuddy-u-list-fail.json", ad.FileName)
	}
	if ad.ID != "" || ad.Disabled {
		t.Fatalf("fallback ID=%q disabled=%v, want empty/false", ad.ID, ad.Disabled)
	}
}

func TestLoginPollExistingCandidatePriority(t *testing.T) {
	rawCustom := `{"weight":2,"auth":{"accessToken":"a"},"account":{"uid":"u1"}}`
	rawLegacy := `{"weight":9,"auth":{"accessToken":"b"},"account":{"uid":"u1"}}`
	rawCanonical := `{"weight":11,"auth":{"accessToken":"c"},"account":{"uid":"u1"}}`
	allFiles := []pluginapi.HostAuthFileEntry{
		{AuthIndex: "legacy", Name: "workbuddy.json"},
		{AuthIndex: "custom", Name: "workbuddy-custom.json"},
		{AuthIndex: "canon", Name: "workbuddy-u1.json"},
	}
	byIndex := map[string]string{"legacy": rawLegacy, "custom": rawCustom, "canon": rawCanonical}
	stubLoginPollHostAuth(t, allFiles, byIndex, nil)
	sa := &storedAuth{Account: storedAccount{UID: "u1"}}

	got := existingAuthDataForLoginPoll(sa)
	if got == nil || got.FileName != "workbuddy-u1.json" || got.Metadata["weight"] != float64(11) {
		t.Fatalf("expected canonical priority, got %#v", got)
	}

	// Without canonical, non-legacy custom wins over legacy.
	files := allFiles[:2]
	loginPollHostAuthList = func() ([]pluginapi.HostAuthFileEntry, error) { return files, nil }
	got = existingAuthDataForLoginPoll(sa)
	if got == nil || got.FileName != "workbuddy-custom.json" {
		t.Fatalf("expected non-legacy custom over legacy, got %#v", got)
	}
}

func TestPollLoginCanonicalNameOwnedByDifferentUIDUsesLegacyInstead(t *testing.T) {
	canonJSON := `{"type":"workbuddy","weight":999,"proxy_url":"http://u2-proxy:7890","auth":{"accessToken":"u2-at"},"account":{"uid":"u2"}}`
	legacyJSON := `{"type":"workbuddy","disabled":true,"weight":17,"proxy_url":"http://u1-proxy:7890","auth":{"accessToken":"u1-old"},"account":{"uid":"u1"}}`
	files := []pluginapi.HostAuthFileEntry{
		{AuthIndex: "idx-canon", Name: "workbuddy-u1.json"},
		{AuthIndex: "idx-legacy", Name: "workbuddy.json"},
	}
	stubLoginPollHostAuth(t, files, map[string]string{"idx-canon": canonJSON, "idx-legacy": legacyJSON}, nil)

	ad := runMockLoginPoll(t, "relogin-canon-taken-legacy", "u1")
	if ad.FileName != "workbuddy.json" {
		t.Fatalf("FileName = %q, want legacy workbuddy.json (must not overwrite u2 canonical)", ad.FileName)
	}
	if ad.Metadata["weight"] != float64(17) || ad.Metadata["proxy_url"] != "http://u1-proxy:7890" {
		t.Fatalf("did not inherit u1 legacy carrier: %#v", ad.Metadata)
	}
}

func TestPollLoginCanonicalNameOwnedByDifferentUIDFallsBackWithoutForeignMetadata(t *testing.T) {
	canonJSON := `{"type":"workbuddy","weight":999,"proxy_url":"http://u2-proxy:7890","auth":{"accessToken":"u2-at"},"account":{"uid":"u2"}}`
	files := []pluginapi.HostAuthFileEntry{{AuthIndex: "idx-canon", Name: "workbuddy-u1.json"}}
	stubLoginPollHostAuth(t, files, map[string]string{"idx-canon": canonJSON}, nil)

	ad := runMockLoginPoll(t, "relogin-canon-taken-none", "u1")
	if ad.FileName != "workbuddy-u1-2.json" {
		t.Fatalf("FileName = %q, want safe fallback workbuddy-u1-2.json (must not overwrite u2's workbuddy-u1.json)", ad.FileName)
	}
	if _, ok := ad.Metadata["weight"]; ok {
		t.Fatalf("inherited foreign weight from u2: %#v", ad.Metadata["weight"])
	}
	if _, ok := ad.Metadata["proxy_url"]; ok {
		t.Fatalf("inherited foreign proxy_url from u2: %#v", ad.Metadata["proxy_url"])
	}
	if !strings.Contains(string(ad.StorageJSON), `"accessToken":"new-at"`) {
		t.Fatalf("StorageJSON missing new-at: %s", ad.StorageJSON)
	}

	// Closed-loop: once the host saved that file (with the new u1 credentials),
	// the next poll must find it via the workbuddy- prefix and reuse its name.
	savedJSON := `{"type":"workbuddy","weight":64,"auth":{"accessToken":"u1-saved","refreshToken":"u1-rt"},"account":{"uid":"u1"}}`
	files2 := append(files, pluginapi.HostAuthFileEntry{AuthIndex: "idx-safe", Name: ad.FileName})
	stubLoginPollHostAuth(t, files2, map[string]string{
		"idx-canon": canonJSON,
		"idx-safe":  savedJSON,
	}, nil)

	ad2 := runMockLoginPoll(t, "relogin-canon-safe-reuse", "u1")
	if ad2.FileName != "workbuddy-u1-2.json" {
		t.Fatalf("second poll FileName = %q, want reused workbuddy-u1-2.json", ad2.FileName)
	}
	if ad2.Metadata["weight"] != float64(64) || ad2.Disabled {
		t.Fatalf("second poll did not preserve saved file metadata: %#v", ad2.Metadata)
	}
}

func TestPollLoginReusesCustomRenamedWorkbuddyFileByType(t *testing.T) {
	customJSON := `{"type":"workbuddy","weight":33,"proxy_url":"http://custom:7890","auth":{"accessToken":"old"},"account":{"uid":"u-custom"}}`
	stubLoginPollHostAuth(t,
		[]pluginapi.HostAuthFileEntry{{AuthIndex: "idx-custom", Name: "team.json", Type: "workbuddy", Provider: "workbuddy"}},
		map[string]string{"idx-custom": customJSON}, nil)

	ad := runMockLoginPoll(t, "relogin-custom-type", "u-custom")
	if ad.FileName != "team.json" {
		t.Fatalf("FileName = %q, want team.json", ad.FileName)
	}
	if ad.Metadata["weight"] != float64(33) {
		t.Fatalf("weight = %#v, want 33", ad.Metadata["weight"])
	}
}

func TestPollLoginDoesNotAdoptCustomNameOfOtherProvider(t *testing.T) {
	otherJSON := `{"type":"other-provider","weight":88,"auth":{"accessToken":"old"},"account":{"uid":"u-otherp"}}`
	stubLoginPollHostAuth(t,
		[]pluginapi.HostAuthFileEntry{{AuthIndex: "idx-otherp", Name: "team.json", Type: "other-provider", Provider: "other-provider"}},
		map[string]string{"idx-otherp": otherJSON}, nil)

	ad := runMockLoginPoll(t, "relogin-other-provider", "u-otherp")
	if ad.FileName != "workbuddy-u-otherp.json" {
		t.Fatalf("FileName = %q, want default canonical name", ad.FileName)
	}
	if _, ok := ad.Metadata["weight"]; ok {
		t.Fatalf("must not adopt carrier from other provider: %#v", ad.Metadata)
	}
}

func TestPollLoginSkipsEmptyAuthIndexAndPhysicalGetErrors(t *testing.T) {
	files := []pluginapi.HostAuthFileEntry{
		{AuthIndex: "", Name: "workbuddy-u1.json"}, // canonical-named but empty AuthIndex: must not call RPC
		{AuthIndex: "idx-missing", Name: "workbuddy-u1.json"},
		{AuthIndex: "idx-legacy", Name: "workbuddy.json"},
	}
	legacyJSON := `{"type":"workbuddy","weight":21,"auth":{"accessToken":"old"},"account":{"uid":"u1"}}`
	stubLoginPollHostAuth(t, files, map[string]string{"idx-legacy": legacyJSON}, nil)

	ad := runMockLoginPoll(t, "relogin-skip-errors", "u1")
	if ad.FileName != "workbuddy.json" || ad.Metadata["weight"] != float64(21) {
		t.Fatalf("expected legacy fallback after skipping invalid/error entries, got FileName=%q meta=%#v", ad.FileName, ad.Metadata)
	}
}

func TestPollLoginSkipsInvalidCandidateFileNames(t *testing.T) {
	mkJSON := func(uid string, weight int) string {
		return `{"type":"workbuddy","weight":` + strings.Repeat("1", weight%9+1) + `,"auth":{"accessToken":"old"},"account":{"uid":"` + uid + `"}}`
	}
	files := []pluginapi.HostAuthFileEntry{
		{AuthIndex: "bad-ext", Name: "workbuddy-custom.txt"},
		{AuthIndex: "bad-sep1", Name: "sub/workbuddy-custom.json"},
		{AuthIndex: "bad-sep2", Name: `sub\workbuddy-custom2.json`},
		{AuthIndex: "bad-empty", Name: ""},
		{AuthIndex: "idx-good", Name: "workbuddy-ok.json"},
	}
	byIndex := map[string]string{
		"bad-ext":   mkJSON("u-bad", 1),
		"bad-sep1":  mkJSON("u-bad", 2),
		"bad-sep2":  mkJSON("u-bad", 3),
		"bad-empty": mkJSON("u-bad", 4),
		"idx-good":  `{"type":"workbuddy","weight":55,"auth":{"accessToken":"old"},"account":{"uid":"u-bad"}}`,
	}
	stubLoginPollHostAuth(t, files, byIndex, nil)

	ad := runMockLoginPoll(t, "relogin-bad-names", "u-bad")
	if ad.FileName != "workbuddy-ok.json" || ad.Metadata["weight"] != float64(55) {
		t.Fatalf("expected only valid .json plain name used, got FileName=%q meta=%#v", ad.FileName, ad.Metadata)
	}

	// Only invalid names exist -> fall back to default canonical name.
	filesOnlyBad := files[:4]
	stubLoginPollHostAuth(t, filesOnlyBad, byIndex, nil)
	ad = runMockLoginPoll(t, "relogin-only-bad-names", "u-bad")
	if ad.FileName != "workbuddy-u-bad.json" {
		t.Fatalf("expected fallback default name for invalid names only, got %q", ad.FileName)
	}
}

func TestPollLoginSkipsOtherProviderEntriesBeforeGetPhysical(t *testing.T) {
	files := []pluginapi.HostAuthFileEntry{
		{AuthIndex: "idx-other", Name: "other-provider-a1.json", Type: "other-provider", Provider: "other-provider"},
	}
	oldList, oldGet := loginPollHostAuthList, loginPollHostAuthGetPhysical
	loginPollHostAuthList = func() ([]pluginapi.HostAuthFileEntry, error) { return files, nil }
	getCalls := 0
	loginPollHostAuthGetPhysical = func(string) (*hostAuthPhysical, error) {
		getCalls++
		return nil, errors.New("must not be called for other provider")
	}
	t.Cleanup(func() { loginPollHostAuthList, loginPollHostAuthGetPhysical = oldList, oldGet })

	sa := &storedAuth{Account: storedAccount{UID: "a1"}}
	if got := existingAuthDataForLoginPoll(sa); got != nil {
		t.Fatalf("expected nil, got %#v", got)
	}
	if getCalls != 0 {
		t.Fatalf("hostAuthGetPhysical called %d times for other-provider entry", getCalls)
	}
}

func TestPollLoginWorkbuddyPrefixNameWithOtherProviderTypeNotProbed(t *testing.T) {
	files := []pluginapi.HostAuthFileEntry{{
		AuthIndex: "idx-wb-other", Name: "workbuddy-custom.json",
		Type: "other-provider",
	}}
	byIndex := map[string]string{
		"idx-wb-other": `{"type":"other-provider","auth":{"accessToken":"old"},"account":{"uid":"u1"}}`,
	}
	st := stubLoginPollHostAuth(t, files, byIndex, nil)

	ad := runMockLoginPoll(t, "relogin-wb-name-other-type", "u1")
	if ad.FileName != "workbuddy-u1.json" {
		t.Fatalf("FileName = %q, want default canonical (entry name was NOT occupied by a real wb file? occupied set still reserves it -> check)", ad.FileName)
	}
	if st.getCalls != 0 {
		t.Fatalf("getPhysical called %d times for other-provider Type entry, want 0", st.getCalls)
	}
}

func TestPollLoginPhysicalJSONTypeOtherProviderRejected(t *testing.T) {
	// Entry Type/Provider empty (prefix fallback), physical JSON says type other-provider.
	files := []pluginapi.HostAuthFileEntry{{AuthIndex: "idx-raw-other", Name: "workbuddy-custom.json"}}
	byIndex := map[string]string{
		"idx-raw-other": `{"type":"other-provider","weight":12,"auth":{"accessToken":"old"},"account":{"uid":"u1"}}`,
	}
	st := stubLoginPollHostAuth(t, files, byIndex, nil)

	ad := runMockLoginPoll(t, "relogin-raw-type-other", "u1")
	if ad.FileName != "workbuddy-u1.json" {
		t.Fatalf("FileName = %q, want default workbuddy-u1.json (only workbuddy-custom.json was occupied)", ad.FileName)
	}
	if _, ok := ad.Metadata["weight"]; ok {
		t.Fatalf("must not inherit metadata from physical JSON declaring other provider")
	}
	if st.getCalls != 1 {
		t.Fatalf("getPhysical calls = %d, want 1", st.getCalls)
	}
}

func TestPollLoginListNameMismatchWithPhysicalNameRejected(t *testing.T) {
	files := []pluginapi.HostAuthFileEntry{{AuthIndex: "idx-mismatch", Name: "team.json", Type: "workbuddy"}}
	byIndex := map[string]string{
		"idx-mismatch": `{"type":"workbuddy","weight":41,"auth":{"accessToken":"old"},"account":{"uid":"u1"}}`,
	}
	st := stubLoginPollHostAuth(t, files, byIndex, nil, map[string]string{"idx-mismatch": "other.json"})

	ad := runMockLoginPoll(t, "relogin-phys-name-mismatch", "u1")
	if ad.FileName != "workbuddy-u1.json" {
		t.Fatalf("FileName = %q, want default workbuddy-u1.json (safe name not colliding)", ad.FileName)
	}
	if _, ok := ad.Metadata["weight"]; ok {
		t.Fatalf("adopted carrier of mismatched phys.Name")
	}
	if st.getCalls != 1 {
		t.Fatalf("getPhysical calls = %d, want 1", st.getCalls)
	}
}

func TestPollLoginEmptyListNameUsesPhysicalName(t *testing.T) {
	files := []pluginapi.HostAuthFileEntry{{AuthIndex: "idx-noname", Name: "", Type: "workbuddy"}}
	byIndex := map[string]string{
		"idx-noname": `{"type":"workbuddy","weight":29,"auth":{"accessToken":"old"},"account":{"uid":"u1"}}`,
	}
	st := stubLoginPollHostAuth(t, files, byIndex, nil, map[string]string{"idx-noname": "team.json"})

	ad := runMockLoginPoll(t, "relogin-empty-list-name", "u1")
	if ad.FileName != "team.json" || ad.Metadata["weight"] != float64(29) {
		t.Fatalf("FileName=%q weight=%v, want team.json / 29", ad.FileName, ad.Metadata["weight"])
	}
	if st.getCalls != 1 {
		t.Fatalf("getPhysical calls = %d, want 1", st.getCalls)
	}
}

func TestPollLoginExplicitWBTypeInvalidNamesRejectedBeforeGetPhysical(t *testing.T) {
	files := []pluginapi.HostAuthFileEntry{
		{AuthIndex: "idx-slash", Name: "a/b.json", Type: "workbuddy"},
		{AuthIndex: "idx-noext", Name: "noext", Type: "workbuddy"},
	}
	byIndex := map[string]string{
		"idx-slash": `{"type":"workbuddy","auth":{"accessToken":"old"},"account":{"uid":"u1"}}`,
		"idx-noext": `{"type":"workbuddy","auth":{"accessToken":"old"},"account":{"uid":"u1"}}`,
	}
	st := stubLoginPollHostAuth(t, files, byIndex, nil)

	ad := runMockLoginPoll(t, "relogin-invalid-explicit-wb-names", "u1")
	if ad.FileName != "workbuddy-u1.json" {
		t.Fatalf("FileName = %q, want workbuddy-u1.json", ad.FileName)
	}
	if st.getCalls != 0 {
		t.Fatalf("getPhysical called %d times for invalid names, want 0", st.getCalls)
	}

	// Empty list Name with Type="workbuddy" DOES allow phys.Name lookup; if phys.Name
	// is also invalid ("noext"), still reject without adopting it.
	filesEmpty := []pluginapi.HostAuthFileEntry{{AuthIndex: "idx-empty-bad-phys", Name: "", Type: "workbuddy"}}
	st2 := stubLoginPollHostAuth(t, filesEmpty, map[string]string{
		"idx-empty-bad-phys": `{"type":"workbuddy","auth":{"accessToken":"old"},"account":{"uid":"u1"}}`,
	}, nil, map[string]string{"idx-empty-bad-phys": "noext"})
	ad = runMockLoginPoll(t, "relogin-invalid-phys-name", "u1")
	if ad.FileName != "workbuddy-u1.json" || st2.getCalls != 1 {
		t.Fatalf("expected rejection of invalid phys.Name noext, got FileName=%q calls=%d", ad.FileName, st2.getCalls)
	}
}

func TestPollLoginCanonicalHitCallsGetPhysicalExactlyOnce(t *testing.T) {
	canonJSON := `{"type":"workbuddy","weight":15,"auth":{"accessToken":"old"},"account":{"uid":"u1"}}`
	otherJSON := `{"type":"workbuddy","weight":16,"auth":{"accessToken":"old2"},"account":{"uid":"u1"}}`
	files := []pluginapi.HostAuthFileEntry{
		{AuthIndex: "idx-other", Name: "workbuddy-other.json"},
		{AuthIndex: "idx-legacy", Name: "workbuddy.json"},
		{AuthIndex: "idx-canon", Name: "workbuddy-u1.json"},
	}
	st := stubLoginPollHostAuth(t, files, map[string]string{
		"idx-other": otherJSON, "idx-legacy": otherJSON, "idx-canon": canonJSON,
	}, nil)

	ad := runMockLoginPoll(t, "relogin-canon-single-get", "u1")
	if ad.FileName != "workbuddy-u1.json" {
		t.Fatalf("FileName = %q, want workbuddy-u1.json", ad.FileName)
	}
	if st.getCalls != 1 {
		t.Fatalf("getPhysical calls = %d, want exactly 1 (canonical fast path)", st.getCalls)
	}
}

func TestPollLoginSafeFallbackSkipsConsecutiveOccupiedSuffixes(t *testing.T) {
	files := []pluginapi.HostAuthFileEntry{
		{AuthIndex: "idx-c", Name: "workbuddy-u1.json"},
		{AuthIndex: "idx-2", Name: "WORKBUDDY-U1-2.JSON"}, // case-insensitive occupancy
		{AuthIndex: "idx-bad", Name: "workbuddy-u1.json", Type: "other-provider"},
	}
	u2 := `{"type":"workbuddy","auth":{"accessToken":"u2"},"account":{"uid":"u2"}}`
	st := stubLoginPollHostAuth(t, files, map[string]string{
		"idx-c": u2, "idx-2": u2, "idx-bad": u2,
	}, nil)

	ad := runMockLoginPoll(t, "relogin-consecutive-collision", "u1")
	if ad.FileName != "workbuddy-u1-3.json" {
		t.Fatalf("FileName = %q, want workbuddy-u1-3.json", ad.FileName)
	}
	// Canonical loop skips idx-bad via !isWBEntry; rest skips canonical; u2 mismatch -> 2 gets (idx-c, idx-2)
	if st.getCalls != 2 {
		t.Fatalf("getPhysical calls = %d, want 2 (canonical-name duplicates only, not non-canonical names)", st.getCalls)
	}
}
