package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

const testIdentityUID = "ABCD1234-1234-5678-9abc-123456789abc"

func identityTestJWT(payload string) string {
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + "."
}

func identityTestAuth(uid, nickname, username string) *storedAuth {
	return &storedAuth{
		Auth:    storedTokens{AccessToken: identityTestJWT(string(mustJSON(map[string]string{"preferred_username": username})))},
		Account: storedAccount{UID: uid, Nickname: nickname},
	}
}

func TestJWTPreferredUsername(t *testing.T) {
	for _, tc := range []struct{ name, token, want string }{
		{"valid", identityTestJWT(`{"preferred_username":" user@example.test "}`), "user@example.test"},
		{"missing claim", identityTestJWT(`{"given_name":"other"}`), ""},
		{"wrong type", identityTestJWT(`{"preferred_username":123}`), ""},
		{"malformed payload", identityTestJWT(`{"preferred_username":`), ""},
		{"malformed token", "not-a-jwt", ""},
		{"malformed base64", "header.!!!.signature", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := jwtPreferredUsername(tc.token); got != tc.want {
				t.Errorf("preferred_username = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAccountEmailFor(t *testing.T) {
	for _, tc := range []struct{ name, uid, nick, username, want string }{
		{"global", testIdentityUID, "ignored", "user@example.test", "user@example.test"},
		{"nickname and phone", testIdentityUID, "同名", "1234567", "同名 (1234567)"},
		{"nickname", testIdentityUID, "昵称", "", "昵称"},
		{"phone", testIdentityUID, "", "1234567", "1234567"},
		{"UID fallback", testIdentityUID, "", "", "ABCD1234"},
		{"empty", "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := accountEmailFor(identityTestAuth(tc.uid, tc.nick, tc.username)); got != tc.want {
				t.Errorf("email = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestSanitizeIdentityToken(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"中文", ""},
		{".a中b_", "a_b"},
		{`../a/\b..c._`, "a__b_c"},
		{"User@example.test", "User_example.test"},
		{strings.Repeat("a", 40), strings.Repeat("a", 32)},
		{strings.Repeat("a", 31) + "._b", strings.Repeat("a", 31)},
		{"", ""},
	} {
		if got := sanitizeIdentityToken(tc.input); got != tc.want || strings.ContainsAny(got, `/\`) || strings.Contains(got, "..") {
			t.Errorf("sanitize %q = %q, want safe %q", tc.input, got, tc.want)
		}
	}
}

func TestAuthFileNameForIdentity(t *testing.T) {
	for _, tc := range []struct{ uid, username, want string }{
		{testIdentityUID, "User@example.test", "workbuddy-abcd1234-User_example.test.json"},
		{testIdentityUID, `../a\b..c`, "workbuddy-abcd1234-a_b_c.json"},
		{testIdentityUID, strings.Repeat("x", 40), "workbuddy-abcd1234-" + strings.Repeat("x", 32) + ".json"},
		{testIdentityUID, "中文", "workbuddy-abcd1234.json"},
		{testIdentityUID, "", "workbuddy-abcd1234.json"},
		{"AZ/..Z-Beyond", "user", "workbuddy-az_z-b-user.json"},
		{"", "user", "workbuddy.json"},
	} {
		if got := authFileNameFor(identityTestAuth(tc.uid, "not-used-in-name", tc.username)); got != tc.want {
			t.Errorf("auth filename = %q, want %q", got, tc.want)
		}
	}
}

func TestResolveAuthFileTargetIdentityMigration(t *testing.T) {
	legacy := "workbuddy-" + testIdentityUID + ".json"
	const canonical = "workbuddy-abcd1234-1234567.json"
	for _, tc := range []struct {
		name, file, storedUID string
		occupied, migrate     bool
	}{
		{"full UUID", legacy, testIdentityUID, false, true},
		{"bare legacy", "workbuddy.json", testIdentityUID, false, true},
		{"occupied", legacy, testIdentityUID, true, false},
		{"bare occupied", "workbuddy.json", testIdentityUID, true, false},
		{"different content UID", legacy, "other-account", false, false},
		{"different filename UID", "workbuddy-abcd1234-1234-5678-9abc-123456789abd.json", testIdentityUID, false, false},
		{"canonical", canonical, testIdentityUID, false, false},
		{"previous identity", "workbuddy-abcd1234-Old_example.test.json", testIdentityUID, false, false},
		{"short name", "workbuddy-abcd1234.json", testIdentityUID, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			phys := &hostAuthPhysical{Name: tc.file, Path: filepath.Join(dir, tc.file), JSON: mustJSON(identityTestAuth(tc.storedUID, "", ""))}
			if tc.occupied {
				if err := os.WriteFile(filepath.Join(dir, canonical), []byte(`{}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			wantName, wantLegacy := tc.file, ""
			if tc.migrate {
				wantName, wantLegacy = canonical, phys.Path
			}
			name, path, legacyPath := resolveAuthFileTarget(identityTestAuth(testIdentityUID, "", "1234567"), phys)
			if name != wantName || path != phys.Path || legacyPath != wantLegacy {
				t.Errorf("name=%q path=%q migration=%t; want name=%q path=%q migration=%t", name, path, legacyPath != "", wantName, phys.Path, tc.migrate)
			}
		})
	}
}

func TestAuthIdentityEmailInJSONAndMetadata(t *testing.T) {
	physical := []byte(`{"email":"stale@example.test","weight":7}`)
	for _, username := range []string{"fresh@example.test", ""} {
		sa := identityTestAuth("", "", username)
		assertEmail := func(where string, doc map[string]any) {
			t.Helper()
			email, present := doc["email"]
			if present != (username != "") || (present && email != username) || doc["weight"] != float64(7) {
				t.Errorf("%s: email=%v (present=%t), weight=%v; want email=%q and weight=7", where, email, present, doc["weight"], username)
			}
		}
		assertJSON := func(where string, raw []byte, err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			assertEmail(where, doc)
		}
		raw, err := buildAuthFileJSON(physical, sa, false, "", map[string]any{"email": "ignored@example.test"})
		assertJSON("auth JSON", raw, err)
		raw, err = buildRefreshedAuthJSON(physical, sa)
		assertJSON("refreshed JSON", raw, err)
		carrier := parseAuthMetadataCarrier(physical)
		if _, ok := carrier["email"]; ok {
			t.Error("user metadata carrier must exclude email")
		}
		carrier["email"] = "ignored@example.test" // Host refresh can supply prior metadata directly.
		assertEmail("refresh metadata", toAuthDataForRefresh(sa, carrier).Metadata)
	}
}

func TestAuthFileWritersBackfillAndClearAccountID(t *testing.T) {
	const legacy = `{"type":"workbuddy","weight":5,"custom":{"kept":true},"auth":{"accessToken":"at"},"account":{"uid":"ABCD1234-1234-5678-9abc-123456789abc"}}`
	const stale = `{"type":"workbuddy","weight":5,"custom":{"kept":true},"account_id":"stale"}`
	for _, writer := range []struct {
		name  string
		build func([]byte, *storedAuth) ([]byte, error)
	}{
		{"lifecycle", func(raw []byte, sa *storedAuth) ([]byte, error) {
			return buildAuthFileJSON(raw, sa, false, "", map[string]any{"account_id": "untrusted-extra"})
		}},
		{"refresh", buildRefreshedAuthJSON},
	} {
		for _, tc := range []struct {
			name, input, uid, want string
		}{
			{"backfill", legacy, testIdentityUID, testIdentityUID},
			{"replace", stale, " " + testIdentityUID + " ", testIdentityUID},
			{"remove for blank UID", stale, " ", ""},
		} {
			t.Run(writer.name+"/"+tc.name, func(t *testing.T) {
				raw, err := writer.build([]byte(tc.input), identityTestAuth(tc.uid, "nick", ""))
				if err != nil {
					t.Fatal(err)
				}
				var doc map[string]any
				if err := json.Unmarshal(raw, &doc); err != nil {
					t.Fatal(err)
				}
				if got, exists := doc["account_id"]; exists != (tc.want != "") || exists && got != tc.want {
					t.Errorf("account_id = %v (exists=%t), want %q if nonempty", got, exists, tc.want)
				}
				custom, _ := doc["custom"].(map[string]any)
				if doc["type"] != providerName || doc["weight"] != float64(5) || custom["kept"] != true {
					t.Error("writer removed unrelated top-level fields")
				}
			})
		}
	}
}

func TestLegacyJWTSubjectAccountIDInFilesAndMetadata(t *testing.T) {
	const stale = `{"weight":5,"account_id":"stale"}`
	for _, tc := range []struct{ name, uid, token, want string }{
		{"subject fallback", "", identityTestJWT(`{"sub":" ` + testIdentityUID + ` "}`), testIdentityUID},
		{"no subject", "", identityTestJWT(`{"preferred_username":"alias"}`), ""},
		{"blank subject", " ", identityTestJWT(`{"sub":" "}`), ""},
		{"non-string subject", "", identityTestJWT(`{"sub":123}`), ""},
		{"unparseable claims", "", identityTestJWT(`{"sub":`), ""},
		{"non-JWT token", "", "opaque-fixture", ""},
		{"invalid JWT header", "", "!!!." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"different-subject"}`)) + ".sig", ""},
		{"stored UID wins", " " + testIdentityUID + " ", identityTestJWT(`{"sub":"different-subject"}`), testIdentityUID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sa := &storedAuth{Auth: storedTokens{AccessToken: tc.token}, Account: storedAccount{UID: tc.uid}}
			assertAccountID := func(where string, doc map[string]any) {
				t.Helper()
				if got, exists := doc["account_id"]; exists != (tc.want != "") || (exists && got != tc.want) {
					t.Errorf("%s: unexpected account_id presence or value", where)
				}
			}
			assertFile := func(where string, raw []byte, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("%s: could not write auth file JSON", where)
				}
				var doc map[string]any
				if json.Unmarshal(raw, &doc) != nil {
					t.Fatalf("%s: invalid auth file JSON", where)
				}
				assertAccountID(where, doc)
			}
			raw, err := buildAuthFileJSON([]byte(stale), sa, false, "", map[string]any{"account_id": "stale-extra"})
			assertFile("lifecycle", raw, err)
			raw, err = buildRefreshedAuthJSON([]byte(stale), sa)
			assertFile("refresh", raw, err)
			assertAccountID("enriched metadata", enrichAuthMetadata(sa, nil, false))
			ad := toAuthDataOpts(sa, nil, false, map[string]any{"account_id": "stale-carrier"})
			assertAccountID("AuthData metadata", ad.Metadata)
		})
	}
}

func TestLoginPollMatchesLegacyFileByJWTSubject(t *testing.T) {
	for _, tc := range []struct{ name, subject, wantFile string }{
		{"same account", testIdentityUID, authFileName},
		{"different account with same display name", "different-subject", "workbuddy-abcd1234.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored := &storedAuth{
				Auth:    storedTokens{AccessToken: identityTestJWT(string(mustJSON(map[string]string{"sub": tc.subject})))},
				Account: storedAccount{Nickname: "same-name"},
			}
			stubLoginPollHostAuth(t,
				[]pluginapi.HostAuthFileEntry{{AuthIndex: "idx", Name: authFileName}},
				map[string]string{"idx": string(mustJSON(stored))}, nil)
			ad, err := toAuthDataForLoginPollUpdatingExisting(identityTestAuth(testIdentityUID, "same-name", ""))
			if err != nil || ad.FileName != tc.wantFile {
				t.Errorf("re-login chose the wrong file: got %q, want %q", ad.FileName, tc.wantFile)
			}
		})
	}
}

func TestLoginPollKeepsExistingIdentifiedFileName(t *testing.T) {
	const existing = "workbuddy-abcd1234-Old_example.test.json"
	stubLoginPollHostAuth(t,
		[]pluginapi.HostAuthFileEntry{{AuthIndex: "idx", Name: existing}},
		map[string]string{"idx": string(mustJSON(identityTestAuth(testIdentityUID, "", "Old@example.test")))}, nil)
	ad, err := toAuthDataForLoginPollUpdatingExisting(identityTestAuth(testIdentityUID, "", "New@example.test"))
	if err != nil || ad.FileName != existing || ad.ID != "" || ad.Metadata["email"] != "New@example.test" {
		t.Errorf("re-login did not preserve path and update presentation metadata")
	}
}

func TestLoginPollFallbackFileNameForEmptyUID(t *testing.T) {
	sa := identityTestAuth("", "", "")
	if got := safeLoginPollFallbackFileName(sa, nil); got != "workbuddy.json" {
		t.Errorf("uncollided fallback = %q, want workbuddy.json", got)
	}
	if got := safeLoginPollFallbackFileName(sa, map[string]bool{"workbuddy.json": true}); got != "workbuddy-2.json" {
		t.Errorf("collision fallback = %q, want workbuddy-2.json", got)
	}
}

func TestPersistMigratingAuthFileWriteBeforeDelete(t *testing.T) {
	const canonical = "workbuddy-abcd1234-1234567.json"
	legacy := "workbuddy-" + testIdentityUID + ".json"
	raw := mustJSON(identityTestAuth(testIdentityUID, "", "1234567"))
	for _, tc := range []struct {
		name                       string
		occupied, failure, changed bool
	}{
		{name: "migrate"},
		{name: "save failure", failure: true},
		{name: "target appeared", occupied: true},
		{name: "source UID changed", changed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			source := filepath.Join(dir, legacy)
			target := filepath.Join(dir, canonical)
			if err := os.WriteFile(source, raw, 0600); err != nil {
				t.Fatal(err)
			}
			wantName := canonical
			if tc.occupied {
				wantName = legacy
				if err := os.WriteFile(target, []byte("occupied"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			persist := func(name, _ string, payload []byte) error {
				calls++
				if _, err := os.Stat(source); err != nil {
					t.Fatalf("source missing before save: %v", err)
				}
				if name != wantName {
					t.Fatalf("save name = %q, want %q", name, wantName)
				}
				if tc.failure {
					return os.ErrPermission
				}
				if tc.changed {
					other := mustJSON(identityTestAuth("different-uid", "", ""))
					if err := os.WriteFile(source, other, 0600); err != nil {
						return err
					}
				}
				return os.WriteFile(filepath.Join(dir, name), payload, 0600)
			}
			if err := persistMigratingAuthFile(canonical, source, source, raw, persist); (err != nil) != tc.failure || calls != 1 {
				t.Fatalf("save calls=%d, err=%v, want one call and failure=%t", calls, err, tc.failure)
			}
			_, err := os.Stat(source)
			if tc.occupied || tc.failure || tc.changed {
				if err != nil {
					t.Fatalf("source should remain: %v", err)
				}
			} else if !os.IsNotExist(err) {
				t.Fatalf("source should be deleted after successful save, stat error=%v", err)
			}
			if tc.occupied {
				if got, err := os.ReadFile(target); err != nil || string(got) != "occupied" {
					t.Fatal("occupied target changed")
				}
			}
		})
	}
}

func TestPersistRefreshedAuthChecksCurrentUID(t *testing.T) {
	const name = "workbuddy-abcd1234-user_example.test.json"
	sa := identityTestAuth(testIdentityUID, "", "user@example.test")
	for _, tc := range []struct {
		name, existingUID string
		missingToken      bool
		wantRefusal       bool
	}{
		{name: "same UID", existingUID: testIdentityUID},
		{name: "different UID", existingUID: "different-uid", wantRefusal: true},
		{name: "empty UID"},
		{name: "unparseable stored auth", existingUID: "different-uid", missingToken: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored := identityTestAuth(tc.existingUID, "", "previous@example.test")
			if tc.missingToken {
				stored.Auth.AccessToken = ""
			}
			phys := &hostAuthPhysical{Name: name, JSON: mustJSON(stored)}
			calls := 0
			err := persistRefreshedAuth(phys, sa, func(got, path, legacy string, raw []byte) error {
				calls++
				if got != name || path != "" || legacy != "" || !shouldDeleteLegacyForUID(raw, testIdentityUID) {
					t.Error("refresh did not save the updated account in place")
				}
				return nil
			})
			if tc.wantRefusal {
				if err == nil || !strings.Contains(err.Error(), "UID changed") || calls != 0 {
					t.Fatalf("must refuse changed UID without saving: err=%v, saves=%d", err, calls)
				}
			} else if err != nil || calls != 1 {
				t.Fatalf("expected one save: err=%v, saves=%d", err, calls)
			}
		})
	}
}

func TestLoginPollOccupancyFallsBackToPathBasename(t *testing.T) {
	const canonical = "workbuddy-abcd1234-user_example.test.json"
	const occupiedSuffix = "WORKBUDDY-ABCD1234-USER_EXAMPLE.TEST-2.JSON"
	sa := identityTestAuth(testIdentityUID, "", "user@example.test")
	dir := t.TempDir()
	stubLoginPollHostAuth(t, []pluginapi.HostAuthFileEntry{
		{Name: " ", Path: " " + filepath.Join(dir, strings.ToUpper(canonical)) + " "},
		{Path: filepath.Join(dir, occupiedSuffix)},
		{Name: "different.json", Path: filepath.Join(dir, "workbuddy-abcd1234-user_example.test-3.json")},
		{Name: " ", Path: " "},
	}, nil, nil)
	if ad, err := toAuthDataForLoginPollUpdatingExisting(sa); err != nil || ad.FileName != "workbuddy-abcd1234-user_example.test-3.json" {
		t.Errorf("fallback filename = %q, want third candidate", ad.FileName)
	}
	_, occupied, err := resolveLoginPollExisting(sa)
	if err != nil || len(occupied) != 3 || !occupied[canonical] || !occupied[strings.ToLower(occupiedSuffix)] || !occupied["different.json"] {
		t.Errorf("unexpected occupied names: %v", occupied)
	}
}
