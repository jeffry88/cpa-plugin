// authfile.go owns WorkBuddy's auth-file naming rule, path safety checks, and
// the read / write / delete helpers that talk to the host's auth store via
// host.auth.* RPC. Callers above (lifecycle reconcile) decide when to disable,
// re-enable, or delete; this file decides how.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginabi"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

var (
	unsafeUIDChars      = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)
	unsafeIdentityChars = regexp.MustCompile(`[^a-zA-Z0-9._-]|\.{2,}`)
	legacyUIDAuthName   = regexp.MustCompile(`(?i)^workbuddy-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.json$`)
)

func sanitizeUIDForFileName(uid string) string {
	uid = strings.TrimSpace(uid)
	uid = unsafeUIDChars.ReplaceAllString(uid, "_")
	if uid == "" || uid == "." || uid == ".." {
		return ""
	}
	if len(uid) > 64 {
		uid = uid[:64]
	}
	return uid
}

func sanitizeIdentityToken(s string) string {
	s = strings.Trim(unsafeIdentityChars.ReplaceAllString(s, "_"), "._")
	if len(s) > 32 {
		s = strings.Trim(s[:32], "._")
	}
	return s
}

func accountUIDPrefix(uid string) string {
	uid = strings.TrimSpace(uid)
	n := 0
	for i := range uid {
		if n == 8 {
			return uid[:i]
		}
		n++
	}
	return uid
}

func authFileUIDPrefix(uid string) string {
	return sanitizeUIDForFileName(strings.ToLower(accountUIDPrefix(uid)))
}

// accountIDFor returns the full upstream identity, not the filename prefix.
// For legacy files without a UID, read the stored token's subject as metadata,
// not as proof of authentication.
func accountIDFor(sa *storedAuth) string {
	if sa == nil {
		return ""
	}
	if uid := strings.TrimSpace(sa.Account.UID); uid != "" {
		return uid
	}
	parts := strings.SplitN(sa.Auth.AccessToken, ".", 4)
	if len(parts) != 3 || parts[0] == "" {
		return ""
	}
	decodeSegment := func(segment string) ([]byte, error) {
		if strings.HasSuffix(segment, "=") {
			return base64.URLEncoding.DecodeString(segment)
		}
		return base64.RawURLEncoding.DecodeString(segment)
	}
	header, err := decodeSegment(parts[0])
	var jwtHeader struct {
		Algorithm string `json:"alg"`
	}
	if err != nil || json.Unmarshal(header, &jwtHeader) != nil || jwtHeader.Algorithm == "" {
		return ""
	}
	payload, err := decodeSegment(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Subject string `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return strings.TrimSpace(claims.Subject)
}

// authFileNameFor returns the canonical name for a new credential. Existing
// auth records can keep their host-provided filename.
func authFileNameFor(sa *storedAuth) string {
	if sa != nil {
		if uid := authFileUIDPrefix(sa.Account.UID); uid != "" {
			stem := providerName + "-" + uid
			if identity := sanitizeIdentityToken(jwtPreferredUsername(sa.Auth.AccessToken)); identity != "" {
				stem += "-" + identity
			}
			return stem + ".json"
		}
	}
	return authFileName
}

// isLegacyWorkbuddyAuthName reports the original single-file name.
func isLegacyWorkbuddyAuthName(name string) bool {
	return strings.EqualFold(strings.TrimSpace(name), authFileName)
}

// A full UUID-shaped name is legacy only when its suffix equals the stored
// UID. A short UID with a hyphenated identity is not sufficient evidence.
func isLegacyWorkbuddyAuthNameForUID(name, uid string) bool {
	return isLegacyWorkbuddyAuthName(name) || (legacyUIDAuthName.MatchString(name) &&
		strings.EqualFold(name, providerName+"-"+strings.TrimSpace(uid)+".json"))
}

func shouldDeleteLegacyForUID(raw []byte, uid string) bool {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return false
	}
	sa, err := parseStored(raw)
	return err == nil && strings.EqualFold(strings.TrimSpace(sa.Account.UID), uid)
}

// resolveAuthFileTarget preserves an existing host name unless it can safely
// migrate a UID-verified legacy file to a free canonical sibling.
func resolveAuthFileTarget(sa *storedAuth, phys *hostAuthPhysical) (name, path, legacyPath string) {
	canonical := authFileNameFor(sa)
	if phys == nil {
		return canonical, "", ""
	}
	name = strings.TrimSpace(phys.Name)
	path = strings.TrimSpace(phys.Path)
	base := filepath.Base(path)
	if name == "" && isSafeWorkbuddyAuthPath(path) {
		name = base
	}
	if name == "" {
		name = canonical
	}
	if sa == nil || strings.EqualFold(name, canonical) || !strings.EqualFold(name, base) ||
		!filepath.IsAbs(path) || !isSafeWorkbuddyAuthPath(path) ||
		!isLegacyWorkbuddyAuthNameForUID(name, sa.Account.UID) ||
		!shouldDeleteLegacyForUID(phys.JSON, sa.Account.UID) {
		return name, path, ""
	}
	if _, err := os.Lstat(filepath.Join(filepath.Dir(path), canonical)); !os.IsNotExist(err) {
		return name, path, "" // Occupied or inaccessible: don't overwrite it.
	}
	return canonical, path, path
}

// hostAuthPersist saves via host API only. Dual-writing the physical path after
// a successful host.auth.save is redundant (host already WriteFile) and can
// re-fire the watcher → extra re-parse / transient dual registration risk.

type hostAuthPhysical struct {
	AuthIndex string
	Name      string
	Path      string
	JSON      []byte
	Disabled  bool
}

func hostAuthGetPhysical(authIndex string) (*hostAuthPhysical, error) {
	body, _ := json.Marshal(map[string]string{"auth_index": authIndex})
	raw, err := hostCall(pluginabi.MethodHostAuthGet, body)
	if err != nil {
		return nil, err
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil || !env.OK {
		return nil, fmt.Errorf("host.auth.get: bad envelope")
	}
	var resp rpcHostAuthGetResponse
	if err := json.Unmarshal(env.Result, &resp); err != nil {
		return nil, err
	}
	return &hostAuthPhysical{
		AuthIndex: resp.AuthIndex,
		Name:      resp.Name,
		Path:      resp.Path,
		JSON:      resp.JSON,
		Disabled:  parseDisabledFromAuthJSON(resp.JSON),
	}, nil
}

// hostAuthPersist saves via host API only. Dual-writing the physical path after
// a successful host.auth.save can re-fire the watcher.
func hostAuthPersist(name, path string, raw []byte) error {
	_ = path // reserved for callers that still pass physical path for migrate logic
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("empty auth file name")
	}
	return hostAuthSaveJSON(name, raw)
}

var authFileMigrationMu sync.Mutex

// hostAuthPersistMigrate saves the canonical file before removing a same-UID
// legacy file. Recheck occupancy while serializing plugin migrations: two
// old filenames with the same new canonical name may have planned a move.
func hostAuthPersistMigrate(name, path, legacyPath string, raw []byte) error {
	return persistMigratingAuthFile(name, path, legacyPath, raw, hostAuthPersist)
}

func persistMigratingAuthFile(name, path, legacyPath string, raw []byte, persist func(string, string, []byte) error) error {
	if legacyPath == "" || strings.EqualFold(filepath.Base(legacyPath), name) {
		return persist(name, path, raw)
	}
	authFileMigrationMu.Lock()
	defer authFileMigrationMu.Unlock()
	dir := filepath.Dir(legacyPath)
	if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
		return persist(filepath.Base(legacyPath), path, raw)
	}
	if err := persist(name, path, raw); err != nil {
		return err
	}
	target, targetErr := parseStored(raw)
	legacyRaw, legacyErr := os.ReadFile(legacyPath)
	if targetErr == nil && legacyErr == nil && shouldDeleteLegacyForUID(legacyRaw, target.Account.UID) {
		_ = deleteAuthFileInDir(legacyPath, dir)
	}
	return nil
}

// hostAuthSaveJSON persists credential JSON via host.auth.save.
func hostAuthSaveJSON(name string, raw []byte) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("empty auth file name")
	}
	saveReq := pluginapi.HostAuthSaveRequest{
		Name: name,
		JSON: raw,
	}
	saveBody, _ := json.Marshal(saveReq)
	rawResp, err := hostCall(pluginabi.MethodHostAuthSave, saveBody)
	if err != nil {
		return fmt.Errorf("host.auth.save: %w", err)
	}
	var env envelope
	if err := json.Unmarshal(rawResp, &env); err != nil || !env.OK {
		msg := "host.auth.save failed"
		if env.Error != nil && env.Error.Message != "" {
			msg = truncateRedacted(env.Error.Message, 200)
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

// buildAuthFileJSON produces host-save payload: nested storage + top-level
// metadata. It starts from the auth file the host already holds (physical, may
// be nil) so user-owned top-level fields — weight, priority, proxy_url, prefix,
// headers, request_retry… — survive every lifecycle-driven rewrite. Only the
// keys this plugin owns are overwritten.
func buildAuthFileJSON(physical []byte, sa *storedAuth, disabled bool, note string, extra map[string]any) ([]byte, error) {
	if sa == nil {
		return nil, fmt.Errorf("nil storedAuth")
	}
	storage, err := json.Marshal(sa)
	if err != nil {
		return nil, err
	}
	var nested map[string]any
	if err := json.Unmarshal(storage, &nested); err != nil {
		return nil, err
	}
	out := map[string]any{}
	if len(physical) > 0 {
		if err := json.Unmarshal(physical, &out); err != nil {
			return nil, fmt.Errorf("parse existing auth json: %w", err)
		}
	}
	// A fault note (re-login required / banned) is the only record of why an
	// account is disabled, and every writer here rebuilds the file from scratch.
	// Downgrading it to the credits wording would erase the reason the panel and
	// the re-enable gate depend on, so the fault note wins while disabled.
	if disabled {
		if existing := parseNoteFromAuthJSON(physical); existing != "" && reenableBlockedByNote(existing) {
			note = existing
		}
	}
	out["type"] = providerName
	out["provider"] = providerName
	out["logo"] = pluginLogoURL
	out["disabled"] = disabled
	out["note"] = note
	out["auth"] = nested["auth"]
	out["account"] = nested["account"]
	for k, v := range extra {
		out[k] = v
	}
	// These identities are plugin-owned, including when absent.
	if email := accountEmailFor(sa); email != "" {
		out["email"] = email
	} else {
		delete(out, "email")
	}
	if uid := accountIDFor(sa); uid != "" {
		out["account_id"] = uid
	} else {
		delete(out, "account_id")
	}
	return json.Marshal(out)
}

func buildRefreshedAuthJSON(physical []byte, sa *storedAuth) ([]byte, error) {
	if sa == nil {
		return nil, fmt.Errorf("nil storedAuth")
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(physical, &doc); err != nil {
		return nil, err
	}
	storage, err := json.Marshal(sa)
	if err != nil {
		return nil, err
	}
	var nested map[string]json.RawMessage
	if err := json.Unmarshal(storage, &nested); err != nil {
		return nil, err
	}
	doc["auth"] = nested["auth"]
	doc["account"] = nested["account"]
	if email := accountEmailFor(sa); email != "" {
		doc["email"], _ = json.Marshal(email)
	} else {
		delete(doc, "email")
	}
	if uid := accountIDFor(sa); uid != "" {
		doc["account_id"], _ = json.Marshal(uid)
	} else {
		delete(doc, "account_id")
	}
	return json.Marshal(doc)
}

// physJSON returns the raw auth file the host holds, tolerating a nil record.
func physJSON(phys *hostAuthPhysical) []byte {
	if phys == nil {
		return nil
	}
	return phys.JSON
}

// parseDisabledFromAuthJSON reads top-level disabled from physical auth JSON.

func parseDisabledFromAuthJSON(raw []byte) bool {
	var m struct {
		Disabled bool `json:"disabled"`
	}
	_ = json.Unmarshal(raw, &m)
	return m.Disabled
}

// parseNoteFromAuthJSON reads the top-level note from physical auth JSON. The
// note is the only persisted place a disable reason survives a process
// restart, so lifecycle gates read it back instead of trusting in-memory state.
func parseNoteFromAuthJSON(raw []byte) string {
	var m struct {
		Note string `json:"note"`
	}
	_ = json.Unmarshal(raw, &m)
	return strings.TrimSpace(m.Note)
}

// isSafeWorkbuddyAuthPath rejects non-WorkBuddy filenames, empty paths, and
// traversal attempts. It validates both the basename pattern AND that the path
// does not escape via ".." segments. Callers that need to confine deletes to
// a specific directory should additionally check isPathUnder(path, dir).

func isSafeWorkbuddyAuthPath(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	// Reject any path containing ".." — prevents traversal regardless of basename.
	if strings.Contains(filepath.ToSlash(path), "../") || strings.Contains(filepath.ToSlash(path), "/..") {
		return false
	}
	base := filepath.Base(path)
	lower := strings.ToLower(base)
	if !strings.HasPrefix(lower, "workbuddy-") && lower != "workbuddy.json" {
		return false
	}
	if !strings.HasSuffix(lower, ".json") {
		return false
	}
	// Path traversal / absolute weirdness: base must equal cleaned base.
	if base != filepath.Base(filepath.Clean(path)) {
		return false
	}
	return true
}

// isPathUnder reports whether path is inside dir (after cleaning both).
// Empty dir means "no constraint" (returns true for any safe path).

func isPathUnder(path, dir string) bool {
	path = strings.TrimSpace(path)
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return true
	}
	cleanPath := filepath.Clean(path)
	cleanDir := filepath.Clean(dir)
	if cleanPath == cleanDir {
		return false // path is the dir itself, not under it
	}
	rel, err := filepath.Rel(cleanDir, cleanPath)
	if err != nil {
		return false
	}
	return rel != "." && !strings.HasPrefix(rel, "..") && !strings.Contains(rel, string(filepath.Separator)+"..")
}

// deleteAuthFileAt removes a WorkBuddy auth file. Missing file is success.
// Deprecated: use deleteAuthFileInDir instead (adds directory + absolute path
// confinement). Retained for test coverage of the base safe-delete path.

func deleteAuthFileAt(path string) error {
	if !isSafeWorkbuddyAuthPath(path) {
		return fmt.Errorf("refusing to delete unsafe path: %s", path)
	}
	err := os.Remove(path)
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}

// deleteAuthFileInDir is like deleteAuthFileAt but additionally requires the
// path to be under dir. Use for lifecycle deletes where the auth directory is
// known — prevents a malicious/buggy host path from deleting arbitrary files.
// The path MUST be absolute (defense against relative-path CWD deletion).

func deleteAuthFileInDir(path, dir string) error {
	if !isSafeWorkbuddyAuthPath(path) {
		return fmt.Errorf("refusing to delete unsafe path: %s", path)
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("refusing to delete relative path: %s", path)
	}
	if dir != "" && !isPathUnder(path, dir) {
		return fmt.Errorf("refusing to delete path outside auth dir: %s (dir=%s)", path, dir)
	}
	err := os.Remove(path)
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}

// hostAuthGetFull returns physical JSON, path, and name for an auth index.
