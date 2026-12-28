// keepalive.go implements proactive daily token refresh for WorkBuddy auths.
//
// Motivation: upstream (codebuddy.cn / workbuddy.ai) periodically kills
// Keycloak offline sessions; once that happens the stored refresh token is
// rejected with 12153 "Offline user session not found" and every billing /
// chat call for the account returns a 401 HTML page (surfacing in the panel
// as "parse failed: invalid character '<'"). Refreshing the access token
// frequently keeps the offline session alive, the same way a real client would.
//
// Design:
//   - Runs on the existing schedulerLoop every 4 hours (02/06/10/14/18/22 local,
//     keepaliveHours is separate from checkinHours so the two cadences can
//     evolve independently), plus a startup catch-up when the current window
//     was missed.
//   - Iterates all WorkBuddy auths via host.auth.list/get, calls
//     {realm-base}/v2/plugin/auth/token/refresh with X-Refresh-Token via
//     the host HTTP bridge (host.http.do).
//   - On success the auth file is persisted via host.auth.save (host watcher
//     reloads it; in-memory host token stays stale until then, which is fine
//     since the old access token typically remains valid for a long time).
//   - On 12153 (session dead) the auth is flagged disabled + note prefixed
//     "[SESSION-DEAD]" so it stops receiving traffic until manual re-login.
package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

// keepaliveHours is the scheduled refresh cadence (local time, every 4 hours).
// Kept separate from checkinHours so the two cadences can evolve independently.
var keepaliveHours = []int{2, 6, 10, 14, 18, 22}

// keepaliveAuto gates scheduled refresh. Default true; configurable via
// plugin config key "token_keepalive" (config_yaml line "token_keepalive: false").
var (
	keepaliveAuto   = true
	keepaliveAutoMu sync.RWMutex

	// lastAutoKeepaliveSlot is the local hour window ("2006-01-02-15") of the
	// last auto keepalive run. Separate from lastKeepaliveMu (summary cache)
	// and lastCheckinMu (check-in state) so the three never contend.
	lastAutoKeepaliveSlot string
	lastKeepaliveSlotMu   sync.Mutex
)

func keepaliveEnabled() bool {
	keepaliveAutoMu.RLock()
	defer keepaliveAutoMu.RUnlock()
	return keepaliveAuto
}

// sessionDeadMarkers identify a server-side revoked offline session.
var sessionDeadMarkers = []string{
	"Offline user session not found",
	"12153",
}

func isSessionDeadError(msg string) bool {
	for _, m := range sessionDeadMarkers {
		if strings.Contains(msg, m) {
			return true
		}
	}
	return false
}

// refreshCall posts to the upstream token/refresh endpoint and returns the
// decoded envelope data plus the raw body (raw needed for error classification
// — the envelope decode collapses 4xx bodies into "http_error: upstream NNN"
// and drops the business code, e.g. 12153 "Offline user session not found").
//
// v0.8.0: routed via host.http.do so request-log captures the call.
func refreshCall(sa *storedAuth) (json.RawMessage, []byte, int, error) {
	return refreshCallWithCallback(sa, "")
}

// oauthProfileForAuth resolves the request profile for calls tied to one stored
// account (token refresh) instead of to the login flow the user last started.
// The realm always follows the account: a Global token only exists on
// www.workbuddy.ai, so it must refresh there no matter which channel is
// configured for logins. CN accounts keep the configured desktop channel —
// workbuddy-ai collapses to workbuddy because only the realm differs — and
// fall back to the CLI profile when that is what the config asks for.
func oauthProfileForAuth(sa *storedAuth) oauthRequestProfile {
	settings := currentOAuthClientSettings()
	if sa != nil && isGlobalDomain(sa.Auth.Domain) {
		settings.mode = oauthClientModeWorkBuddyAI
	} else {
		if settings.mode == oauthClientModeWorkBuddyAI {
			settings.mode = oauthClientModeWorkBuddy
		}
	}
	return oauthProfileForSettings(settings)
}

func refreshCallWithCallback(sa *storedAuth, callbackID string) (json.RawMessage, []byte, int, error) {
	req, err := buildTokenRefreshRequest(oauthProfileForAuth(sa), sa)
	if err != nil {
		return nil, nil, 0, err
	}
	resp, err := hostHTTPDoWithCallback(req, callbackID)
	if err != nil {
		return nil, nil, 0, err
	}
	raw := resp.Body
	if resp.StatusCode >= 400 {
		return nil, raw, resp.StatusCode, fmt.Errorf("upstream %d", resp.StatusCode)
	}
	var env apiEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, raw, resp.StatusCode, fmt.Errorf("parse failed: %w", err)
	}
	if env.Code != 0 {
		return nil, raw, resp.StatusCode, fmt.Errorf("code=%d msg=%s", env.Code, truncateRedacted(env.Msg, 120))
	}
	return env.Data, raw, resp.StatusCode, nil
}

// refreshOneAuthWithCallback refreshes the access token for a single WorkBuddy
// auth and persists the result. Returns a short status string for logging/tests.
func refreshOneAuthWithCallback(authIndex, authID, callbackID string) (string, error) {
	var status string
	var resultErr error
	withRefreshLock(authIndex, func() {
		status, resultErr = refreshOneAuthUnlockedWithCallback(authIndex, authID, callbackID)
	})
	return status, resultErr
}

func withRefreshLock(authIndex string, fn func()) {
	withCheckinLock(authIndex, fn)
}

func refreshOneAuthUnlockedWithCallback(authIndex, authID, callbackID string) (string, error) {
	sa, err := hostAuthGet(authIndex)
	if err != nil {
		return "error", fmt.Errorf("get auth: %w", err)
	}
	if strings.TrimSpace(sa.Auth.RefreshToken) == "" {
		return "skipped", fmt.Errorf("no refreshToken")
	}

	data, raw, status, err := refreshCallWithCallback(sa, callbackID)
	if err != nil {
		if isSessionDeadError(string(raw)) || isSessionDeadError(err.Error()) {
			// A rejected refresh token does not mean the account is done: the
			// access token stays valid for weeks and keeps authenticating model
			// calls. Disabling here would take a working account out of
			// rotation — the request path is what decides, on a real 401.
			if accessTokenUsable(sa) {
				return "refresh-rejected", fmt.Errorf(
					"refresh token rejected (12153) but access token still valid until %s: kept enabled",
					jwtExpiry(sa.Auth.AccessToken).Local().Format(time.RFC3339))
			}
			// Access token has expired too: refresh is the only way back, so the
			// credential is unusable until a manual re-login.
			if derr := markSessionDead(authIndex, authID, sa); derr != nil {
				return "session-dead", fmt.Errorf("session dead; flag failed: %v", derr)
			}
			return "session-dead", fmt.Errorf("session dead (12153): access token expired, flagged disabled")
		}
		return "failed", fmt.Errorf("refresh rejected (HTTP %d): %s", status, truncateRedacted(err.Error(), 120))
	}

	var tok tokenData
	if err := json.Unmarshal(data, &tok); err != nil || tok.AccessToken == "" {
		return "failed", fmt.Errorf("refresh_failed: no accessToken in response")
	}
	sa.Auth.AccessToken = tok.AccessToken
	if tok.RefreshToken != "" {
		sa.Auth.RefreshToken = tok.RefreshToken
	}
	if tok.Domain != "" {
		sa.Auth.Domain = tok.Domain
	}
	sa.Auth.ExpiresAt = expiryFromExpiresIn(tok.ExpiresIn, sa.Auth.ExpiresAt)
	if err := persistAuthTokens(authIndex, sa); err != nil {
		return "error", fmt.Errorf("persist: %w", err)
	}
	return "refreshed", nil
}

// persistAuthTokens recomputes the display identity from the updated token.
// The host's file watcher reloads the save; any eligible legacy rename uses
// the same write-before-delete path as lifecycle reconciliation.
func persistAuthTokens(authIndex string, sa *storedAuth) error {
	phys, err := hostAuthGetPhysical(authIndex)
	if err != nil {
		return err
	}
	return persistRefreshedAuth(phys, sa, hostAuthPersistMigrate)
}

func persistRefreshedAuth(phys *hostAuthPhysical, sa *storedAuth, persist func(string, string, string, []byte) error) error {
	// Re-login may have replaced the record while the refresh was in flight.
	if stored, err := parseStored(phys.JSON); err == nil && sa != nil {
		if uid := strings.TrimSpace(stored.Account.UID); uid != "" && uid != strings.TrimSpace(sa.Account.UID) {
			return fmt.Errorf("auth UID changed during refresh; refusing to persist tokens")
		}
	}
	name, path, legacyPath := resolveAuthFileTarget(sa, phys)
	raw, err := buildRefreshedAuthJSON(phys.JSON, sa)
	if err != nil {
		return err
	}
	return persist(name, path, legacyPath, raw)
}

// markSessionDead flags an auth disabled via the host's standard `disabled`
// field (CPA natively skips disabled auths in scheduling). The note records
// the reason so the panel can surface "session dead, re-login required"
// without needing a custom [SESSION-DEAD] marker.
func markSessionDead(authIndex, _ string, sa *storedAuth) error {
	phys, err := hostAuthGetPhysical(authIndex)
	if err != nil {
		return err
	}
	if phys.Disabled {
		return nil // already disabled; nothing to do
	}
	var doc map[string]any
	if err := json.Unmarshal(phys.JSON, &doc); err != nil {
		return err
	}
	doc["disabled"] = true
	doc["note"] = "Session dead (12153): re-login required"
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	name := phys.Name
	if name == "" {
		name = authFileNameFor(sa)
	}
	return hostAuthSaveJSON(name, raw)
}

// keepaliveSummary is one row of a keepalive run, surfaced via the
// management route for observability.
type keepaliveSummary struct {
	When    time.Time      `json:"when"`
	Results []keepaliveRow `json:"results"`
}

type keepaliveRow struct {
	AuthIndex string `json:"auth_index"`
	Nickname  string `json:"nickname,omitempty"`
	Region    string `json:"region"`
	Status    string `json:"status"` // refreshed | skipped | failed | refresh-rejected | session-dead | error
	Detail    string `json:"detail,omitempty"`
}

var (
	lastKeepaliveMu sync.RWMutex
	lastKeepalive   *keepaliveSummary
)

func recordKeepalive(s *keepaliveSummary) {
	lastKeepaliveMu.Lock()
	lastKeepalive = s
	lastKeepaliveMu.Unlock()
}

func getLastKeepalive() *keepaliveSummary {
	lastKeepaliveMu.RLock()
	defer lastKeepaliveMu.RUnlock()
	return lastKeepalive
}

// keepaliveRunMu serializes auto and manual keepalive runs with each other so
// catch-up and the timer tick cannot overlap. Per-account work stays serialized
// against single-account manual runs via refreshOneAuthWithCallback's lock.
var keepaliveRunMu sync.Mutex

// Seams for tests: stub host reads, per-account refresh, and log sink.
var (
	keepaliveRefreshOne   = refreshOneAuthWithCallback
	keepaliveLogSink      = hostLogf
	keepaliveHostAuthList = hostAuthList
	keepaliveHostAuthGet  = hostAuthGet
)

func keepaliveSlotKey(t time.Time) string {
	return t.Local().Format("2006-01-02-15")
}

func afterFirstKeepaliveHour(now time.Time) bool {
	if len(keepaliveHours) == 0 {
		return false
	}
	first := keepaliveHours[0]
	for _, h := range keepaliveHours[1:] {
		if h < first {
			first = h
		}
	}
	return now.Hour() >= first
}

// shouldCatchUpKeepalive decides whether startup catch-up should run now:
// enabled, past today's earliest keepalive slot, and current hour window not
// already handled by a previous auto keepalive run.
func shouldCatchUpKeepalive(now time.Time, enabled bool, lastSlot string) bool {
	if !enabled || !afterFirstKeepaliveHour(now) {
		return false
	}
	return lastSlot != keepaliveSlotKey(now)
}

// runAutoTokenKeepalive runs one auto keepalive for the given slot's hour
// window. The slot check-and-mark happens inside keepaliveRunMu so concurrent
// scheduler ticks and catch-up cannot both run the same window. Returns nil,
// false when the run was skipped (disabled or slot already handled). When listing
// accounts fails before any account refresh starts, the slot reservation is
// rolled back and started is false so callers do not report a completed run.
func runAutoTokenKeepalive(slotTime time.Time) (*keepaliveSummary, bool) {
	keepaliveRunMu.Lock()
	defer keepaliveRunMu.Unlock()
	if !keepaliveEnabled() {
		return nil, false
	}
	key := keepaliveSlotKey(slotTime)
	lastKeepaliveSlotMu.Lock()
	if lastAutoKeepaliveSlot == key {
		lastKeepaliveSlotMu.Unlock()
		return nil, false
	}
	prev := lastAutoKeepaliveSlot
	lastAutoKeepaliveSlot = key
	lastKeepaliveSlotMu.Unlock()

	sum, started := runTokenKeepaliveLocked("auto", "")
	if !started {
		lastKeepaliveSlotMu.Lock()
		lastAutoKeepaliveSlot = prev
		lastKeepaliveSlotMu.Unlock()
	}
	return sum, started
}

// runManualTokenKeepalive runs an all-account manual refresh: it ignores the
// token_keepalive toggle and never marks lastAutoKeepaliveSlot.
func runManualTokenKeepalive(callbackID string) *keepaliveSummary {
	keepaliveRunMu.Lock()
	defer keepaliveRunMu.Unlock()
	sum, _ := runTokenKeepaliveLocked("manual", callbackID)
	return sum
}

// catchUpKeepalive runs one refresh shortly after startup when the current
// hour window was missed because the process was down at its scheduled slot.
// Slot ownership is decided atomically by runAutoTokenKeepalive, so a timer
// tick and catch-up for the same hour run at most once in either order.
func catchUpKeepalive() {
	// Let configure finish publishing config and the host finish loading auths.
	time.Sleep(10 * time.Second)
	now := time.Now()
	lastKeepaliveSlotMu.Lock()
	lastSlot := lastAutoKeepaliveSlot
	lastKeepaliveSlotMu.Unlock()
	if !shouldCatchUpKeepalive(now, keepaliveEnabled(), lastSlot) {
		return
	}
	if sum, started := runAutoTokenKeepalive(now); started && sum != nil {
		hostLogf("info", fmt.Sprintf("keepalive catch-up: current %02d:00 window was not run yet, ran catch-up (%d account(s))", now.Hour(), len(sum.Results)))
	}
}

// nextKeepaliveTime returns the next future keepalive slot (strictly after now).
// Cross-day candidates use calendar-day construction to stay DST-safe. Returns
// zero time when keepaliveHours is empty.
func nextKeepaliveTime(now time.Time) time.Time {
	if len(keepaliveHours) == 0 {
		return time.Time{}
	}
	loc := now.Location()
	y, m, d := now.Date()
	var earliest time.Time
	for _, h := range keepaliveHours {
		t := time.Date(y, m, d, h, 0, 0, 0, loc)
		if !t.After(now) {
			t = time.Date(y, m, d+1, h, 0, 0, 0, loc)
		}
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}
	return earliest
}

func nextKeepaliveRunAt(now time.Time, enabled bool) string {
	if !enabled || len(keepaliveHours) == 0 {
		return ""
	}
	next := nextKeepaliveTime(now)
	if next.IsZero() {
		return ""
	}
	return next.Format("2006-01-02 15:04")
}

// runTokenKeepaliveLocked executes the common keepalive body and reports whether
// account refreshing started (false only when hostAuthList failed). Caller must
// hold keepaliveRunMu and must have decided whether to mark lastAutoKeepaliveSlot.
func runTokenKeepaliveLocked(source, callbackID string) (*keepaliveSummary, bool) {
	sum := &keepaliveSummary{When: time.Now()}
	files, err := keepaliveHostAuthList()
	if err != nil {
		detail := truncateRedacted(err.Error(), 200)
		sum.Results = append(sum.Results, keepaliveRow{Status: "error", Detail: detail})
		keepaliveLogSink("warn", fmt.Sprintf("keepalive list accounts failed: %s", detail))
		recordKeepalive(sum)
		return sum, false
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	var mu sync.Mutex
	for _, f := range files {
		f := f
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			row := keepaliveRow{AuthIndex: f.AuthIndex}
			who := checkinAccountLabel(f, nil)
			// Cheap pre-read for nickname/region; refreshOneAuthWithCallback re-reads anyway
			// but the row should be populated even when refresh errors early.
			if sa, err := keepaliveHostAuthGet(f.AuthIndex); err == nil {
				row.Nickname = displayNameFor(sa)
				row.Region = accountRegion(sa)
				who = checkinAccountLabel(f, sa)
			}
			status, err := keepaliveRefreshOne(f.AuthIndex, f.ID, callbackID)
			row.Status = status
			if err != nil {
				row.Detail = truncateRedacted(err.Error(), 200)
			}
			logKeepaliveRow(source, who, row)
			mu.Lock()
			sum.Results = append(sum.Results, row)
			mu.Unlock()
		}()
	}
	wg.Wait()
	keepaliveLogSink("info", keepaliveSummaryLogLine(sum.Results))
	recordKeepalive(sum)
	return sum, true
}

func logKeepaliveRow(source, who string, row keepaliveRow) {
	level := "info"
	if row.Status != "refreshed" && row.Status != "skipped" {
		level = "warn"
	}
	msg := fmt.Sprintf("keepalive %s %s: status=%s", source, who, row.Status)
	if row.Detail != "" {
		msg += " " + truncateRedacted(row.Detail, 200)
	}
	keepaliveLogSink(level, msg)
}

func keepaliveSummaryLogLine(rows []keepaliveRow) string {
	counts := map[string]int{}
	for _, r := range rows {
		counts[r.Status]++
	}
	return fmt.Sprintf("keepalive summary: total=%d refreshed=%d failed=%d skipped=%d refresh-rejected=%d session-dead=%d error=%d",
		len(rows), counts["refreshed"], counts["failed"], counts["skipped"],
		counts["refresh-rejected"], counts["session-dead"], counts["error"])
}

// handleKeepaliveNowWithCallback triggers a manual refresh (all accounts, or
// one when the body carries auth_index). Manual runs ignore the token_keepalive
// toggle. Single-account manual runs also never mark lastAutoKeepaliveSlot;
// all-account manual runs go through runManualTokenKeepalive, which likewise
// neither checks the toggle nor consumes the auto slot.
func handleKeepaliveNowWithCallback(req pluginapi.ManagementRequest, callbackID string) map[string]any {
	var body struct {
		AuthIndex string `json:"auth_index"`
	}
	_ = json.Unmarshal(req.Body, &body)
	authIndex := strings.TrimSpace(body.AuthIndex)
	if authIndex == "" {
		sum := runManualTokenKeepalive(callbackID)
		return map[string]any{"when": sum.When, "results": sum.Results}
	}
	sa, err := keepaliveHostAuthGet(authIndex)
	if err != nil {
		detail := truncateRedacted(err.Error(), 200)
		logKeepaliveRow("manual", shortUID(authIndex), keepaliveRow{AuthIndex: authIndex, Status: "error", Detail: detail})
		return map[string]any{"error": detail}
	}
	row := keepaliveRow{AuthIndex: authIndex, Nickname: displayNameFor(sa), Region: accountRegion(sa)}
	row.Status, err = refreshOneAuthWithCallback(authIndex, "", callbackID)
	if err != nil {
		row.Detail = truncateRedacted(err.Error(), 200)
	}
	logKeepaliveRow("manual", checkinAccountLabel(pluginapi.HostAuthFileEntry{}, sa), row)
	return map[string]any{"when": time.Now(), "results": []keepaliveRow{row}}
}

// handleKeepaliveStatus returns the last scheduled-run summary plus config.
// next_run uses the local "2006-01-02 15:04" format and is empty when disabled
// or when the schedule list is empty.
func handleKeepaliveStatus() map[string]any {
	enabled := keepaliveEnabled()
	return map[string]any{
		"enabled":  enabled,
		"schedule": keepaliveHours,
		"last_run": getLastKeepalive(),
		"next_run": nextKeepaliveRunAt(time.Now(), enabled),
	}
}
