// oauth.go implements the AuthProvider login flow: browser-driven OAuth via
// CodeBuddy's login endpoints (CN and Global), login state polling, and token
// refresh. Each login flow gets an isolated cookie jar so multi-account flows
// never cross-contaminate session state.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

type authRefreshRequestWire struct {
	pluginapi.AuthRefreshRequest
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

// newLoginClient builds an isolated client with its own cookie jar and binds it
// to the routing snapshot active when the login starts.
func newLoginClient() (*http.Client, error) {
	state := currentProxyState()
	if state.mode == proxyModeBlocked || state.mode == proxyModeExplicit && state.client == nil {
		return nil, blockedProxyError()
	}
	transport := sharedHTTPClient().Transport
	if state.mode == proxyModeExplicit {
		transport = state.client.Transport
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     transport,
		Jar:           jar,
		CheckRedirect: rejectHTTPRedirect,
	}, nil
}

func loginClientForCurrentRouting(lc *loginCtx) (*http.Client, error) {
	if lc == nil || lc.client == nil {
		return nil, fmt.Errorf("login client unavailable")
	}
	routing := currentProxyState()
	if routing.mode == proxyModeBlocked || routing.mode == proxyModeExplicit && routing.client == nil {
		return nil, blockedProxyError()
	}
	client := *lc.client
	client.CheckRedirect = rejectHTTPRedirect
	if routing.mode == proxyModeExplicit {
		client.Transport = routing.client.Transport
	}
	return &client, nil
}

// doJSONRequest sends req and parses the {code,msg,data} envelope, returning the
// inner data payload. httpStatus is the upstream code.
func doJSONRequest(client *http.Client, req *http.Request) (json.RawMessage, int, error) {
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, resp.StatusCode, fmt.Errorf("http_error: upstream %d", resp.StatusCode)
	}
	if resp.StatusCode >= 300 {
		// Redirects: Go's client follows them for GET, but a 3xx that lands
		// here (e.g. POST 307/308 not re-sent, or a new upstream gateway) would
		// otherwise surface as a misleading JSON "parse failed".
		return nil, resp.StatusCode, fmt.Errorf("http_error: upstream redirect %d", resp.StatusCode)
	}
	var env apiEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("parse failed: %w", err)
	}
	if env.Code != 0 {
		return nil, resp.StatusCode, fmt.Errorf("code=%d msg=%s", env.Code, truncateRedacted(env.Msg, 120))
	}
	return env.Data, resp.StatusCode, nil
}

type oauthRequestProfile struct {
	mode           string
	base           string
	stateURL       string
	userAgent      string
	origin         string
	desktopVersion string
}

// Default WorkBuddy desktop versions, probed 2026-12 from:
//
//	GET https://www.workbuddy.cn/v2/update?platform=workbuddy-win32-x64-user  (5.13.2.46730741)
//	GET https://www.workbuddy.ai/v2/update?platform=workbuddy-win32-x64-user  (5.13.4.47406245)
const (
	defaultDesktopVersionCN = "5.13.2"
	defaultDesktopVersionAI = "5.13.4"
	desktopCLISegment       = "CLI/2.115.0"
)

// oauthClientSettings is one immutable config snapshot pairing login mode and
// custom desktop version so callers never mix mode from one reload with
// version from another.
type oauthClientSettings struct {
	mode    string
	version string
}

func currentOAuthClientSettings() oauthClientSettings {
	s := oauthClientSettings{mode: oauthClientModeCLI}
	if features := currentFeatureRuntime(); features != nil {
		if features.oauthClientMode != "" {
			s.mode = features.oauthClientMode
		}
		s.version = features.oauthClientVersion
	}
	return s
}

// desktopVersionForSettings resolves the desktop version from one config snapshot:
// oauth_client_version overrides both desktop channels; empty uses per-channel default.
func desktopVersionForSettings(settings oauthClientSettings) string {
	if settings.version != "" {
		return settings.version
	}
	if settings.mode == oauthClientModeWorkBuddyAI {
		return defaultDesktopVersionAI
	}
	return defaultDesktopVersionCN
}

func desktopUserAgent(version string) string {
	return "WorkBuddy/" + version + " WorkBuddy/" + version + " " + desktopCLISegment
}

// oauthProfileForSettings builds the login request profile from one snapshot's
// mode and version. Desktop logins are region split: workbuddy uses the CN
// gateway with platform=workbuddy, workbuddy-ai the international gateway with
// platform=workbuddy-ai. Everything downstream keys off the token response's
// domain field, so the profile only has to pick the right gateway.
func oauthProfileForSettings(settings oauthClientSettings) oauthRequestProfile {
	switch settings.mode {
	case oauthClientModeWorkBuddy:
		v := desktopVersionForSettings(settings)
		return oauthRequestProfile{
			mode:           oauthClientModeWorkBuddy,
			base:           upstreamBaseCN,
			stateURL:       upstreamBaseCN + pluginAuthStatePath + "?platform=workbuddy",
			userAgent:      desktopUserAgent(v),
			origin:         "https://www.workbuddy.cn",
			desktopVersion: v,
		}
	case oauthClientModeWorkBuddyAI:
		v := desktopVersionForSettings(settings)
		return oauthRequestProfile{
			mode:           oauthClientModeWorkBuddyAI,
			base:           upstreamBaseGlobal,
			stateURL:       upstreamBaseGlobal + pluginAuthStatePath + "?platform=workbuddy-ai",
			userAgent:      desktopUserAgent(v),
			origin:         originRefererGlobal,
			desktopVersion: v,
		}
	}
	return oauthRequestProfile{
		mode:      oauthClientModeCLI,
		base:      upstreamBaseCN,
		stateURL:  endpointAuthState,
		userAgent: clientUA,
		origin:    originReferer,
	}
}

// isDesktopOAuthMode reports the plugin's desktop-client login profiles, which
// share the browser decoration and the X-No-* header treatment.
func isDesktopOAuthMode(mode string) bool {
	return mode == oauthClientModeWorkBuddy || mode == oauthClientModeWorkBuddyAI
}

func applyOAuthProfileHeaders(req *http.Request, profile oauthRequestProfile) {
	commonHeaders(req)
	if !isDesktopOAuthMode(profile.mode) {
		return
	}
	req.Header.Set("User-Agent", profile.userAgent)
	req.Header.Set("Origin", profile.origin)
	req.Header.Set("Referer", profile.origin+"/")
}

func applyAnonymousOAuthHeaders(req *http.Request, profile oauthRequestProfile) {
	applyOAuthProfileHeaders(req, profile)
	if !isDesktopOAuthMode(profile.mode) {
		return
	}
	req.Header.Set("X-No-Authorization", "true")
	req.Header.Set("X-No-User-Id", "true")
	req.Header.Set("X-No-Enterprise-Id", "true")
	req.Header.Set("X-No-Department-Info", "true")
}

// authEndpointFor joins one gateway-relative plugin OAuth path with the
// profile's gateway. Logins must poll the gateway that issued the state —
// mixing them (CN state on www.workbuddy.ai) silently yields a different
// account, so the base always travels with the profile.
func authEndpointFor(profile oauthRequestProfile, path string) string {
	return profile.base + path
}

func buildAuthStateRequest(profile oauthRequestProfile) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodPost, profile.stateURL, bytes.NewReader([]byte("{}")))
	if err != nil {
		return nil, err
	}
	applyAnonymousOAuthHeaders(req, profile)
	return req, nil
}

func buildAuthTokenRequest(profile oauthRequestProfile, state string) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodGet, authEndpointFor(profile, pluginAuthTokenPath)+state, nil)
	if err != nil {
		return nil, err
	}
	applyAnonymousOAuthHeaders(req, profile)
	return req, nil
}

func buildLoginAccountRequest(profile oauthRequestProfile, state, accessToken string) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodGet, authEndpointFor(profile, pluginLoginAccountPath)+state, nil)
	if err != nil {
		return nil, err
	}
	applyOAuthProfileHeaders(req, profile)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	if isDesktopOAuthMode(profile.mode) {
		req.Header.Set("X-No-User-Id", "true")
		req.Header.Set("X-No-Enterprise-Id", "true")
		req.Header.Set("X-No-Department-Info", "true")
	}
	return req, nil
}

func buildTokenRefreshRequest(profile oauthRequestProfile, sa *storedAuth) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodPost, endpointTokenRefreshFor(sa), nil)
	if err != nil {
		return nil, err
	}
	applyOAuthProfileHeaders(req, profile)
	if profile.mode == oauthClientModeWorkBuddy {
		req.Header.Set("X-No-Authorization", "true")
		req.Header.Set("X-No-User-Id", "true")
		req.Header.Set("X-No-Department-Info", "true")
		if sa.Account.EnterpriseID == "" {
			req.Header.Set("X-No-Enterprise-Id", "true")
		}
	}
	req.Header.Set("X-Refresh-Token", sa.Auth.RefreshToken)
	if sa.Account.EnterpriseID != "" {
		req.Header.Set("X-Enterprise-Id", sa.Account.EnterpriseID)
	}
	req.Header.Set("X-Auth-Refresh-Source", "plugin")
	// The official client marks every backend call the same way; the refresh
	// path builds its own request and never passes through commonHeaders.
	req.Header.Set("X-CodeBuddy-Request", "1")
	req.Header.Set("Accept-Language", acceptLanguageFor(sa))
	return req, nil
}

func decorateDesktopAuthURL(rawURL, loginSessionID, version string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	query := u.Query()
	query.Set("version", version)
	// loginSessionId is the CN desktop's telemetry session id; the
	// international login bundle has no such parameter, so it stays CN-only.
	if loginSessionID != "" {
		query.Set("loginSessionId", loginSessionID)
	}
	u.RawQuery = query.Encode()
	return u.String(), nil
}

func handleStartLogin(_ []byte) ([]byte, error) {
	client, err := newLoginClient()
	if err != nil {
		return nil, fmt.Errorf("auth state failed: %w", err)
	}
	settings := currentOAuthClientSettings()
	profile := oauthProfileForSettings(settings)
	stateReq, err := buildAuthStateRequest(profile)
	if err != nil {
		return nil, fmt.Errorf("auth state failed: %w", err)
	}
	data, _, err := doJSONRequest(client, stateReq)
	if err != nil {
		return nil, fmt.Errorf("auth state failed: %w", err)
	}
	var st authStateData
	_ = json.Unmarshal(data, &st)
	if st.State == "" || st.AuthURL == "" {
		return nil, fmt.Errorf("auth state: missing state or authUrl — please restart the login flow")
	}
	loginSessionID := ""
	if profile.mode == oauthClientModeWorkBuddy {
		loginSessionID = randomHex(16)
	}
	if isDesktopOAuthMode(profile.mode) {
		st.AuthURL, err = decorateDesktopAuthURL(st.AuthURL, loginSessionID, profile.desktopVersion)
		if err != nil {
			return nil, fmt.Errorf("auth state: invalid authUrl: %w", err)
		}
	}
	loginStates.Store(st.State, &loginCtx{
		client:         client,
		expires:        time.Now().Add(loginTTL),
		profile:        profile,
		loginSessionID: loginSessionID,
	})
	return okEnvelope(pluginapi.AuthLoginStartResponse{
		Provider:  providerName,
		URL:       st.AuthURL,
		State:     st.State,
		ExpiresAt: time.Now().Add(loginTTL).UTC(),
		Metadata:  map[string]any{"logo": pluginLogoURL},
	})
}

func handlePollLogin(raw []byte) ([]byte, error) {
	var req pluginapi.AuthLoginPollRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	state := strings.TrimSpace(req.State)
	if state == "" {
		return nil, fmt.Errorf("poll: empty state")
	}
	v, ok := loginStates.Load(state)
	if !ok {
		return nil, fmt.Errorf("poll: unknown state (restart login) — the login session was lost; please re-initiate login")
	}
	lc := v.(*loginCtx)
	if time.Now().After(lc.expires) {
		loginStates.Delete(state)
		return nil, fmt.Errorf("poll: login expired (5 min timeout) — please re-initiate login and complete within 5 minutes")
	}
	profile := lc.profile
	if profile.mode == "" {
		profile = oauthProfileForSettings(oauthClientSettings{mode: oauthClientModeCLI})
	}
	pollClient, err := loginClientForCurrentRouting(lc)
	if err != nil {
		loginStates.Delete(state)
		return nil, fmt.Errorf("poll: %w", err)
	}

	// Single-shot poll per RPC: the host drives the polling cadence.
	// auth/token is the authoritative login-status endpoint: the application
	// layer returns a non-zero code ("login ing") while pending, and code 0
	// with the token bundle once complete. login/account sits behind the
	// openresty gateway and is rejected (401) until login finishes, so probe
	// token first and only fetch account once we hold a bearer.
	tokenReq, err := buildAuthTokenRequest(profile, state)
	if err != nil {
		loginStates.Delete(state)
		return nil, fmt.Errorf("poll: token request: %w", err)
	}
	tokRaw, status, errTok := doJSONRequest(pollClient, tokenReq)
	if errTok != nil {
		// Transport-level failures and 5xx are real errors, not "still waiting":
		// surface them so the user sees a failure instead of polling until TTL.
		if status == 0 || status >= 500 {
			loginStates.Delete(state)
			return nil, fmt.Errorf("poll: token endpoint error: %w — upstream may be temporarily unavailable; retry in a few minutes", errTok)
		}
		// 4xx / business-code responses mean the login is still pending.
		return okEnvelope(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "waiting for login",
		})
	}
	var tok tokenData
	if err := json.Unmarshal(tokRaw, &tok); err != nil || tok.AccessToken == "" {
		return okEnvelope(pluginapi.AuthLoginPollResponse{
			Status:  pluginapi.AuthLoginStatusPending,
			Message: "waiting for login",
		})
	}
	pollClient, err = loginClientForCurrentRouting(lc)
	if err != nil {
		loginStates.Delete(state)
		return nil, fmt.Errorf("poll: %w", err)
	}

	var acct accountData
	accountReq, err := buildLoginAccountRequest(profile, state, tok.AccessToken)
	if err != nil {
		loginStates.Delete(state)
		return nil, fmt.Errorf("poll: account request: %w", err)
	}
	acctRaw, _, errAcct := doJSONRequest(pollClient, accountReq)
	if errAcct != nil {
		loginStates.Delete(state)
		return nil, fmt.Errorf("poll: account lookup failed after token success: %w", errAcct)
	}
	if err := json.Unmarshal(acctRaw, &acct); err != nil {
		loginStates.Delete(state)
		return nil, fmt.Errorf("poll: account lookup parse failed: %w", err)
	}
	sa, err := buildLoginStoredAuth(tok, acct)
	if err != nil {
		loginStates.Delete(state)
		return nil, fmt.Errorf("poll: %w", err)
	}
	loginStates.Delete(state)
	ad, err := toAuthDataForLoginPollUpdatingExisting(sa)
	if err != nil {
		return nil, err
	}
	return okEnvelope(pluginapi.AuthLoginPollResponse{
		Status: pluginapi.AuthLoginStatusSuccess,
		Auth:   ad,
	})
}

func toAuthDataForLoginPoll(sa *storedAuth) pluginapi.AuthData {
	ad := toAuthData(sa)
	ad.ID = ""
	return ad
}

// Indirections for tests to stub host auth RPCs without a live host.
var (
	loginPollHostAuthList        = hostAuthListAll
	loginPollHostAuthGetPhysical = hostAuthGetPhysical
)

// toAuthDataForLoginPollUpdatingExisting reuses the existing file name and
// user-owned metadata of an already-stored credential for the same account UID,
// so re-OAuth overwrites the original (possibly disabled) auth file in place
// instead of leaving it behind or dropping weight/priority/proxy_url settings.
// If the host cannot list auth files, stop rather than guess a filename.
func toAuthDataForLoginPollUpdatingExisting(sa *storedAuth) (pluginapi.AuthData, error) {
	ad, occupied, err := resolveLoginPollExisting(sa)
	if err != nil {
		return pluginapi.AuthData{}, err
	}
	if ad != nil {
		return *ad, nil
	}
	fallback := toAuthDataForLoginPoll(sa)
	if occupied != nil {
		// Avoid overwriting a file that already belongs to another account when
		// the default canonical name is already taken.
		fallback.FileName = safeLoginPollFallbackFileName(sa, occupied)
	}
	return fallback, nil
}

// resolveLoginPollExisting returns the existing AuthData to overwrite and the
// set of lower-cased entry names occupying authDir. With no account UID, it
// skips lookup; if listing fails for a known UID, it fails closed.
func resolveLoginPollExisting(sa *storedAuth) (*pluginapi.AuthData, map[string]bool, error) {
	uid := accountIDFor(sa)
	if uid == "" {
		return nil, nil, nil
	}
	files, err := loginPollHostAuthList()
	if err != nil {
		return nil, nil, fmt.Errorf("poll: could not verify existing credential filenames; retry OAuth login")
	}
	occupied := make(map[string]bool, len(files))
	for _, f := range files {
		name := strings.TrimSpace(f.Name)
		if path := strings.TrimSpace(f.Path); name == "" && path != "" {
			name = filepath.Base(path)
		}
		if name != "" {
			occupied[strings.ToLower(name)] = true
		}
	}
	if len(files) == 0 {
		return nil, occupied, nil
	}

	canonicalName := authFileNameFor(sa)
	// Ownership follows handleParseAuth (main.go:690-705): explicit non-workbuddy
	// Type/Provider rejects the entry; only when both are empty do we fall back
	// to the filename prefix / legacy-name rule.
	ownershipFieldsAreWB := func(f pluginapi.HostAuthFileEntry) bool {
		typ := strings.TrimSpace(f.Type)
		prov := strings.TrimSpace(f.Provider)
		if typ != "" && !strings.EqualFold(typ, providerName) {
			return false
		}
		if prov != "" && !strings.EqualFold(prov, providerName) {
			return false
		}
		return true
	}
	hasExplicitWBType := func(f pluginapi.HostAuthFileEntry) bool {
		return strings.TrimSpace(f.Type) != "" || strings.TrimSpace(f.Provider) != ""
	}
	isWBEntry := func(f pluginapi.HostAuthFileEntry) bool {
		if !ownershipFieldsAreWB(f) {
			return false
		}
		if hasExplicitWBType(f) {
			return true
		}
		return isWorkbuddyAuthListName(f.Name)
	}
	isValidName := func(name string, f pluginapi.HostAuthFileEntry) bool {
		name = strings.TrimSpace(name)
		if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `/\`) ||
			!strings.HasSuffix(strings.ToLower(name), ".json") {
			return false
		}
		if !ownershipFieldsAreWB(f) {
			return false
		}
		if hasExplicitWBType(f) {
			return true
		}
		return isWorkbuddyAuthListName(name)
	}
	// Only reuse a physical file whose account identity matches exactly and
	// whose names and provider ownership are consistent.
	tryCandidate := func(f pluginapi.HostAuthFileEntry) *pluginapi.AuthData {
		if strings.TrimSpace(f.AuthIndex) == "" || !isWBEntry(f) {
			return nil
		}
		listName := strings.TrimSpace(f.Name)
		if listName != "" && !isValidName(listName, f) {
			return nil
		}
		phys, err := loginPollHostAuthGetPhysical(f.AuthIndex)
		if err != nil || phys == nil {
			return nil
		}
		var probeType struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(phys.JSON, &probeType); err != nil {
			return nil
		}
		if pt := strings.TrimSpace(probeType.Type); pt != "" && !strings.EqualFold(pt, providerName) {
			return nil
		}
		physName := strings.TrimSpace(phys.Name)
		if physName != "" && listName != "" && !strings.EqualFold(physName, listName) {
			return nil
		}
		name := listName
		if name == "" {
			name = physName
			if !isValidName(name, f) {
				return nil
			}
		}
		stored, err := parseStored(phys.JSON)
		if err != nil || accountIDFor(stored) != uid {
			return nil
		}
		carrier := parseAuthMetadataCarrier(phys.JSON)
		ad := toAuthDataOpts(sa, nil, false, carrier)
		ad.ID = ""
		ad.FileName = name
		return &ad
	}

	// Fast path: only probe entries whose name is the canonical file name.
	for _, f := range files {
		if !strings.EqualFold(strings.TrimSpace(f.Name), canonicalName) || !isWBEntry(f) {
			continue
		}
		if ad := tryCandidate(f); ad != nil {
			return ad, occupied, nil
		}
	}

	// Remaining candidates: non-legacy names (including empty list Name whose
	// final name comes from phys.Name) first, then legacy workbuddy.json.
	// Canonical-named entries were already verified above and are not retried.
	rest := make([]pluginapi.HostAuthFileEntry, 0)
	for _, f := range files {
		if !isWBEntry(f) || strings.TrimSpace(f.AuthIndex) == "" {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(f.Name), canonicalName) {
			continue
		}
		rest = append(rest, f)
	}
	for priority := 1; priority <= 2; priority++ {
		for _, f := range rest {
			name := strings.TrimSpace(f.Name)
			p := 1
			if isLegacyWorkbuddyAuthName(name) {
				p = 2
			}
			if p != priority {
				continue
			}
			if ad := tryCandidate(f); ad != nil {
				return ad, occupied, nil
			}
		}
	}
	return nil, occupied, nil
}

// safeLoginPollFallbackFileName picks the canonical name when free, otherwise
// appends a numeric suffix so known collisions never overwrite another file.
func safeLoginPollFallbackFileName(sa *storedAuth, occupied map[string]bool) string {
	name := authFileNameFor(sa)
	if !occupied[strings.ToLower(name)] {
		return name
	}
	stem := strings.TrimSuffix(name, ".json")
	for i := 2; ; i++ {
		name = fmt.Sprintf("%s-%d.json", stem, i)
		if !occupied[strings.ToLower(name)] {
			return name
		}
	}
}

func handleRefreshAuth(raw []byte) ([]byte, error) {
	var req authRefreshRequestWire
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	sa, err := parseStored(req.StorageJSON)
	if err != nil {
		return nil, fmt.Errorf("refresh: %w", err)
	}
	// Route via host.http.do so request-log captures the refresh call (H2
	// compliance: the old direct sharedHTTPClient() call bypassed host
	// transport policy + logging for the X-Refresh-Token endpoint).
	data, raw2, status, err := refreshCallWithCallback(sa, req.HostCallbackID)
	if err != nil {
		if status >= 400 {
			return nil, fmt.Errorf("refresh rejected (HTTP %d)", status)
		}
		return nil, fmt.Errorf("refresh: %w", err)
	}
	_ = raw2
	var tok tokenData
	if err := json.Unmarshal(data, &tok); err != nil || tok.AccessToken == "" {
		return nil, fmt.Errorf("refresh_failed: no accessToken in response — the refresh token may be expired; re-login required")
	}
	sa.Auth.AccessToken = tok.AccessToken
	if tok.RefreshToken != "" {
		sa.Auth.RefreshToken = tok.RefreshToken
	}
	if tok.Domain != "" {
		sa.Auth.Domain = tok.Domain
	}
	sa.Auth.ExpiresAt = expiryFromExpiresIn(tok.ExpiresIn, sa.Auth.ExpiresAt)
	// No explicit host.auth.save here: the host's auth Manager persists the
	// refreshed credential itself after Refresh returns (conductor.go
	// refreshAuth → m.Update → persist). Writing from the plugin too would
	// double-write the file.
	response, err := okEnvelope(pluginapi.AuthRefreshResponse{Auth: toAuthDataForRefresh(sa, req.Metadata)})
	if err != nil {
		return nil, err
	}
	currentModelRuntime().markAuthNotStarted(req.AuthID)
	return response, nil
}

func buildLoginStoredAuth(tok tokenData, acct accountData) (*storedAuth, error) {
	if strings.TrimSpace(tok.AccessToken) == "" {
		return nil, fmt.Errorf("token response missing accessToken")
	}
	if strings.TrimSpace(acct.UID) == "" {
		return nil, fmt.Errorf("account lookup missing uid")
	}
	return &storedAuth{
		Auth: storedTokens{
			AccessToken:  tok.AccessToken,
			RefreshToken: tok.RefreshToken,
			ExpiresAt:    expiryFromExpiresIn(tok.ExpiresIn, 0),
			Domain:       tok.Domain,
		},
		Account: storedAccount(acct),
	}, nil
}

func expiryFromExpiresIn(expiresIn, oldExpiry int64) int64 {
	if expiresIn <= 0 {
		return oldExpiry
	}
	return time.Now().Add(time.Duration(expiresIn) * time.Second).Unix()
}

// preserveExpiry reuses the previous token's expiresAt when the refresh
// response omits expiresIn (some CodeBuddy deployments return only the token
// pair). Zero would tell the host the credential is permanently expired and
// trigger a refresh storm on every request.
func preserveExpiry(newExpiry, oldExpiry int64) int64 {
	if newExpiry > 0 {
		return newExpiry
	}
	return oldExpiry
}

// toAuthDataForRefresh returns AuthData with FileName left EMPTY so the CPA
// host backfills the original auth.FileName (auth_provider.go:371).
//
// CPA uses FileName (relative to auth dir) as auth ID. If we set it to
// "workbuddy-<uid>.json" while the original file was "workbuddy.json"
// (legacy single-account name), the host treats it as a rename, writes a
// NEW file, and the old one stays → duplicate auth records.
//
// Returning empty FileName = "keep what you had" → no rename, no dup.
//
// carrier is the host-side Metadata of the record being refreshed: it holds the
// user's own settings (weight, priority, proxy_url, prefix, request_retry, …)
// which the host's plugin-token-storage Save would otherwise overwrite with our
// small Metadata map, dropping them from the auth file on every refresh.
func toAuthDataForRefresh(sa *storedAuth, carrier map[string]any) pluginapi.AuthData {
	ad := toAuthDataOpts(sa, nil, false, carrier)
	ad.FileName = "" // let host backfill original
	ad.ID = ""       // let host compute from path (prevents ID mismatch dupes)
	return ad
}
