package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

func TestCLIProfilePreservesCurrentOAuthStateRequest(t *testing.T) {
	req, err := buildAuthStateRequest(oauthProfileForSettings(oauthClientSettings{mode: oauthClientModeCLI}))
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != http.MethodPost || req.URL.String() != endpointAuthState {
		t.Fatalf("CLI state request = %s %s", req.Method, req.URL)
	}
	if got := req.Header.Get("User-Agent"); got != clientUA {
		t.Fatalf("CLI User-Agent = %q, want %q", got, clientUA)
	}
	if got := req.Header.Get("Origin"); got != originReferer {
		t.Fatalf("CLI Origin = %q, want %q", got, originReferer)
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "{}" {
		t.Fatalf("CLI state body = %q, want {}", body)
	}
}

func TestWorkBuddyProfileBuildsDesktopStateRequest(t *testing.T) {
	req, err := buildAuthStateRequest(oauthProfileForSettings(oauthClientSettings{mode: oauthClientModeWorkBuddy}))
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != http.MethodPost || req.URL.String() != upstreamBaseCN+"/v2/plugin/auth/state?platform=workbuddy" {
		t.Fatalf("desktop state request = %s %s", req.Method, req.URL)
	}
	for key, want := range map[string]string{
		"User-Agent":           desktopUserAgent(defaultDesktopVersionCN),
		"Origin":               "https://www.workbuddy.cn",
		"Referer":              "https://www.workbuddy.cn/",
		"X-No-Authorization":   "true",
		"X-No-User-Id":         "true",
		"X-No-Enterprise-Id":   "true",
		"X-No-Department-Info": "true",
	} {
		if got := req.Header.Get(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "{}" {
		t.Fatalf("desktop state body = %q, want {}", body)
	}
}

func TestWorkBuddyAIProfileBuildsInternationalStateRequest(t *testing.T) {
	req, err := buildAuthStateRequest(oauthProfileForSettings(oauthClientSettings{mode: oauthClientModeWorkBuddyAI}))
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != http.MethodPost || req.URL.String() != upstreamBaseGlobal+pluginAuthStatePath+"?platform=workbuddy-ai" {
		t.Fatalf("international state request = %s %s", req.Method, req.URL)
	}
	for key, want := range map[string]string{
		"User-Agent":           desktopUserAgent(defaultDesktopVersionAI),
		"Origin":               "https://www.workbuddy.ai",
		"Referer":              "https://www.workbuddy.ai/",
		"X-No-Authorization":   "true",
		"X-No-User-Id":         "true",
		"X-No-Enterprise-Id":   "true",
		"X-No-Department-Info": "true",
	} {
		if got := req.Header.Get(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
}

// TestAuthEndpointsFollowProfileGateway pins the rule that token polling and
// the account lookup stay on the gateway that issued the state.
func TestAuthEndpointsFollowProfileGateway(t *testing.T) {
	cases := []struct {
		mode  string
		base  string
		state string
	}{
		{oauthClientModeCLI, upstreamBaseCN, upstreamBaseCN + pluginAuthStatePath + "?platform=CLI"},
		{oauthClientModeWorkBuddy, upstreamBaseCN, upstreamBaseCN + pluginAuthStatePath + "?platform=workbuddy"},
		{oauthClientModeWorkBuddyAI, upstreamBaseGlobal, upstreamBaseGlobal + pluginAuthStatePath + "?platform=workbuddy-ai"},
	}
	for _, tc := range cases {
		profile := oauthProfileForSettings(oauthClientSettings{mode: tc.mode})
		if profile.stateURL != tc.state {
			t.Errorf("%s stateURL = %q, want %q", tc.mode, profile.stateURL, tc.state)
		}
		tokenReq, err := buildAuthTokenRequest(profile, "s1")
		if err != nil {
			t.Fatal(err)
		}
		if want := tc.base + pluginAuthTokenPath + "s1"; tokenReq.URL.String() != want {
			t.Errorf("%s token URL = %q, want %q", tc.mode, tokenReq.URL, want)
		}
		accountReq, err := buildLoginAccountRequest(profile, "s1", "tok")
		if err != nil {
			t.Fatal(err)
		}
		if want := tc.base + pluginLoginAccountPath + "s1"; accountReq.URL.String() != want {
			t.Errorf("%s account URL = %q, want %q", tc.mode, accountReq.URL, want)
		}
		if got := accountReq.Header.Get("Authorization"); got != "Bearer tok" {
			t.Errorf("%s account authorization = %q", tc.mode, got)
		}
	}
}

func TestDecorateDesktopAuthURLPreservesBrowserQuery(t *testing.T) {
	got, err := decorateDesktopAuthURL("https://example.test/login?state=s", "0123456789abcdef0123456789abcdef", "5.13.2")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("state") != "s" || u.Query().Get("version") != "5.13.2" || u.Query().Get("loginSessionId") != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("query = %v", u.Query())
	}
}

// TestDecorateDesktopAuthURLOmitsEmptySessionID covers the international
// desktop, whose login page has no loginSessionId parameter.
func TestDecorateDesktopAuthURLOmitsEmptySessionID(t *testing.T) {
	got, err := decorateDesktopAuthURL("https://www.workbuddy.ai/login?state=s", "", "5.13.4")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("state") != "s" || u.Query().Get("version") != "5.13.4" {
		t.Fatalf("query = %v", u.Query())
	}
	if u.Query().Has("loginSessionId") {
		t.Fatalf("loginSessionId must be absent, query = %v", u.Query())
	}
}

func TestDesktopLoginKeepsStartProfileAndSessionAcrossReconfigure(t *testing.T) {
	oldFeatures := featureRuntime.Load()
	desktop, err := parseFeatureRuntime([]byte("oauth_client_mode: workbuddy\n"))
	if err != nil {
		t.Fatal(err)
	}
	featureRuntime.Store(desktop)
	t.Cleanup(func() { featureRuntime.Store(oldFeatures) })

	oldProxy := currentProxyState()
	proxyState.Store(&proxyRoutingState{mode: proxyModeInherit})
	t.Cleanup(func() { proxyState.Store(oldProxy) })

	oldClient := sharedHTTPClient()
	var requests []*http.Request
	sharedClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests = append(requests, req.Clone(req.Context()))
		switch req.URL.Path {
		case "/v2/plugin/auth/state":
			resp := testHTTPResponse(req, `{"code":0,"data":{"state":"desktop-login-snapshot","authUrl":"https://example.test/login?state=original"}}`)
			resp.Header.Set("Set-Cookie", "oauth-session=desktop; Path=/")
			return resp, nil
		case "/v2/plugin/auth/token":
			return testHTTPResponse(req, `{"code":0,"data":{"accessToken":"access","refreshToken":"refresh","expiresIn":3600}}`), nil
		case "/v2/plugin/login/account":
			return testHTTPResponse(req, `{"code":0,"data":{"uid":"desktop-user"}}`), nil
		default:
			return nil, &url.Error{Op: "unexpected", URL: req.URL.String(), Err: io.EOF}
		}
	})}
	t.Cleanup(func() { sharedClient = oldClient })

	startRaw, err := handleStartLogin(nil)
	if err != nil {
		t.Fatal(err)
	}
	var startEnvelope envelope
	if err := json.Unmarshal(startRaw, &startEnvelope); err != nil {
		t.Fatal(err)
	}
	var start pluginapi.AuthLoginStartResponse
	if err := json.Unmarshal(startEnvelope.Result, &start); err != nil {
		t.Fatal(err)
	}
	browserURL, err := url.Parse(start.URL)
	if err != nil {
		t.Fatal(err)
	}
	loginSessionID := browserURL.Query().Get("loginSessionId")
	if browserURL.Query().Get("state") != "original" || browserURL.Query().Get("version") != defaultDesktopVersionCN || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(loginSessionID) {
		t.Fatalf("desktop browser URL = %q", start.URL)
	}
	loginState, ok := loginStates.Load("desktop-login-snapshot")
	if !ok {
		t.Fatal("login context was not stored")
	}
	lc := loginState.(*loginCtx)
	if lc.profile.mode != oauthClientModeWorkBuddy || lc.loginSessionID != loginSessionID {
		t.Fatalf("login context = %#v", lc)
	}
	t.Cleanup(func() { loginStates.Delete("desktop-login-snapshot") })

	cli, err := parseFeatureRuntime([]byte("oauth_client_mode: cli\n"))
	if err != nil {
		t.Fatal(err)
	}
	featureRuntime.Store(cli)
	stubLoginPollHostAuth(t, nil, nil, nil)
	if _, err := handlePollLogin(mustJSON(map[string]any{"state": "desktop-login-snapshot"})); err != nil {
		t.Fatal(err)
	}

	if len(requests) != 3 {
		t.Fatalf("OAuth requests = %d, want 3", len(requests))
	}
	for _, req := range requests {
		if got := req.Header.Get("User-Agent"); got != desktopUserAgent(defaultDesktopVersionCN) {
			t.Errorf("%s User-Agent = %q", req.URL.Path, got)
		}
		if got := req.Header.Get("Origin"); got != "https://www.workbuddy.cn" {
			t.Errorf("%s Origin = %q", req.URL.Path, got)
		}
		if got := req.Header.Get("Referer"); got != "https://www.workbuddy.cn/" {
			t.Errorf("%s Referer = %q", req.URL.Path, got)
		}
	}
	for _, req := range requests[1:] {
		if got := req.Header.Get("Cookie"); got != "oauth-session=desktop" {
			t.Errorf("%s Cookie = %q, want oauth-session=desktop", req.URL.Path, got)
		}
	}
	for _, req := range requests[:2] {
		for _, key := range []string{"X-No-Authorization", "X-No-User-Id", "X-No-Enterprise-Id", "X-No-Department-Info"} {
			if got := req.Header.Get(key); got != "true" {
				t.Errorf("%s %s = %q, want true", req.URL.Path, key, got)
			}
		}
	}
	account := requests[2]
	if got := account.Header.Get("Authorization"); got != "Bearer access" {
		t.Errorf("account authorization = %q", got)
	}
	if got := account.Header.Get("X-No-Authorization"); got != "" {
		t.Errorf("account X-No-Authorization = %q, want empty with bearer token", got)
	}
	for _, key := range []string{"X-No-User-Id", "X-No-Enterprise-Id", "X-No-Department-Info"} {
		if got := account.Header.Get(key); got != "true" {
			t.Errorf("account %s = %q, want true", key, got)
		}
	}
}

func TestRefreshCallUsesDesktopProfile(t *testing.T) {
	oldFeatures := featureRuntime.Load()
	desktop, err := parseFeatureRuntime([]byte("oauth_client_mode: workbuddy\n"))
	if err != nil {
		t.Fatal(err)
	}
	featureRuntime.Store(desktop)
	t.Cleanup(func() { featureRuntime.Store(oldFeatures) })

	oldProxy := currentProxyState()
	var got *http.Request
	proxyState.Store(&proxyRoutingState{mode: proxyModeExplicit, client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		got = req.Clone(req.Context())
		return testHTTPResponse(req, `{"code":0,"data":{"accessToken":"new-access"}}`), nil
	})}})
	t.Cleanup(func() { proxyState.Store(oldProxy) })

	sa := &storedAuth{
		Auth:    storedTokens{RefreshToken: "refresh-secret"},
		Account: storedAccount{UID: "user-1", EnterpriseID: "enterprise-1"},
	}
	if _, _, _, err := refreshCall(sa); err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("refresh sent no request")
	}
	if got.Method != http.MethodPost || got.URL.String() != endpointTokenRefreshFor(sa) {
		t.Fatalf("refresh request = %s %s", got.Method, got.URL)
	}
	for key, want := range map[string]string{
		"User-Agent":            desktopUserAgent(defaultDesktopVersionCN),
		"Origin":                "https://www.workbuddy.cn",
		"Referer":               "https://www.workbuddy.cn/",
		"X-No-Authorization":    "true",
		"X-No-User-Id":          "true",
		"X-Enterprise-Id":       "enterprise-1",
		"X-Refresh-Token":       "refresh-secret",
		"X-Auth-Refresh-Source": "plugin",
	} {
		if gotValue := got.Header.Get(key); gotValue != want {
			t.Errorf("refresh %s = %q, want %q", key, gotValue, want)
		}
	}
	if gotValue := got.Header.Get("X-No-Enterprise-Id"); gotValue != "" {
		t.Errorf("refresh X-No-Enterprise-Id = %q with enterprise", gotValue)
	}
}

func TestDesktopVersionOverrideAcrossProfilesAndLoginURL(t *testing.T) {
	oldFeatures := featureRuntime.Load()
	t.Cleanup(func() { featureRuntime.Store(oldFeatures) })

	// Empty oauth_client_version falls back to per-channel defaults.
	emptyCfg, err := parseFeatureRuntime([]byte("oauth_client_version: \"\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	featureRuntime.Store(emptyCfg)
	if got := oauthProfileForSettings(oauthClientSettings{mode: oauthClientModeWorkBuddy}).userAgent; got != "WorkBuddy/5.13.2 WorkBuddy/5.13.2 CLI/2.115.0" {
		t.Fatalf("workbuddy fallback UA = %q", got)
	}
	if got := oauthProfileForSettings(oauthClientSettings{mode: oauthClientModeWorkBuddyAI}).userAgent; got != "WorkBuddy/5.13.4 WorkBuddy/5.13.4 CLI/2.115.0" {
		t.Fatalf("workbuddy-ai fallback UA = %q", got)
	}

	// Config override applies uniformly to both desktop modes, never to cli.
	overrideCfg, err := parseFeatureRuntime([]byte("oauth_client_mode: workbuddy\noauth_client_version: \"5.13.2.46730741\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	featureRuntime.Store(overrideCfg)
	const wantUA = "WorkBuddy/5.13.2.46730741 WorkBuddy/5.13.2.46730741 CLI/2.115.0"
	for _, mode := range []string{oauthClientModeWorkBuddy, oauthClientModeWorkBuddyAI} {
		p := oauthProfileForSettings(oauthClientSettings{mode: mode, version: overrideCfg.oauthClientVersion})
		if p.userAgent != wantUA || p.desktopVersion != "5.13.2.46730741" {
			t.Fatalf("%s profile version/UA = %q / %q, want %q", mode, p.desktopVersion, p.userAgent, wantUA)
		}
		if got := desktopVersionForSettings(oauthClientSettings{mode: mode, version: "5.13.2.46730741"}); got != "5.13.2.46730741" {
			t.Fatalf("desktopVersionForSettings(%s) = %q", mode, got)
		}
	}
	if got := oauthProfileForSettings(oauthClientSettings{mode: oauthClientModeCLI, version: "5.13.2.46730741"}).userAgent; got != clientUA {
		t.Fatalf("cli UA must stay %q, got %q", clientUA, got)
	}

	// handleStartLogin must put the exact profile version into the browser URL.
	oldProxy := currentProxyState()
	proxyState.Store(&proxyRoutingState{mode: proxyModeInherit})
	t.Cleanup(func() { proxyState.Store(oldProxy) })
	oldClient := sharedHTTPClient()
	sharedClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/v2/plugin/auth/state" {
			return testHTTPResponse(req, `{"code":0,"data":{"state":"ver-override-state","authUrl":"https://www.workbuddy.cn/login?state=ver-override-state"}}`), nil
		}
		return nil, &url.Error{Op: "unexpected", URL: req.URL.String(), Err: io.EOF}
	})}
	t.Cleanup(func() { sharedClient = oldClient })
	t.Cleanup(func() { loginStates.Delete("ver-override-state") })
	raw, err := handleStartLogin(nil)
	if err != nil {
		t.Fatal(err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	var start pluginapi.AuthLoginStartResponse
	if err := json.Unmarshal(env.Result, &start); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(start.URL)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("version") != "5.13.2.46730741" {
		t.Fatalf("browser URL version = %q, want 5.13.2.46730741 (url=%q)", u.Query().Get("version"), start.URL)
	}
}
