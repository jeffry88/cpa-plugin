package main

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

func TestKeepaliveScheduleSixSlots(t *testing.T) {
	want := []int{2, 6, 10, 14, 18, 22}
	if len(keepaliveHours) != len(want) {
		t.Fatalf("keepaliveHours = %v, want %v", keepaliveHours, want)
	}
	for i, h := range want {
		if keepaliveHours[i] != h {
			t.Fatalf("keepaliveHours = %v, want %v", keepaliveHours, want)
		}
	}

	inSet := map[int]bool{}
	for _, h := range want {
		inSet[h] = true
		at := time.Date(2026, 8, 18, h, 15, 0, 0, time.Local)
		if !scheduledInCurrentHour(at, keepaliveHours) {
			t.Fatalf("hour %d should be a keepalive hour", h)
		}
		_, _, _, _, runKeepalive := scheduledActionsFor(at)
		if !runKeepalive {
			t.Fatalf("scheduledActionsFor(%02d:15) must run keepalive", h)
		}
	}
	for h := 0; h < 24; h++ {
		if inSet[h] {
			continue
		}
		at := time.Date(2026, 8, 18, h, 30, 0, 0, time.Local)
		if scheduledInCurrentHour(at, keepaliveHours) {
			t.Fatalf("hour %d must not be a keepalive hour", h)
		}
	}
}

func TestNextCheckinTimeAndNextKeepaliveWithSixSlots(t *testing.T) {
	cases := []struct {
		now  time.Time
		want time.Time
	}{
		{time.Date(2026, 8, 18, 5, 30, 0, 0, time.Local), time.Date(2026, 8, 18, 6, 0, 0, 0, time.Local)},
		{time.Date(2026, 8, 18, 11, 0, 0, 0, time.Local), time.Date(2026, 8, 18, 14, 0, 0, 0, time.Local)},
		{time.Date(2026, 8, 18, 15, 30, 0, 0, time.Local), time.Date(2026, 8, 18, 18, 0, 0, 0, time.Local)},
	}
	for _, tc := range cases {
		if got := nextCheckinTime(tc.now); !got.Equal(tc.want) {
			t.Fatalf("nextCheckinTime(%v) = %v, want %v", tc.now, got, tc.want)
		}
	}
	if got := nextKeepaliveTime(time.Date(2026, 8, 18, 23, 10, 0, 0, time.Local)); !got.Equal(time.Date(2026, 8, 19, 2, 0, 0, 0, time.Local)) {
		t.Fatalf("nextKeepaliveTime(23:10) = %v, want next day 02:00", got)
	}
}

func TestShouldCatchUpKeepalive(t *testing.T) {
	if afterFirstKeepaliveHour(time.Date(2026, 8, 18, 1, 59, 0, 0, time.Local)) {
		t.Fatal("01:59 must be before first keepalive slot")
	}
	if !afterFirstKeepaliveHour(time.Date(2026, 8, 18, 2, 0, 0, 0, time.Local)) {
		t.Fatal("02:00 must be after first keepalive slot")
	}

	cases := []struct {
		name    string
		now     time.Time
		enabled bool
		last    string
		want    bool
	}{
		{"disabled", time.Date(2026, 8, 18, 13, 20, 0, 0, time.Local), false, "", false},
		{"before first slot", time.Date(2026, 8, 18, 1, 30, 0, 0, time.Local), true, "", false},
		{"after first slot, not run", time.Date(2026, 8, 18, 13, 20, 0, 0, time.Local), true, "", true},
		{"current hour window already run", time.Date(2026, 8, 18, 13, 20, 0, 0, time.Local), true, "2026-08-18-13", false},
		{"earlier slot ran today, current window not yet", time.Date(2026, 8, 18, 13, 20, 0, 0, time.Local), true, "2026-08-18-10", true},
	}
	for _, tc := range cases {
		if got := shouldCatchUpKeepalive(tc.now, tc.enabled, tc.last); got != tc.want {
			t.Errorf("%s: shouldCatchUpKeepalive = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// stubKeepaliveRun wires all keepalive I/O seams to in-memory fakes and restores
// every global (including slot state, enabled toggle and last summary) on cleanup.
func stubKeepaliveRun(t *testing.T, enabled bool, files []pluginapi.HostAuthFileEntry) (*int, *[]string) {
	t.Helper()
	var mu sync.Mutex
	calls := 0
	var logs []string

	keepaliveAutoMu.Lock()
	prevEnabled := keepaliveAuto
	keepaliveAuto = enabled
	keepaliveAutoMu.Unlock()

	lastKeepaliveSlotMu.Lock()
	prevSlot := lastAutoKeepaliveSlot
	lastAutoKeepaliveSlot = ""
	lastKeepaliveSlotMu.Unlock()

	lastKeepaliveMu.Lock()
	prevLast := lastKeepalive
	lastKeepalive = nil
	lastKeepaliveMu.Unlock()

	prevRefresh := keepaliveRefreshOne
	prevLog := keepaliveLogSink
	prevList := keepaliveHostAuthList
	prevGet := keepaliveHostAuthGet

	keepaliveHostAuthList = func() ([]pluginapi.HostAuthFileEntry, error) {
		return files, nil
	}
	keepaliveHostAuthGet = func(string) (*storedAuth, error) {
		return &storedAuth{Auth: storedTokens{RefreshToken: "rt"}}, nil
	}
	keepaliveRefreshOne = func(string, string, string) (string, error) {
		mu.Lock()
		calls++
		mu.Unlock()
		return "refreshed", nil
	}
	keepaliveLogSink = func(_, msg string) {
		mu.Lock()
		logs = append(logs, msg)
		mu.Unlock()
	}

	t.Cleanup(func() {
		keepaliveAutoMu.Lock()
		keepaliveAuto = prevEnabled
		keepaliveAutoMu.Unlock()
		lastKeepaliveSlotMu.Lock()
		lastAutoKeepaliveSlot = prevSlot
		lastKeepaliveSlotMu.Unlock()
		lastKeepaliveMu.Lock()
		lastKeepalive = prevLast
		lastKeepaliveMu.Unlock()
		keepaliveRefreshOne = prevRefresh
		keepaliveLogSink = prevLog
		keepaliveHostAuthList = prevList
		keepaliveHostAuthGet = prevGet
	})
	// calls is read under mu after synchronous keepalive runs have joined their goroutines.
	return &calls, &logs
}

func TestRunAutoTokenKeepaliveSameSlotOnce(t *testing.T) {
	files := []pluginapi.HostAuthFileEntry{{AuthIndex: "i1", ID: "id1"}}
	calls, _ := stubKeepaliveRun(t, true, files)
	slot := time.Date(2026, 8, 18, 10, 0, 5, 0, time.Local)

	if sum, started := runAutoTokenKeepalive(slot); sum == nil || !started {
		t.Fatal("first call for slot must run")
	}
	if sum, started := runAutoTokenKeepalive(slot.Add(30 * time.Second)); sum != nil || started {
		t.Fatal("second call in the same slot must return nil")
	}
	if *calls != 1 {
		t.Fatalf("per-account refresh ran %d times, want 1", *calls)
	}
}

func TestRunAutoTokenKeepaliveDifferentSlotsEachRun(t *testing.T) {
	files := []pluginapi.HostAuthFileEntry{{AuthIndex: "i1", ID: "id1"}}
	calls, _ := stubKeepaliveRun(t, true, files)

	if sum, started := runAutoTokenKeepalive(time.Date(2026, 8, 18, 10, 0, 5, 0, time.Local)); sum == nil || !started {
		t.Fatal("10:00 slot should run")
	}
	if sum, started := runAutoTokenKeepalive(time.Date(2026, 8, 18, 14, 0, 5, 0, time.Local)); sum == nil || !started {
		t.Fatal("14:00 slot should run")
	}
	if *calls != 2 {
		t.Fatalf("per-account refresh ran %d times across 2 slots, want 2", *calls)
	}
}

func TestRunAutoTokenKeepaliveReleasesSlotOnListError(t *testing.T) {
	files := []pluginapi.HostAuthFileEntry{{AuthIndex: "i1", ID: "id1"}}
	calls, _ := stubKeepaliveRun(t, true, files)
	const prevSlotValue = "2026-08-18-06"
	lastKeepaliveSlotMu.Lock()
	lastAutoKeepaliveSlot = prevSlotValue
	lastKeepaliveSlotMu.Unlock()

	slot := time.Date(2026, 8, 18, 10, 0, 5, 0, time.Local)
	slotKey := keepaliveSlotKey(slot)

	prevList := keepaliveHostAuthList
	t.Cleanup(func() { keepaliveHostAuthList = prevList })
	keepaliveHostAuthList = func() ([]pluginapi.HostAuthFileEntry, error) {
		return nil, fmt.Errorf("host unavailable")
	}

	sum, started := runAutoTokenKeepalive(slot)
	if started {
		t.Fatal("list failure must report started=false")
	}
	if sum == nil {
		t.Fatal("list failure must still return a non-nil summary")
	}
	hasErr := false
	for _, r := range sum.Results {
		if r.Status == "error" {
			hasErr = true
		}
	}
	if !hasErr {
		t.Fatalf("summary on list failure must contain an error row, got %+v", sum.Results)
	}
	lastKeepaliveSlotMu.Lock()
	gotSlot := lastAutoKeepaliveSlot
	lastKeepaliveSlotMu.Unlock()
	if gotSlot != prevSlotValue {
		t.Fatalf("list failure must restore previous slot %q, got %q (target slot %q)", prevSlotValue, gotSlot, slotKey)
	}

	// Restore the stub's successful list function and retry in the same slot.
	keepaliveHostAuthList = prevList
	if sum2, started2 := runAutoTokenKeepalive(slot); sum2 == nil || !started2 {
		t.Fatal("retry in the same slot after list error must run")
	}
	if *calls != 1 {
		t.Fatalf("retry ran per-account refresh %d times, want 1", *calls)
	}
}

func TestManualKeepaliveAuthGetErrorLogsRedactedRow(t *testing.T) {
	calls, logs := stubKeepaliveRun(t, true, nil)
	keepaliveHostAuthGet = func(string) (*storedAuth, error) {
		return nil, fmt.Errorf("upstream rejected refreshToken=abcdefgh12345678")
	}

	out := handleKeepaliveNowWithCallback(pluginapi.ManagementRequest{Body: []byte(`{"auth_index":"idx-manual-err"}`)}, "")
	errStr, ok := out["error"].(string)
	if !ok || errStr == "" {
		t.Fatalf("expected non-empty error string, got %#v", out["error"])
	}
	if strings.Contains(errStr, "abcdefgh12345678") {
		t.Fatalf("response error leaked token: %q", errStr)
	}
	if *calls != 0 {
		t.Fatalf("refresh must not run when pre-read fails, got %d calls", *calls)
	}

	found := false
	for _, l := range *logs {
		if strings.Contains(l, "manual") && strings.Contains(l, "status=error") {
			found = true
		}
		if strings.Contains(l, "abcdefgh12345678") {
			t.Fatalf("captured log leaked token: %q", l)
		}
	}
	if !found {
		t.Fatalf("expected a manual status=error log line, got %v", *logs)
	}
}

func TestKeepaliveDisabledBlocksAutoNotManual(t *testing.T) {
	files := []pluginapi.HostAuthFileEntry{{AuthIndex: "i1", ID: "id1"}}
	calls, _ := stubKeepaliveRun(t, false, files)

	if sum, started := runAutoTokenKeepalive(time.Date(2026, 8, 18, 10, 0, 5, 0, time.Local)); sum != nil || started {
		t.Fatal("auto keepalive must not run when token_keepalive is false")
	}
	lastKeepaliveSlotMu.Lock()
	slot := lastAutoKeepaliveSlot
	lastKeepaliveSlotMu.Unlock()
	if slot != "" {
		t.Fatalf("disabled auto run must not set lastAutoKeepaliveSlot, got %q", slot)
	}

	// Manual all-accounts via public handler ignores the toggle and the slot.
	out := handleKeepaliveNowWithCallback(pluginapi.ManagementRequest{Body: []byte(`{}`)}, "")
	if out["results"] == nil {
		t.Fatalf("manual run returned error: %v", out["error"])
	}
	if *calls != 1 {
		t.Fatalf("manual run executed refresh %d times, want 1", *calls)
	}
	lastKeepaliveSlotMu.Lock()
	slot = lastAutoKeepaliveSlot
	lastKeepaliveSlotMu.Unlock()
	if slot != "" {
		t.Fatalf("manual run must not set lastAutoKeepaliveSlot, got %q", slot)
	}
}

func TestKeepaliveCatchUpAndTickSameWindowOnce(t *testing.T) {
	files := []pluginapi.HostAuthFileEntry{{AuthIndex: "i1", ID: "id1"}}
	for _, order := range []string{"catchup-first", "tick-first"} {
		t.Run(order, func(t *testing.T) {
			calls, _ := stubKeepaliveRun(t, true, files)
			windowStart := time.Date(2026, 8, 18, 10, 0, 0, 0, time.Local)
			catchUpNow := windowStart.Add(5 * time.Second) // startup at 09:59:55 → catch-up at 10:00:05
			tickNow := windowStart.Add(2 * time.Second)    // timer tick observed at 10:00:02 after checkin
			runCatchUp := func() {
				lastKeepaliveSlotMu.Lock()
				lastSlot := lastAutoKeepaliveSlot
				lastKeepaliveSlotMu.Unlock()
				if shouldCatchUpKeepalive(catchUpNow, keepaliveEnabled(), lastSlot) {
					runAutoTokenKeepalive(catchUpNow)
				}
			}
			runTick := func() { runAutoTokenKeepalive(tickNow) }
			if order == "catchup-first" {
				runCatchUp()
				runTick()
			} else {
				runTick()
				runCatchUp()
			}
			if *calls != 1 {
				t.Fatalf("%s: window executed %d times, want 1", order, *calls)
			}
		})
	}
}

func TestKeepaliveStatusHasScheduleAndNextRun(t *testing.T) {
	keepaliveAutoMu.Lock()
	prev := keepaliveAuto
	keepaliveAuto = true
	keepaliveAutoMu.Unlock()
	t.Cleanup(func() {
		keepaliveAutoMu.Lock()
		keepaliveAuto = prev
		keepaliveAutoMu.Unlock()
	})

	st := handleKeepaliveStatus()
	if st["enabled"] != true {
		t.Fatalf("enabled = %v, want true", st["enabled"])
	}
	sched, ok := st["schedule"].([]int)
	if !ok || len(sched) != 6 || sched[0] != 2 || sched[5] != 22 {
		t.Fatalf("schedule = %#v, want 6-slot keepaliveHours", st["schedule"])
	}
	if _, ok := st["last_run"]; !ok {
		t.Fatal("status must keep last_run field")
	}
	nextRun, ok := st["next_run"].(string)
	if !ok || nextRun == "" {
		t.Fatalf("next_run = %#v, want non-empty string", st["next_run"])
	}
	parsed, err := time.ParseInLocation("2006-01-02 15:04", nextRun, time.Local)
	if err != nil {
		t.Fatalf("next_run %q is not 2006-01-02 15:04: %v", nextRun, err)
	}
	if !scheduledInCurrentHour(parsed, keepaliveHours) || parsed.Minute() != 0 {
		t.Fatalf("next_run %q is not an exact keepalive slot start", nextRun)
	}
	if !parsed.After(time.Now()) {
		t.Fatalf("next_run %q is not strictly in the future", nextRun)
	}
}

func TestNextKeepaliveTimeAndStatusDisabledCases(t *testing.T) {
	loc := time.Local
	if got := nextKeepaliveTime(time.Date(2026, 8, 18, 10, 1, 0, 0, loc)); !got.Equal(time.Date(2026, 8, 18, 14, 0, 0, 0, loc)) {
		t.Fatalf("10:01 next keepalive = %v, want 14:00", got)
	}
	if got := nextKeepaliveTime(time.Date(2026, 8, 18, 23, 0, 0, 0, loc)); !got.Equal(time.Date(2026, 8, 19, 2, 0, 0, 0, loc)) {
		t.Fatalf("23:00 next keepalive = %v, want next day 02:00", got)
	}
	if got := nextKeepaliveRunAt(time.Date(2026, 8, 18, 10, 1, 0, 0, loc), false); got != "" {
		t.Fatalf("disabled next_run = %q, want empty", got)
	}
	if got := nextKeepaliveRunAt(time.Date(2026, 8, 18, 10, 1, 0, 0, loc), true); got == "" {
		t.Fatal("expected non-empty next_run for enabled schedule")
	}
}

func TestKeepaliveStatusNextRunEmptyWhenDisabledOrNoSchedule(t *testing.T) {
	keepaliveAutoMu.Lock()
	prevEnabled := keepaliveAuto
	keepaliveAuto = false
	keepaliveAutoMu.Unlock()
	oldHours := keepaliveHours
	t.Cleanup(func() {
		keepaliveAutoMu.Lock()
		keepaliveAuto = prevEnabled
		keepaliveAutoMu.Unlock()
		keepaliveHours = oldHours
	})
	if got := handleKeepaliveStatus()["next_run"]; got != "" {
		t.Fatalf("disabled handleKeepaliveStatus next_run = %#v, want \"\"", got)
	}
	keepaliveAutoMu.Lock()
	keepaliveAuto = true
	keepaliveAutoMu.Unlock()
	keepaliveHours = nil
	if got := handleKeepaliveStatus()["next_run"]; got != "" {
		t.Fatalf("empty schedule handleKeepaliveStatus next_run = %#v, want \"\"", got)
	}
}

func TestKeepaliveSummaryLogAndRedact(t *testing.T) {
	line := keepaliveSummaryLogLine([]keepaliveRow{
		{Status: "refreshed"}, {Status: "refreshed"}, {Status: "failed"},
		{Status: "refresh-rejected"}, {Status: "session-dead"}, {Status: "skipped"}, {Status: "error"},
	})
	for _, part := range []string{"total=7", "refreshed=2", "failed=1", "skipped=1", "refresh-rejected=1", "session-dead=1", "error=1"} {
		if !strings.Contains(line, part) {
			t.Fatalf("summary line %q missing %q", line, part)
		}
	}
	detail := truncateRedacted("refresh rejected: access_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijkl", 200)
	if strings.Contains(detail, "eyJhbGciOiJIUzI1NiJ9") {
		t.Fatalf("detail leaked token: %q", detail)
	}
}

func TestKeepaliveLogRedactsUIDEmailAndTokens(t *testing.T) {
	longUID := "01a1111111111111111111111111aaaa"
	sa := &storedAuth{}
	sa.Account.Nickname = "alice@example.com"
	sa.Account.UID = longUID
	f := pluginapi.HostAuthFileEntry{AuthIndex: "idx", Name: "workbuddy-" + longUID + ".json"}

	label := checkinAccountLabel(f, sa)
	if strings.Contains(label, "@") || strings.Contains(label, ".json") || strings.Contains(label, longUID) {
		t.Fatalf("email nickname label leaked identity: %q", label)
	}
	label2 := checkinAccountLabel(f, &storedAuth{})
	if strings.Contains(label2, "@") || strings.Contains(label2, ".json") || strings.Contains(label2, longUID) {
		t.Fatalf("filename-only label leaked identity: %q", label2)
	}

	prevLog := keepaliveLogSink
	t.Cleanup(func() { keepaliveLogSink = prevLog })
	var lines []string
	keepaliveLogSink = func(_, msg string) { lines = append(lines, msg) }
	logKeepaliveRow("auto", label2, keepaliveRow{
		Status: "failed",
		Detail: "refreshToken=abcdefgh12345678 failed (upstream 400)",
	})
	for _, l := range lines {
		if strings.Contains(l, "abcdefgh12345678") || strings.Contains(l, ".json") || strings.Contains(l, "@") || strings.Contains(l, longUID) {
			t.Fatalf("log line leaked secret or identity: %q", l)
		}
	}
}

func TestSafeLogAccountName(t *testing.T) {
	for in, wantPrefix := range map[string]string{
		"workbuddy-01a1111111111111111111111111aaaa.json": "01***",
		"alice@example.com":        "al***",
		"normal-nick":              "normal-nick",
		"workbuddy-ab_cd12.json":   "ab***",
		"workbuddy-ab_cd12-2.json": "ab***",
		"workbuddy-abc.json":       "ab***",
	} {
		if got := safeLogAccountName(in); got != wantPrefix {
			t.Fatalf("safeLogAccountName(%q) = %q, want %q", in, got, wantPrefix)
		}
	}
}

func TestParseFreshStored(t *testing.T) {
	const (
		newAT = "fresh-access-token-999"
		newRT = "fresh-refresh-token-888"
	)
	physJSONRaw := []byte(fmt.Sprintf(`{"type":"workbuddy","disabled":false,"note":"old note","auth":{"accessToken":%q,"refreshToken":%q,"domain":"www.codebuddy.cn"},"account":{"uid":"u-fresh-1","nickname":"Nick"}}`, newAT, newRT))

	got, err := parseFreshStored(&hostAuthPhysical{AuthIndex: "idx-fresh", JSON: physJSONRaw})
	if err != nil {
		t.Fatalf("parseFreshStored valid phys: %v", err)
	}
	if got.Auth.AccessToken != newAT || got.Auth.RefreshToken != newRT {
		t.Fatalf("parseFreshStored tokens = %+v, want refreshed tokens", got.Auth)
	}

	for _, tc := range []struct {
		name string
		phys *hostAuthPhysical
	}{
		{"nil phys", nil},
		{"empty json", &hostAuthPhysical{}},
		{"invalid json", &hostAuthPhysical{JSON: []byte("{not-json")}},
		{"missing accessToken", &hostAuthPhysical{JSON: []byte(`{"auth":{"refreshToken":"x"}}`)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := parseFreshStored(tc.phys); err == nil || got != nil {
				t.Fatalf("parseFreshStored(%s) = (%v, %v), want nil + error", tc.name, got, err)
			}
		})
	}
}

func TestLifecycleAbortsWhenPhysicalRereadFails(t *testing.T) {
	oldSA := &storedAuth{
		Auth:    storedTokens{AccessToken: "old-at", RefreshToken: "old-rt", Domain: "www.codebuddy.cn"},
		Account: storedAccount{UID: "u-abort-1", Nickname: "Nick"},
	}
	cr := &creditsSummary{TotalRemain: 10, TotalUsed: 1, TotalSize: 11}
	ops := []struct {
		name string
		call func(authIndex, authID string) error
	}{
		{"disableAuth", func(idx, id string) error { return disableAuth(idx, id, oldSA, cr, "") }},
		{"reenableAuth", func(idx, id string) error { return reenableAuth(idx, id, oldSA, cr) }},
		{"deleteAuth", func(idx, id string) error { return deleteAuth(idx, id, oldSA) }},
		{"syncAuthNote", func(idx, id string) error { return syncAuthNote(idx, id, oldSA, cr, false) }},
	}
	getCases := []struct {
		name string
		fn   func(string) (*hostAuthPhysical, error)
	}{
		{"get physical error", func(string) (*hostAuthPhysical, error) { return nil, fmt.Errorf("host get physical failed") }},
		{"nil physical", func(string) (*hostAuthPhysical, error) { return nil, nil }},
		{"invalid json", func(string) (*hostAuthPhysical, error) { return &hostAuthPhysical{JSON: []byte("{bad-json")}, nil }},
	}
	for _, tc := range getCases {
		for _, op := range ops {
			t.Run(tc.name+"/"+op.name, func(t *testing.T) {
				prevGetPhys := lifecycleHostAuthGetPhysical
				prevPersist := lifecyclePersistMigrate
				persistCalls := 0
				lifecycleHostAuthGetPhysical = tc.fn
				lifecyclePersistMigrate = func(_, _, _ string, _ []byte) error {
					persistCalls++
					return nil
				}
				authID := fmt.Sprintf("auth-abort-%s-%d", op.name, time.Now().UnixNano())
				t.Cleanup(func() {
					lifecycleHostAuthGetPhysical = prevGetPhys
					lifecyclePersistMigrate = prevPersist
					lifecycleState.Delete(authID)
					accountCache.Delete(authID)
				})

				if err := op.call("idx-abort", authID); err == nil {
					t.Fatalf("%s must return error when %s", op.name, tc.name)
				}
				if persistCalls != 0 {
					t.Fatalf("lifecyclePersistMigrate called %d times on failed reread, want 0", persistCalls)
				}
			})
		}
	}
}

func TestRegistrationKeepaliveMetadataAndRepo(t *testing.T) {
	meta := wbRegistration().Metadata
	if meta.GitHubRepository != "https://github.com/jeffry88/cpa-plugin" {
		t.Fatalf("GitHubRepository = %q", meta.GitHubRepository)
	}
	for _, f := range meta.ConfigFields {
		if f.Name == "token_keepalive" {
			if !strings.Contains(f.Description, "02/06/10/14/18/22") {
				t.Fatalf("token_keepalive description = %q", f.Description)
			}
			return
		}
	}
	t.Fatal("token_keepalive config field missing")
}
