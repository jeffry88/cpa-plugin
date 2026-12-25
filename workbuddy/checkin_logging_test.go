package main

import (
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

// The reported symptom is "some accounts check in automatically, others don't,
// and a manual check-in works". A silent skip looks identical to "the scheduler
// never ran for this account", so every branch must leave a log line carrying
// the account label. These tests pin the label shape, which is what makes a log
// line traceable back to one credential.
func TestCheckinAccountLabelIsTraceable(t *testing.T) {
	cases := []struct {
		name string
		file pluginapi.HostAuthFileEntry
		auth *storedAuth
		want string
	}{
		{
			name: "nickname plus short uid",
			file: pluginapi.HostAuthFileEntry{AuthIndex: "idx", Label: "file-label", ID: "file-id"},
			auth: &storedAuth{},
			want: "file-label/file-id",
		},
		{
			name: "empty everything falls back to nothing",
			file: pluginapi.HostAuthFileEntry{},
			auth: nil,
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.auth != nil {
				tc.auth.Account.Nickname = ""
				tc.auth.Account.UID = ""
			}
			got := checkinAccountLabel(tc.file, tc.auth)
			if tc.want == "" {
				if got != "" {
					t.Fatalf("label = %q, want empty", got)
				}
				return
			}
			if !strings.Contains(got, "/") {
				t.Fatalf("label %q is not traceable (needs name/uid)", got)
			}
		})
	}
}

// A nickname shared by two accounts must still produce distinct labels, or the
// log cannot say which credential skipped its check-in.
func TestCheckinAccountLabelDistinguishesSameNickname(t *testing.T) {
	a := &storedAuth{}
	a.Account.Nickname = "Hex"
	a.Account.UID = "01a1111111111111111111111111aaaa"
	b := &storedAuth{}
	b.Account.Nickname = "Hex"
	b.Account.UID = "01a2222222222222222222222222bbbb"

	l1 := checkinAccountLabel(pluginapi.HostAuthFileEntry{ID: "x"}, a)
	l2 := checkinAccountLabel(pluginapi.HostAuthFileEntry{ID: "x"}, b)
	if l1 == l2 {
		t.Fatalf("labels collide: %q", l1)
	}
	if !strings.HasPrefix(l1, "Hex/") || !strings.HasPrefix(l2, "Hex/") {
		t.Fatalf("labels lost the nickname: %q %q", l1, l2)
	}
}

func TestCheckinAccountLabelDoesNotLeakFilenameUID(t *testing.T) {
	for _, tc := range []struct {
		name  string
		f     pluginapi.HostAuthFileEntry
		auth  *storedAuth
		stems []string
	}{
		{"name only", pluginapi.HostAuthFileEntry{Name: "workbuddy-123456789012.json"}, nil, []string{"123456789012"}},
		{"label is filename", pluginapi.HostAuthFileEntry{Label: "workbuddy-123456789012.json"}, nil, []string{"123456789012"}},
		{"label conflict suffix filename", pluginapi.HostAuthFileEntry{Label: "workbuddy-123456789012-2.json"}, nil, []string{"123456789012", "123456789012-2"}},
		{"name conflict suffix filename", pluginapi.HostAuthFileEntry{Name: "workbuddy-123456789012-2.json"}, nil, []string{"123456789012", "123456789012-2"}},
		{"name underscore hyphen stem", pluginapi.HostAuthFileEntry{Name: "workbuddy-ab_cd12.json"}, nil, []string{"ab_cd12"}},
		{"uppercase label filename", pluginapi.HostAuthFileEntry{Label: "WORKBUDDY-123456789012-2.JSON"}, nil, []string{"123456789012", "123456789012-2"}},
		{"label short underscore conflict suffix", pluginapi.HostAuthFileEntry{Label: "workbuddy-ab_cd12-2.json"}, nil, []string{"ab_cd12", "ab_cd12-2"}},
		{"name stem plus matching short ID", pluginapi.HostAuthFileEntry{Name: "workbuddy-ab_cd12.json", ID: "ab_cd12"}, nil, []string{"ab_cd12"}},
		{"uppercase short underscore label", pluginapi.HostAuthFileEntry{Label: "WORKBUDDY-AB_CD12-2.JSON"}, nil, []string{"ab_cd12", "AB_CD12", "ab_cd12-2", "AB_CD12-2"}},
		{"nickname is credential filename", pluginapi.HostAuthFileEntry{}, &storedAuth{Account: storedAccount{Nickname: "workbuddy-ab_cd12.json", UID: "01a1111111111111111111111111aaaa"}}, []string{"ab_cd12"}},
	} {
		got := checkinAccountLabel(tc.f, tc.auth)
		for _, s := range tc.stems {
			if strings.Contains(got, s) {
				t.Fatalf("%s: label %q leaked %q", tc.name, got, s)
			}
		}
		lower := strings.ToLower(got)
		if strings.Contains(lower, ".json") || strings.Contains(lower, "workbuddy-") {
			t.Fatalf("%s: label %q leaked filename wrapper", tc.name, got)
		}
		if got == "" {
			t.Fatalf("%s: label must still be non-empty and traceable", tc.name)
		}
	}
}
