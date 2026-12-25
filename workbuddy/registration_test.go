package main

import (
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v7/sdk/pluginapi"
)

func TestRegistrationConfigFieldsMatchImplementedConfig(t *testing.T) {
	fields := wbRegistration().Metadata.ConfigFields
	managementKeyCount := 0
	proxyURLCount := 0
	proxyDescription := ""
	for _, field := range fields {
		switch field.Name {
		case "management_key":
			managementKeyCount++
		case "proxy-url":
			proxyURLCount++
			if field.Type != pluginapi.ConfigFieldTypeString {
				t.Fatalf("proxy-url type = %q, want string", field.Type)
			}
			proxyDescription = strings.ToLower(field.Description)
		case "proxy_url":
			t.Fatal("proxy_url alias must not be registered")
		case "scheduler_mode":
			desc := strings.ToLower(field.Description)
			for _, banned := range []string{"highest remaining", "最高剩余", "剩余额度最高", "剩余最高", "按剩余额度排序", "最高积分"} {
				if strings.Contains(desc, banned) {
					t.Fatalf("scheduler_mode description advertises unimplemented highest-credit ranking (%q)", banned)
				}
			}
			if !strings.Contains(field.Description, "面板选中") {
				t.Fatal("scheduler_mode description must document panel-selected routing")
			}
			if !strings.Contains(field.Description, "lifecycle_auto=false") || !strings.Contains(field.Description, "耗尽") {
				t.Fatal("scheduler_mode description must keep the off + lifecycle_auto=false warning")
			}
		}
	}
	if managementKeyCount != 1 {
		t.Fatalf("management_key config field count = %d", managementKeyCount)
	}
	if proxyURLCount != 1 {
		t.Fatalf("proxy-url config field count = %d", proxyURLCount)
	}
	for _, required := range []string{"http", "https", "socks5", "socks5h", "inherit", "fail closed", "request-log", "绕过"} {
		if !strings.Contains(proxyDescription, required) {
			t.Errorf("proxy-url description missing %q: %q", required, proxyDescription)
		}
	}
}

func TestRegistrationDescriptionsMatchEnterpriseAndManagementSemantics(t *testing.T) {
	got := make(map[string]string)
	for _, field := range wbRegistration().Metadata.ConfigFields {
		got[field.Name] = field.Description
	}
	for _, sub := range []string{"未设置", "enterpriseId", "显式 true", "Global", "显式 false", "404", "其他错误"} {
		if !strings.Contains(got["enterprise_credits"], sub) {
			t.Errorf("enterprise_credits description missing %q: %s", sub, got["enterprise_credits"])
		}
	}
	for _, sub := range []string{"GET", "静态面板资源"} {
		if !strings.Contains(got["management_key"], sub) {
			t.Errorf("management_key description missing %q: %s", sub, got["management_key"])
		}
	}
	for _, key := range []string{"checkin_auto", "lifecycle_auto"} {
		if !strings.Contains(got[key], "企业账号") || !strings.Contains(got[key], "跳过") {
			t.Errorf("%s description missing enterprise skip note: %s", key, got[key])
		}
	}
	if !strings.Contains(got["usage_report_url"], "CPAMP_USAGE_IMPORT_URL") {
		t.Errorf("usage_report_url description missing CPAMP_USAGE_IMPORT_URL: %s", got["usage_report_url"])
	}
}

func TestRegistrationExposesForkFusionConfig(t *testing.T) {
	got := make(map[string]pluginapi.ConfigField)
	for _, field := range wbRegistration().Metadata.ConfigFields {
		got[field.Name] = field
	}
	for name, wantType := range map[string]pluginapi.ConfigFieldType{
		"desensitize":          pluginapi.ConfigFieldTypeBoolean,
		"desensitize_terms":    pluginapi.ConfigFieldTypeArray,
		"enterprise_credits":   pluginapi.ConfigFieldTypeBoolean,
		"oauth_client_version": pluginapi.ConfigFieldTypeString,
	} {
		field, ok := got[name]
		if !ok {
			t.Fatalf("missing %s config field", name)
		}
		if field.Type != wantType {
			t.Fatalf("%s type = %q, want %q", name, field.Type, wantType)
		}
	}
	mode, ok := got["oauth_client_mode"]
	if !ok {
		t.Fatal("missing oauth_client_mode config field")
	}
	if mode.Type != pluginapi.ConfigFieldTypeEnum || !sameStrings(mode.EnumValues, []string{"cli", "workbuddy", "workbuddy-ai"}) {
		t.Fatalf("oauth_client_mode = %#v", mode)
	}
}

func TestRegistrationDocumentsConfiguredModelsContract(t *testing.T) {
	count := 0
	var models pluginapi.ConfigField
	for _, field := range wbRegistration().Metadata.ConfigFields {
		if field.Name == "models" {
			count++
			models = field
		}
	}
	if count != 1 {
		t.Fatalf("models config field count = %d, want 1", count)
	}
	if models.Type != pluginapi.ConfigFieldTypeArray {
		t.Fatalf("models config field type = %q, want array", models.Type)
	}
	description := strings.ToLower(models.Description)
	// The pinned list is served without any network call or cache access. The
	// wording no longer promises a models.dev metadata fetch, because that
	// source was removed.
	for _, required := range []string{"strings only", "single-line", "non-empty", "complete", "no network request", "no cache access", "missing", "null", "[]"} {
		if !strings.Contains(description, required) {
			t.Errorf("models description missing %q: %q", required, models.Description)
		}
	}
}
