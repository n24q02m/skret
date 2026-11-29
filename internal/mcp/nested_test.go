package mcp

import (
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/n24q02m/skret/internal/config"
	"github.com/n24q02m/skret/internal/provider"
	skaws "github.com/n24q02m/skret/internal/provider/aws"
	"github.com/n24q02m/skret/internal/provider/azure"
	"github.com/n24q02m/skret/pkg/skret"
)

// Environments whose paths nest ----------------------------------------------
//
// When the path of one environment lies under the path of another
// (/myapp/prod/eu under /myapp/prod), every secret of the inner
// environment also has a name relative to the outer path (eu/API_TOKEN).
// Such a name is refused: a secret is reached only through the
// environment with the most specific path, so mcp.allowed_envs and the
// key patterns, which are written for names relative to that path, judge
// it there.

const nestedConfig = `version: "1"
default_env: prod
environments:
  prod:
    provider: local
    file: .secrets.dev.yaml
    path: /myapp/prod
  eu:
    provider: local
    file: .secrets.dev.yaml
    path: /myapp/prod/eu
mcp:
  allow_write: true
`

var nestedSecrets = map[string]string{
	"/myapp/prod/API_TOKEN":       "prod-token-1",
	"/myapp/prod/europe/KEY":      "prod-europe-1",
	"/myapp/prod/sub/NESTED_KEY":  "prod-nested-1",
	"/myapp/prod/eu/ADMIN_SECRET": "eu-admin-1",
	"/myapp/prod/eu/API_TOKEN":    "eu-token-1",
}

// nestedServer serves nestedConfig with policy appended to its mcp block.
func nestedServer(t *testing.T, policy string) (*Server, *auditSink, string) {
	t.Helper()
	dir := writeFixture(t, nestedConfig+policy, nestedSecrets)
	sink := &auditSink{}
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: sink})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s, sink, dir
}

// A key of the outer environment that lies under the path of an inner
// environment the caller may not use is refused by every tool, before any
// read, and skret_list leaves it out; the outer environment's other keys,
// including one whose name only begins like the inner path, are served.
func TestKeyUnderAnInnerEnvironmentPathIsRefused(t *testing.T) {
	s, sink, dir := nestedServer(t, "  allowed_envs: [prod]"+string(rune(10)))
	file := readSecretsFile(t, dir)
	for _, key := range []string{
		"eu/ADMIN_SECRET",
		"/myapp/prod/eu/ADMIN_SECRET",
		"C:/Program Files/Git/myapp/prod/eu/ADMIN_SECRET",
		"eu/API_TOKEN",
	} {
		for _, c := range keyCalls(key) {
			text, isErr := toolText(t, toolCall(t, s, 2, c[0], c[1]))
			require.True(t, isErr, "%s %q: %s", c[0], key, text)
			assert.Contains(t, text, `lies under the path /myapp/prod/eu of environment "eu"`, "%s %q", c[0], key)
			assert.NotContains(t, text, "eu-admin-1")
			assert.NotContains(t, text, "eu-token-1")
		}
	}
	for _, r := range sink.records(t) {
		assert.Equal(t, "deny", r["decision"], r)
		assert.Equal(t, "key_outside_path", r["reason"], r)
	}
	assert.Empty(t, storeReads(t, dir), "no refused key reached the store")
	assert.Equal(t, file, readSecretsFile(t, dir), "no refused write reached the store")

	assert.Equal(t, []string{"API_TOKEN", "europe/KEY", "sub/NESTED_KEY"}, listNames(t, s, `{}`))
	for key, want := range map[string]string{"europe/KEY": "prod-europe-1", "sub/NESTED_KEY": "prod-nested-1"} {
		text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", mustJSON(map[string]any{"key": key})))
		require.False(t, isErr, text)
		assert.Equal(t, want, text)
	}
	text, isErr := toolText(t, toolCall(t, s, 4, "skret_get", `{"key":"ADMIN_SECRET","env":"eu"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, "is not permitted by mcp.allowed_envs")
}

// The key patterns judge a secret by its name relative to the path of the
// inner environment, so a pattern denying ADMIN_* holds for it whichever
// environment the call names, even when both may be used.
func TestInnerEnvironmentKeysAreJudgedUnderTheirOwnPath(t *testing.T) {
	lf := string(rune(10))
	s, _, _ := nestedServer(t, "  allowed_envs: [prod, eu]"+lf+`  denied_keys: ["ADMIN_*"]`+lf)

	text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", `{"key":"eu/ADMIN_SECRET"}`))
	require.True(t, isErr, "the inner secret is not reached through the outer path")
	assert.Contains(t, text, `lies under the path /myapp/prod/eu of environment "eu"`)
	assert.NotContains(t, text, "eu-admin-1")

	text, isErr = toolText(t, toolCall(t, s, 3, "skret_get", `{"key":"ADMIN_SECRET","env":"eu"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, "is denied by mcp.denied_keys")
	text, isErr = toolText(t, toolCall(t, s, 4, "skret_get", `{"key":"API_TOKEN","env":"eu"}`))
	require.False(t, isErr, text)
	assert.Equal(t, "eu-token-1", text)

	assert.Equal(t, []string{"API_TOKEN"}, listNames(t, s, `{"env":"eu"}`))
	assert.Equal(t, []string{"API_TOKEN", "europe/KEY", "sub/NESTED_KEY"}, listNames(t, s, `{}`))
}

// An environment whose path is "/" holds every name, so the paths of the
// other environments of its provider lie under it.
func TestRootPathEnvironmentRefusesTheOtherEnvironmentPaths(t *testing.T) {
	svc := &ssmService{params: map[string][]string{
		"/myapp/prod/API_TOKEN": {"ssm-prod-token-1"},
		"/other/API_TOKEN":      {"ssm-other-token-1"},
	}}
	s := ssmServer(t, `version: "1"
default_env: all
environments:
  all:
    provider: aws
    path: /
    region: placeholder-region-1
  prod:
    provider: aws
    path: /myapp/prod
    region: placeholder-region-1
mcp:
  allowed_envs: [all]
`, svc)

	text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", `{"key":"/myapp/prod/API_TOKEN"}`))
	require.True(t, isErr, "a secret of prod is not reached through the root path")
	assert.Contains(t, text, `lies under the path /myapp/prod of environment "prod"`)
	assert.Zero(t, svc.requests())

	text, isErr = toolText(t, toolCall(t, s, 3, "skret_get", `{"key":"/other/API_TOKEN"}`))
	require.False(t, isErr, text)
	assert.Equal(t, "ssm-other-token-1", text)
	assert.Equal(t, []string{"/other/API_TOKEN"}, listNames(t, s, `{}`))
}

// On a provider that rewrites key names, the inner path is matched in the
// names the provider gives keys, so every spelling of an inner key is
// refused, while a key whose name only begins like it is served.
func TestInnerEnvironmentPathInCanonicalNames(t *testing.T) {
	kv := &keyVault{secrets: map[string]string{
		"myapp-prod-API-TOKEN":       "kv-token-1",
		"myapp-prod-europe-KEY":      "kv-europe-1",
		"myapp-prod-eu-ADMIN-SECRET": "kv-eu-admin-1",
	}}
	s := providerServer(t, `version: "1"
default_env: prod
environments:
  prod:
    provider: azure
    vault_name: placeholder-vault
    path: myapp-prod-
  eu:
    provider: azure
    vault_name: placeholder-vault
    path: myapp-prod-eu-
mcp:
  allowed_envs: [prod]
`, func(r *config.ResolvedConfig) provider.SecretProvider { return azure.NewWithClient(kv, r.Path) })

	for _, key := range []string{"eu/ADMIN_SECRET", "EU_ADMIN_SECRET", "eu-admin-secret", "Eu.Admin.Secret", "/myapp-prod-/eu/ADMIN_SECRET"} {
		text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]any{"key": key})))
		require.True(t, isErr, "%q: %s", key, text)
		assert.Contains(t, text, `lies under the path /myapp-prod-eu- of environment "eu"`, key)
	}
	assert.Empty(t, kv.asked, "no refused key reached the vault")

	assert.Equal(t, []string{"api-token", "europe-key"}, listNames(t, s, `{}`))
	text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", `{"key":"europe-key"}`))
	require.False(t, isErr, text)
	assert.Equal(t, "kv-europe-1", text)
}

// The paths of environments on another provider name another store, so
// they do not restrict the keys of an environment.
func TestInnerPathOfAnotherProviderIsNotRefused(t *testing.T) {
	svc := &ssmService{params: map[string][]string{"/myapp/prod/eu/API_TOKEN": {"ssm-eu-token-1"}}}
	dir := writeFixture(t, `version: "1"
default_env: prod
environments:
  prod:
    provider: aws
    path: /myapp/prod
    region: placeholder-region-1
  eu:
    provider: local
    file: .secrets.dev.yaml
    path: /myapp/prod/eu
`, nestedSecrets)
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	local := s.openStore
	s.openStore = func(o skret.Options) (secretStore, error) {
		resolved, err := config.Resolve(s.cfg, config.ResolveOpts{Env: o.Env, Provider: o.Provider, Path: o.Path})
		if err != nil {
			return nil, err
		}
		if resolved.Provider != "aws" {
			return local(o)
		}
		return &providerStore{p: skaws.NewWithClient(svc, resolved.Path), cfg: resolved}, nil
	}

	text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", `{"key":"eu/API_TOKEN"}`))
	require.False(t, isErr, text)
	assert.Equal(t, "ssm-eu-token-1", text)
	text, isErr = toolText(t, toolCall(t, s, 3, "skret_get", `{"key":"API_TOKEN","env":"eu"}`))
	require.False(t, isErr, text)
	assert.Equal(t, "eu-token-1", text)
}
