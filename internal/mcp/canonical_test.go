package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	azruntime "github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/n24q02m/skret/internal/config"
	"github.com/n24q02m/skret/internal/logging"
	"github.com/n24q02m/skret/internal/provider"
	"github.com/n24q02m/skret/internal/provider/azure"
	"github.com/n24q02m/skret/internal/provider/gcp"
	"github.com/n24q02m/skret/internal/provider/oci"
	"github.com/n24q02m/skret/pkg/skret"
)

// Key names a provider rewrites -------------------------------------------------
//
// Azure Key Vault, OCI Vault and GCP Secret Manager store a secret under a
// name derived from its key in a way that is not one to one: several
// spellings of a key read the same secret. The key policy, the audit trail
// and every name a tool returns use the one name all those spellings share,
// the name skret_list shows, so no spelling reaches a secret the policy
// refuses.

// lossyProvider names keys the way a lossy store does: case folded, with
// "_" and "." stored as "-". A key holding "!" names no secret.
type lossyProvider struct{ provider.SecretProvider }

func (lossyProvider) CanonicalKey(key string) (string, error) {
	if strings.Contains(key, "!") {
		return "", fmt.Errorf("lossy: key %q: invalid name", key)
	}
	return strings.NewReplacer("_", "-", ".", "-").Replace(strings.ToLower(key)), nil
}

// StoredName is the canonical name: a lossy store keeps a secret under it.
func (l lossyProvider) StoredName(_, key string) (string, error) { return l.CanonicalKey(key) }

// lossyStore serves a fakeAccount through lossyProvider: a key reads the
// stored secret whose name has the same canonical name, and a write keeps
// the stored spelling of a secret that exists.
type lossyStore struct {
	fakeStore
}

func (l *lossyStore) Provider() provider.SecretProvider { return lossyProvider{} }

// stored returns the stored name a key reaches; the caller holds the
// account lock.
func (l *lossyStore) stored(key string) (string, bool) {
	want, err := lossyProvider{}.CanonicalKey(key)
	if err != nil {
		return "", false
	}
	for _, name := range slices.Sorted(maps.Keys(l.acct.secrets)) {
		if got, _ := (lossyProvider{}).CanonicalKey(name); got == want {
			return name, true
		}
	}
	return "", false
}

func (l *lossyStore) Get(_ context.Context, key string) (*provider.Secret, error) {
	l.acct.log("get " + key)
	l.acct.mu.Lock()
	defer l.acct.mu.Unlock()
	name, ok := l.stored(key)
	if !ok {
		return nil, fmt.Errorf("lossy: get %q: %w", key, provider.ErrNotFound)
	}
	return &provider.Secret{Key: key, Value: l.acct.secrets[name]}, nil
}

func (l *lossyStore) Set(_ context.Context, key, value string, _ provider.SecretMeta) error {
	l.acct.log("set " + key)
	l.acct.mu.Lock()
	defer l.acct.mu.Unlock()
	name, ok := l.stored(key)
	if !ok {
		name = key
	}
	l.acct.secrets[name] = value
	return nil
}

func (l *lossyStore) Delete(_ context.Context, key string) error {
	l.acct.log("delete " + key)
	l.acct.mu.Lock()
	defer l.acct.mu.Unlock()
	name, ok := l.stored(key)
	if !ok {
		return fmt.Errorf("lossy: delete %q: %w", key, provider.ErrNotFound)
	}
	delete(l.acct.secrets, name)
	return nil
}

func (l *lossyStore) Close() error {
	l.acct.log("close " + l.cfg.Path)
	return nil
}

// openLossy opens the prod environment through lossyStore and every other
// environment as a plain store over the same account.
func (a *fakeAccount) openLossy(cfg *config.Config) func(skret.Options) (secretStore, error) {
	plain := a.open(cfg)
	return func(o skret.Options) (secretStore, error) {
		st, err := plain(o)
		if err != nil || o.Env != "prod" {
			return st, err
		}
		fs, ok := st.(*fakeStore)
		if !ok {
			return nil, fmt.Errorf("fake: unexpected store %T", st)
		}
		return &lossyStore{fakeStore: *fs}, nil
	}
}

const lossyConfig = `version: "1"
default_env: prod
environments:
  dev:
    provider: aws
    path: /myapp/dev
    region: placeholder-region-1
  prod:
    provider: azure
    vault_name: placeholder-vault
    path: /myapp/prod
mcp:
  allow_write: true
`

// lossySecrets holds prod secrets under stored spellings that differ from
// their canonical names, two of them with the same canonical name.
var lossySecrets = map[string]string{
	"/myapp/dev/API_TOKEN":     "dev-token-1",
	"/myapp/prod/API_TOKEN":    "prod-token-1",
	"/myapp/prod/ADMIN_SECRET": "prod-admin-1",
	"/myapp/prod/PUBLIC_URL":   "prod-url-1",
	"/myapp/prod/Public.Url":   "prod-url-1",
}

// lossyServer serves lossyConfig with the given policy lines appended to its
// mcp block, over a fake account; its audit trail is captured.
func lossyServer(t *testing.T, policy string) (*Server, *fakeAccount, *auditSink) {
	t.Helper()
	dir := writeFixture(t, lossyConfig+policy, nil)
	sink := &auditSink{}
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: sink})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	acct := &fakeAccount{secrets: maps.Clone(lossySecrets)}
	s.openStore = acct.openLossy(s.cfg)
	return s, acct, sink
}

// providerCalls lists the logged calls that reached a store, leaving out
// store closes.
func providerCalls(acct *fakeAccount) []string {
	var out []string
	for _, c := range acct.callLog() {
		if !strings.HasPrefix(c, "close ") {
			out = append(out, c)
		}
	}
	return out
}

// No spelling of a denied key reaches the store, whichever tool is called,
// and skret_list shows each secret once, under its canonical name.
func TestDeniedKeyHasNoOtherSpelling(t *testing.T) {
	s, acct, _ := lossyServer(t, "  denied_keys: [\"admin-*\"]\n")
	for _, key := range []string{
		"ADMIN_SECRET", "Admin.Secret", "ADMIN-SECRET", "admin_secret", "admin-secret",
		"/myapp/prod/ADMIN_SECRET", "/myapp/prod/admin.secret",
	} {
		for _, tc := range []struct{ tool, args string }{
			{"skret_get", mustJSON(map[string]any{"key": key})},
			{"skret_set", mustJSON(map[string]any{"key": key, "value": "hacked", "confirm": true})},
			{"skret_rotate", mustJSON(map[string]any{"key": key, "value": "hacked", "confirm": true})},
			{"skret_delete", mustJSON(map[string]any{"key": key, "confirm": true})},
		} {
			text, isErr := toolText(t, toolCall(t, s, 2, tc.tool, tc.args))
			require.True(t, isErr, "%s %s: %s", tc.tool, key, text)
			assert.Contains(t, text, `key "admin-secret" is denied by mcp.denied_keys`, "%s %s", tc.tool, key)
		}
	}
	assert.Empty(t, providerCalls(acct), "a denied key never reaches the store")
	assert.Equal(t, "prod-admin-1", acct.secrets["/myapp/prod/ADMIN_SECRET"])

	text, isErr := toolText(t, toolCall(t, s, 3, "skret_list", `{}`))
	require.False(t, isErr, text)
	assert.Equal(t, `["api-token","public-url"]`, text)

	text, isErr = toolText(t, toolCall(t, s, 4, "skret_get", `{"key":"BAD!KEY"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, `key "BAD!KEY" is not a valid key name for environment "prod"`)
	assert.Equal(t, []string{"list /myapp/prod"}, providerCalls(acct), "an unnamable key never reaches the store")
}

// mcp.allowed_keys admits every spelling of a key whose canonical name it
// matches, and only those.
func TestAllowedKeysJudgeTheCanonicalName(t *testing.T) {
	s, acct, _ := lossyServer(t, "  allowed_keys: [\"api-*\"]\n")
	for _, key := range []string{"API_TOKEN", "Api.Token", "api-token", "/myapp/prod/API_TOKEN"} {
		text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]any{"key": key})))
		require.False(t, isErr, "%s: %s", key, text)
		assert.Equal(t, "prod-token-1", text, key)
	}
	for _, key := range []string{"PUBLIC_URL", "Public.Url"} {
		before := len(acct.callLog())
		text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", mustJSON(map[string]any{"key": key})))
		require.True(t, isErr, "%s: %s", key, text)
		assert.Contains(t, text, `key "public-url" is not permitted by mcp.allowed_keys`, key)
		assert.Empty(t, acct.callLog()[before:], key)
	}
	text, isErr := toolText(t, toolCall(t, s, 4, "skret_list", `{}`))
	require.False(t, isErr, text)
	assert.Equal(t, `["api-token"]`, text)
}

// The audit trail and tool results name a key by its canonical name,
// whichever spelling the call used.
func TestAuditRecordsTheCanonicalName(t *testing.T) {
	s, _, sink := lossyServer(t, "  denied_keys: [\"admin-*\"]\n")
	for _, tc := range []struct {
		tool, args, text string
		ok               bool
	}{
		{"skret_get", `{"key":"API_TOKEN"}`, "prod-token-1", true},
		{"skret_set", `{"key":"Session.Token","value":"session-1","confirm":true}`, "set session-token (env prod)", true},
		{"skret_rotate", `{"key":"SESSION_TOKEN","value":"session-2","confirm":true}`, "rotated session-token (env prod)", true},
		{"skret_delete", `{"key":"/myapp/prod/Session_Token","confirm":true}`, "deleted session-token (env prod)", true},
		{"skret_get", `{"key":"ADMIN_SECRET"}`, `key "admin-secret" is denied by mcp.denied_keys`, false},
	} {
		text, isErr := toolText(t, toolCall(t, s, 2, tc.tool, tc.args))
		require.Equal(t, !tc.ok, isErr, "%s %s: %s", tc.tool, tc.args, text)
		if tc.ok {
			assert.Equal(t, tc.text, text, "%s %s", tc.tool, tc.args)
		} else {
			assert.Contains(t, text, tc.text, "%s %s", tc.tool, tc.args)
		}
	}
	recs := sink.records(t)
	require.Len(t, recs, 5)
	for i, want := range []string{"api-token", "session-token", "session-token", "session-token", "admin-secret"} {
		assert.Equal(t, []any{logging.Mask(want)}, recs[i]["keys"], "record %d", i)
	}
	assert.Equal(t, "deny", recs[4]["decision"])
	assert.Equal(t, reasonKeyDenied, recs[4]["reason"])
}

// A key pattern written with characters the environment's provider
// rewrites can never match a canonical name, so the server refuses to serve
// that environment, names the pattern to write instead when it can, and
// keeps serving the other environments.
func TestPatternTheProviderRewritesRefusesItsEnvironment(t *testing.T) {
	for _, tc := range []struct {
		policy, entry, hint string
	}{
		{"  denied_keys: [\"DB_*\"]\n", `mcp.denied_keys entry "DB_*"`, `write it as "db-*"`},
		{"  allowed_keys: [\"*_TOKEN\"]\n", `mcp.allowed_keys entry "*_TOKEN"`, `write it as "*-token"`},
		{"  allowed_keys: [\"Api.Tok?n\"]\n", `mcp.allowed_keys entry "Api.Tok?n"`, `write it as "api-tok?n"`},
		{"  denied_keys: [\"[A-Z]*\"]\n", `mcp.denied_keys entry "[A-Z]*"`, "write it with only the characters the provider keeps"},
	} {
		t.Run(tc.entry, func(t *testing.T) {
			s, acct, _ := lossyServer(t, tc.policy)
			for range 2 {
				text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", `{"key":"api-token"}`))
				require.True(t, isErr, text)
				assert.Contains(t, text, tc.entry)
				assert.Contains(t, text, `environment "prod"`)
				assert.Contains(t, text, tc.hint)
				text, isErr = toolText(t, toolCall(t, s, 3, "skret_list", `{}`))
				require.True(t, isErr, text)
				assert.Contains(t, text, tc.entry)
			}
			assert.Empty(t, providerCalls(acct), "nothing of the refused environment is read")
			assert.Contains(t, acct.callLog(), "close /myapp/prod", "the refused store is closed")

			text, isErr := toolText(t, toolCall(t, s, 4, "skret_list", `{"env":"dev"}`))
			require.False(t, isErr, "the other environments are still served: %s", text)
			assert.Equal(t, []string{"list /myapp/dev"}, providerCalls(acct))
		})
	}

	// Patterns already in canonical form, and a negated class, are served.
	s, _, _ := lossyServer(t, "  denied_keys: [\"db-*\", \"[^a-z]*\"]\n  allowed_keys: [\"api-tok?n\", \"[a-z]*-url\"]\n")
	text, isErr := toolText(t, toolCall(t, s, 2, "skret_list", `{}`))
	require.False(t, isErr, text)
	assert.Equal(t, `["api-token","public-url"]`, text)
}

// namerFunc is a provider.KeyNamer made of a function.
type namerFunc func(string) (string, error)

func (f namerFunc) CanonicalKey(key string) (string, error) { return f(key) }

func (f namerFunc) StoredName(_, key string) (string, error) { return f(key) }

// The pattern check reads a pattern the way path.Match does and answers for
// every pattern: a malformed one, one the provider cannot name and one whose
// wildcards the provider renames are refused without a hint, and a literal
// that path.Match would read as syntax stays escaped in the hint.
func TestCanonicalPatternEdgeCases(t *testing.T) {
	const root = "/myapp/prod"
	for _, tc := range []struct {
		name, pattern, hint string
		ok                  bool
	}{
		{"escaped literal", `A\*B`, `a\*b`, false},
		{"escaped literal in canonical form", `a\*b`, "", true},
		{"range that holds no character", `[z-a]*`, "", true},
		{"negated class the provider rewrites", `[^A]*`, "", false},
		{"negated class in canonical form", `[^a]*`, "", true},
		{"name the provider cannot store", `BAD!*`, "", false},
		{"literal spelled like a wildcard stand-in", `ZQ0ZQ*`, "", false},
		{"class too wide to probe", "[\u4e00-\u9fa5]*", "", false},
		{"invalid UTF-8", "\xff*", "", false},
	} {
		hint, ok := canonicalPattern(lossyProvider{}, root, tc.pattern)
		assert.Equal(t, tc.ok, ok, tc.name)
		assert.Equal(t, tc.hint, hint, tc.name)
	}

	for _, pattern := range []string{`[`, `[a`, `[a-`, `[]`, `[^]`, `[a-]`, `[\`, `a\`} {
		_, err := path.Match(pattern, "a")
		require.ErrorIs(t, err, path.ErrBadPattern, pattern)
		hint, ok := canonicalPattern(lossyProvider{}, root, pattern)
		assert.False(t, ok, pattern)
		assert.Empty(t, hint, pattern)
	}

	// A provider that cuts names short loses the wildcard.
	short := namerFunc(func(key string) (string, error) { return strings.ToLower(key[:min(len(key), 6)]), nil })
	hint, ok := canonicalPattern(short, "", "AB*")
	assert.False(t, ok)
	assert.Empty(t, hint)
}

// The pattern each lossy provider asks for in place of one written for the
// spelling of a key, as the upgrade notes give it.
func TestPatternHintsOfTheLossyProviders(t *testing.T) {
	namers := map[string]provider.SecretProvider{
		"azure":             azure.NewWithClient(&keyVault{}, "/myapp/prod"),
		"azure name prefix": azure.NewWithClient(&keyVault{}, "/myapp-prod-"),
		"oci": oci.NewWithClients(nil, nil, "/myapp/prod", "ocid1.compartment.oc1..placeholder",
			"ocid1.vault.oc1..placeholder", "ocid1.key.oc1..placeholder"),
		"gcp": gcp.NewWithClient(nil, "placeholder-project", "", ""),
	}
	for _, tc := range []struct {
		provider, root, pattern, hint string
	}{
		{"azure", "/myapp/prod", "DB_*", "db-*"},
		{"azure", "/myapp/prod", "*_TOKEN", "*-token"},
		{"azure name prefix", "/myapp-prod-", "DB_*", "db-*"},
		{"oci", "/myapp/prod", "sub/*", "sub-*"},
		{"gcp", "", "/DB_*", "DB_*"},
	} {
		namer, ok := namers[tc.provider].(provider.KeyNamer)
		require.True(t, ok, tc.provider)
		hint, kept := canonicalPattern(namer, tc.root, tc.pattern)
		assert.False(t, kept, "%s %s", tc.provider, tc.pattern)
		assert.Equal(t, tc.hint, hint, "%s %s", tc.provider, tc.pattern)
		hint, kept = canonicalPattern(namer, tc.root, tc.hint)
		assert.True(t, kept, "%s %s", tc.provider, tc.hint)
		assert.Empty(t, hint, "%s %s", tc.provider, tc.hint)
	}
}

// Azure Key Vault ------------------------------------------------------------------

const azurePathConfig = `version: "1"
default_env: prod
environments:
  prod:
    provider: azure
    vault_name: placeholder-vault
    path: myapp-prod-
mcp:
  allow_write: true
`

// keyVault is an in-memory Key Vault: names are case insensitive and keep
// the spelling they were created with.
type keyVault struct {
	mu      sync.Mutex
	secrets map[string]string // stored name -> value
	asked   []string
	version int
}

func (v *keyVault) find(name string) (string, bool) {
	for stored := range v.secrets {
		if strings.EqualFold(stored, name) {
			return stored, true
		}
	}
	return "", false
}

func (v *keyVault) id(name string) *azsecrets.ID {
	v.version++
	id := azsecrets.ID(fmt.Sprintf("https://placeholder-vault.vault.azure.net/secrets/%s/%032x", name, v.version))
	return &id
}

func kvNotFound() error { return &azcore.ResponseError{ErrorCode: "SecretNotFound", StatusCode: 404} }

func (v *keyVault) GetSecret(_ context.Context, name, _ string, _ *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.asked = append(v.asked, name)
	stored, ok := v.find(name)
	if !ok {
		return azsecrets.GetSecretResponse{}, kvNotFound()
	}
	value := v.secrets[stored]
	return azsecrets.GetSecretResponse{Secret: azsecrets.Secret{Value: &value, ID: v.id(stored)}}, nil
}

func (v *keyVault) SetSecret(_ context.Context, name string, params azsecrets.SetSecretParameters, _ *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	stored, ok := v.find(name)
	if !ok {
		stored = name
	}
	v.secrets[stored] = *params.Value
	return azsecrets.SetSecretResponse{Secret: azsecrets.Secret{ID: v.id(stored)}}, nil
}

func (v *keyVault) DeleteSecret(_ context.Context, name string, _ *azsecrets.DeleteSecretOptions) (azsecrets.DeleteSecretResponse, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	stored, ok := v.find(name)
	if !ok {
		return azsecrets.DeleteSecretResponse{}, kvNotFound()
	}
	delete(v.secrets, stored)
	return azsecrets.DeleteSecretResponse{}, nil
}

func (v *keyVault) NewListSecretPropertiesPager(*azsecrets.ListSecretPropertiesOptions) *azruntime.Pager[azsecrets.ListSecretPropertiesResponse] {
	done := false
	return azruntime.NewPager(azruntime.PagingHandler[azsecrets.ListSecretPropertiesResponse]{
		More: func(azsecrets.ListSecretPropertiesResponse) bool { return !done },
		Fetcher: func(context.Context, *azsecrets.ListSecretPropertiesResponse) (azsecrets.ListSecretPropertiesResponse, error) {
			v.mu.Lock()
			defer v.mu.Unlock()
			done = true
			var page []*azsecrets.SecretProperties
			for _, name := range slices.Sorted(maps.Keys(v.secrets)) {
				page = append(page, &azsecrets.SecretProperties{ID: v.id(name)})
			}
			return azsecrets.ListSecretPropertiesResponse{SecretPropertiesListResult: azsecrets.SecretPropertiesListResult{Value: page}}, nil
		},
	})
}

func (v *keyVault) NewListSecretPropertiesVersionsPager(string, *azsecrets.ListSecretPropertiesVersionsOptions) *azruntime.Pager[azsecrets.ListSecretPropertiesVersionsResponse] {
	return azruntime.NewPager(azruntime.PagingHandler[azsecrets.ListSecretPropertiesVersionsResponse]{
		More: func(azsecrets.ListSecretPropertiesVersionsResponse) bool { return false },
		Fetcher: func(context.Context, *azsecrets.ListSecretPropertiesVersionsResponse) (azsecrets.ListSecretPropertiesVersionsResponse, error) {
			return azsecrets.ListSecretPropertiesVersionsResponse{}, nil
		},
	})
}

// providerStore serves one provider the way a skret client does, listing
// under the environment path.
type providerStore struct {
	p   provider.SecretProvider
	cfg *config.ResolvedConfig
}

func (c *providerStore) Get(ctx context.Context, key string) (*provider.Secret, error) {
	return c.p.Get(ctx, key)
}

func (c *providerStore) List(ctx context.Context) ([]*provider.Secret, error) {
	return c.p.List(ctx, c.cfg.Path)
}

func (c *providerStore) Set(ctx context.Context, key, value string, meta provider.SecretMeta) error {
	return c.p.Set(ctx, key, value, meta)
}

func (c *providerStore) Delete(ctx context.Context, key string) error { return c.p.Delete(ctx, key) }
func (c *providerStore) Config() *config.ResolvedConfig               { return c.cfg }
func (c *providerStore) Close() error                                 { return c.p.Close() }
func (c *providerStore) Provider() provider.SecretProvider            { return c.p }

// An Azure environment whose path is a name prefix lists its secrets under
// names relative to that path, and every listed name reads its secret, as
// does any other spelling the CLI reads it with.
func TestAzurePathListsNamesThatRead(t *testing.T) {
	dir := writeFixture(t, azurePathConfig, nil)
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	vault := &keyVault{secrets: map[string]string{
		"myapp-prod-DB-URL":  "db-url-1",
		"myapp-prod-API-KEY": "api-key-1",
		"other-app-DB-URL":   "other-1",
	}}
	s.openStore = func(o skret.Options) (secretStore, error) {
		resolved, err := config.Resolve(s.cfg, config.ResolveOpts{Env: o.Env, Provider: o.Provider, Path: o.Path})
		if err != nil {
			return nil, err
		}
		return &providerStore{p: azure.NewWithClient(vault, resolved.Path), cfg: resolved}, nil
	}

	list := func() []string {
		t.Helper()
		text, isErr := toolText(t, toolCall(t, s, 2, "skret_list", `{}`))
		require.False(t, isErr, text)
		var names []string
		require.NoError(t, json.Unmarshal([]byte(text), &names), text)
		return names
	}
	get := func(key string) (string, bool) {
		t.Helper()
		text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", mustJSON(map[string]any{"key": key})))
		return text, !isErr
	}

	names := list()
	require.Equal(t, []string{"api-key", "db-url"}, names)
	for name, want := range map[string]string{"api-key": "api-key-1", "db-url": "db-url-1"} {
		text, ok := get(name)
		require.True(t, ok, "%s: %s", name, text)
		assert.Equal(t, want, text, name)
	}
	for _, key := range []string{"DB_URL", "DB-URL", "DB.URL", "/myapp-prod-/DB_URL"} {
		text, ok := get(key)
		require.True(t, ok, "%s: %s", key, text)
		assert.Equal(t, "db-url-1", text, key)
	}

	text, isErr := toolText(t, toolCall(t, s, 4, "skret_set", `{"key":"NEW_KEY","value":"new-1","confirm":true}`))
	require.False(t, isErr, text)
	assert.Equal(t, "set new-key (env prod)", text)
	assert.Equal(t, "new-1", vault.secrets["myapp-prod-NEW-KEY"], "the write names the secret as the CLI does")
	assert.Equal(t, []string{"api-key", "db-url", "new-key"}, list())
	text, ok := get("new-key")
	require.True(t, ok, text)
	assert.Equal(t, "new-1", text)

	vault.asked = nil
	_, ok = get("-")
	assert.False(t, ok, "a key naming the path itself is refused")
	assert.Empty(t, vault.asked)
}

// An Azure environment whose path is written as a hierarchy lists the
// secrets stored under the sanitized path, whatever their case, and not the
// ones that only share its first letters; every listed name reads its
// secret.
func TestAzureHierarchicalPathListsNamesThatRead(t *testing.T) {
	cfg := strings.Replace(azurePathConfig, "path: myapp-prod-", "path: /myapp/prod", 1)
	require.NotEqual(t, azurePathConfig, cfg)
	dir := writeFixture(t, cfg, nil)
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	vault := &keyVault{secrets: map[string]string{
		"myapp-prod-DB-URL":  "db-url-1",
		"MyApp-Prod-API-KEY": "api-key-1",
		"myapp-prodx-NOTE":   "prodx-1",
		"other-app-DB-URL":   "other-1",
	}}
	s.openStore = func(o skret.Options) (secretStore, error) {
		resolved, err := config.Resolve(s.cfg, config.ResolveOpts{Env: o.Env, Provider: o.Provider, Path: o.Path})
		if err != nil {
			return nil, err
		}
		return &providerStore{p: azure.NewWithClient(vault, resolved.Path), cfg: resolved}, nil
	}

	text, isErr := toolText(t, toolCall(t, s, 2, "skret_list", `{}`))
	require.False(t, isErr, text)
	var names []string
	require.NoError(t, json.Unmarshal([]byte(text), &names), text)
	require.Equal(t, []string{"api-key", "db-url"}, names)

	for key, want := range map[string]string{
		"api-key":            "api-key-1",
		"db-url":             "db-url-1",
		"DB_URL":             "db-url-1",
		"/myapp/prod/DB_URL": "db-url-1",
	} {
		text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", mustJSON(map[string]any{"key": key})))
		require.False(t, isErr, "%s: %s", key, text)
		assert.Equal(t, want, text, key)
	}
}

// A negated character class lists the characters a key may not hold, so it
// too must be written as the provider names keys: on Key Vault the
// allowed_keys entry [^A]* would admit ADMIN_SECRET, whose canonical name
// admin-secret does not begin with A. The environment is refused instead,
// and the class written in canonical form is served.
func TestNegatedClassTheProviderRewritesRefusesItsEnvironment(t *testing.T) {
	vault := &keyVault{secrets: map[string]string{
		"myapp-prod-ADMIN-SECRET": "admin-1",
		"myapp-prod-DB-URL":       "db-url-1",
	}}
	serve := func(policy string) *Server {
		t.Helper()
		dir := writeFixture(t, azurePathConfig+policy, nil)
		s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })
		s.openStore = func(o skret.Options) (secretStore, error) {
			resolved, err := config.Resolve(s.cfg, config.ResolveOpts{Env: o.Env, Provider: o.Provider, Path: o.Path})
			if err != nil {
				return nil, err
			}
			return &providerStore{p: azure.NewWithClient(vault, resolved.Path), cfg: resolved}, nil
		}
		return s
	}

	s := serve(`  allowed_keys: ["[^A]*"]` + "\n")
	for _, tc := range []struct{ tool, args string }{
		{"skret_get", `{"key":"ADMIN_SECRET"}`},
		{"skret_list", `{}`},
	} {
		text, isErr := toolText(t, toolCall(t, s, 2, tc.tool, tc.args))
		require.True(t, isErr, "%s %s: %s", tc.tool, tc.args, text)
		assert.Contains(t, text, `mcp.allowed_keys entry "[^A]*"`, tc.tool)
		assert.Contains(t, text, `environment "prod"`, tc.tool)
		assert.Contains(t, text, "write it with only the characters the provider keeps", tc.tool)
	}
	assert.Empty(t, vault.asked, "nothing of the refused environment is read")

	s = serve(`  allowed_keys: ["[^a]*"]` + "\n")
	text, isErr := toolText(t, toolCall(t, s, 3, "skret_list", `{}`))
	require.False(t, isErr, text)
	assert.Equal(t, `["db-url"]`, text)
	text, isErr = toolText(t, toolCall(t, s, 4, "skret_get", `{"key":"ADMIN_SECRET"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, `key "admin-secret" is not permitted by mcp.allowed_keys`)
	text, isErr = toolText(t, toolCall(t, s, 5, "skret_get", `{"key":"DB_URL"}`))
	require.False(t, isErr, text)
	assert.Equal(t, "db-url-1", text)
}
