package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/n24q02m/skret/internal/config"
	"github.com/n24q02m/skret/internal/logging"
	"github.com/n24q02m/skret/internal/provider"
	"github.com/n24q02m/skret/internal/provider/local"
	"github.com/n24q02m/skret/pkg/skret"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// Key names against the environment path --------------------------------------
//
// A store such as AWS SSM Parameter Store keeps every secret under its full
// name (/myapp/prod/API_TOKEN). A key argument is relative to the path of the
// call's environment, the way the CLI resolves it, and the key policy, the
// audit trail and every name a tool returns use that relative name. The
// fixtures below keep full names in a local file shared by two environments,
// which behaves like one account holding both.

const pathedConfig = `version: "1"
default_env: prod
environments:
  dev:
    provider: local
    file: .secrets.shared.yaml
    path: /myapp/dev
  prod:
    provider: local
    file: .secrets.shared.yaml
    path: /myapp/prod
`

// pathedSecrets holds both environments under their full names, plus names
// that lie outside either path.
var pathedSecrets = map[string]string{
	"/myapp/dev/API_TOKEN":       "dev-token-1",
	"/myapp/dev/PUBLIC_URL":      "dev-url-1",
	"/myapp/prod/API_TOKEN":      "prod-token-1",
	"/myapp/prod/PUBLIC_URL":     "prod-url-1",
	"/myapp/prod/ADMIN_SECRET":   "prod-admin-1",
	"/myapp/prod/sub/NESTED_KEY": "prod-nested-1",
	"/myapp/prodX/API_TOKEN":     "prodx-token-1",
	"/other/API_TOKEN":           "other-token-1",
}

// outsideProdKeys are key arguments that do not name a secret under
// /myapp/prod, whatever the store holds.
var outsideProdKeys = []string{
	"/myapp/dev/API_TOKEN",
	"/other/API_TOKEN",
	"/myapp/prodX/API_TOKEN",
	"/myapp/prod",
	"/myapp/prod/",
	"../dev/API_TOKEN",
	"sub/../../dev/API_TOKEN",
	"./API_TOKEN",
	"sub//NESTED_KEY",
	"",
}

// pathedFixture writes the pathed project, with an optional mcp block, and
// returns its directory.
func pathedFixture(t *testing.T, mcpBlock string) string {
	t.Helper()
	cfg := pathedConfig
	if mcpBlock != "" {
		cfg += "mcp:\n" + mcpBlock
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".skret.yaml"), []byte(cfg), 0o600))
	raw, err := yaml.Marshal(localFileShape{Version: "1", Secrets: pathedSecrets})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".secrets.shared.yaml"), raw, 0o600))
	return dir
}

// pathedServer builds a server over a pathed fixture with its audit trail
// captured.
func pathedServer(t *testing.T, mcpBlock string, opts Options) (*Server, *auditSink, string) {
	t.Helper()
	dir := pathedFixture(t, mcpBlock)
	sink := &auditSink{}
	opts.WorkDir, opts.Version, opts.AuditWriter = dir, "test-1", sink
	s, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s, sink, dir
}

// storeReads lists the key names of the reads that reached the store, from
// the local provider's own trail.
func storeReads(t *testing.T, dir string) [][]string {
	t.Helper()
	entries, _, err := local.ReadAuditLog(filepath.Join(dir, local.AuditFileName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	require.NoError(t, err)
	var reads [][]string
	for _, e := range entries {
		if e.Op == local.AuditOpMCPRead {
			reads = append(reads, e.KeyNames)
		}
	}
	return reads
}

// A bare name, the full name and a full name a POSIX-emulation shell on
// Windows rewrote all read the same secret of the call's environment.
func TestKeyResolvesAgainstEnvironmentPath(t *testing.T) {
	s, _, dir := pathedServer(t, "", Options{})
	for _, key := range []string{
		"API_TOKEN",
		"/myapp/prod/API_TOKEN",
		"C:/Program Files/Git/myapp/prod/API_TOKEN",
	} {
		text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]string{"key": key})))
		require.False(t, isErr, "%s: %s", key, text)
		assert.Equal(t, "prod-token-1", text, key)
	}

	text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", `{"key":"API_TOKEN","env":"dev"}`))
	require.False(t, isErr, text)
	assert.Equal(t, "dev-token-1", text)

	text, isErr = toolText(t, toolCall(t, s, 4, "skret_get", `{"key":"sub/NESTED_KEY"}`))
	require.False(t, isErr, text)
	assert.Equal(t, "prod-nested-1", text)

	assert.Equal(t, [][]string{
		{"/myapp/prod/API_TOKEN"},
		{"/myapp/prod/API_TOKEN"},
		{"/myapp/prod/API_TOKEN"},
		{"/myapp/dev/API_TOKEN"},
		{"/myapp/prod/sub/NESTED_KEY"},
	}, storeReads(t, dir), "the store is read by full name")
}

// A key that does not name a secret under the environment path is refused
// before the store is read, with a remediation and without any value.
func TestKeyOutsideEnvironmentPathIsRefused(t *testing.T) {
	s, sink, dir := pathedServer(t, "", Options{})
	for _, key := range outsideProdKeys {
		text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]string{"key": key})))
		require.True(t, isErr, "%q must be refused, got %q", key, text)
		assert.Contains(t, text, `is outside the path /myapp/prod of environment "prod"`, key)
		assert.Contains(t, text, "remediation:", key)
		for _, v := range pathedSecrets {
			assert.NotContains(t, text, v, key)
		}
	}
	for _, r := range sink.records(t) {
		assert.Equal(t, "deny", r["decision"])
		assert.Equal(t, "key_outside_path", r["reason"])
	}
	assert.Len(t, sink.records(t), len(outsideProdKeys))
	assert.Empty(t, storeReads(t, dir), "a refused key never reaches the store")
}

// mcp.denied_keys and mcp.allowed_keys judge the name relative to the path,
// so a full name gets the decision of its bare name.
func TestKeyPolicyJudgesTheRelativeName(t *testing.T) {
	s, _, dir := pathedServer(t, "  allowed_keys: [\"API_*\", \"ADMIN_*\", \"sub/*\"]\n  denied_keys: [\"ADMIN_*\"]\n", Options{})
	for _, key := range []string{"ADMIN_SECRET", "/myapp/prod/ADMIN_SECRET", "C:/Program Files/Git/myapp/prod/ADMIN_SECRET"} {
		text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]string{"key": key})))
		require.True(t, isErr, "%s: %s", key, text)
		assert.Contains(t, text, `key "ADMIN_SECRET" is denied by mcp.denied_keys`, key)
		assert.NotContains(t, text, "prod-admin-1", key)
	}
	for _, key := range []string{"PUBLIC_URL", "/myapp/prod/PUBLIC_URL"} {
		text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", mustJSON(map[string]string{"key": key})))
		require.True(t, isErr, "%s: %s", key, text)
		assert.Contains(t, text, `key "PUBLIC_URL" is not permitted by mcp.allowed_keys`, key)
		assert.NotContains(t, text, "prod-url-1", key)
	}
	for _, key := range []string{"/myapp/prod/API_TOKEN", "/myapp/prod/sub/NESTED_KEY"} {
		_, isErr := toolText(t, toolCall(t, s, 4, "skret_get", mustJSON(map[string]string{"key": key})))
		assert.False(t, isErr, key)
	}
	assert.Equal(t, [][]string{{"/myapp/prod/API_TOKEN"}, {"/myapp/prod/sub/NESTED_KEY"}}, storeReads(t, dir))
}

// A key under another environment's path cannot reach an environment that
// mcp.allowed_envs excludes.
func TestAllowedEnvsCannotBeCrossedThroughAFullName(t *testing.T) {
	s, sink, dir := pathedServer(t, "  allowed_envs: [dev]\n", Options{Env: "dev"})
	text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", `{"key":"/myapp/prod/PUBLIC_URL"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, `is outside the path /myapp/dev of environment "dev"`)
	assert.NotContains(t, text, "prod-url-1")

	text, isErr = toolText(t, toolCall(t, s, 3, "skret_get", `{"key":"PUBLIC_URL","env":"prod"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, "not permitted by mcp.allowed_envs")

	text, isErr = toolText(t, toolCall(t, s, 4, "skret_get", `{"key":"/myapp/dev/PUBLIC_URL"}`))
	require.False(t, isErr, text)
	assert.Equal(t, "dev-url-1", text)

	recs := sink.records(t)
	require.Len(t, recs, 3)
	assert.Equal(t, "key_outside_path", recs[0]["reason"])
	assert.Equal(t, reasonEnvNotAllowed, recs[1]["reason"])
	assert.Equal(t, [][]string{{"/myapp/dev/PUBLIC_URL"}}, storeReads(t, dir))
}

// skret_list returns the names relative to the path, keeps only names under
// it, applies the key policy to them, and every listed name reads back
// through skret_get.
func TestListReturnsRelativeNames(t *testing.T) {
	s, _, _ := pathedServer(t, "", Options{})
	text, isErr := toolText(t, toolCall(t, s, 2, "skret_list", `{}`))
	require.False(t, isErr, text)
	assert.Equal(t, `["ADMIN_SECRET","API_TOKEN","PUBLIC_URL","sub/NESTED_KEY"]`, text)

	text, isErr = toolText(t, toolCall(t, s, 3, "skret_list", `{"env":"dev"}`))
	require.False(t, isErr, text)
	assert.Equal(t, `["API_TOKEN","PUBLIC_URL"]`, text)

	s, _, _ = pathedServer(t, "  allowed_keys: [\"API_*\", \"PUBLIC_*\", \"sub/*\"]\n  denied_keys: [\"PUBLIC_*\"]\n", Options{})
	resp := toolCall(t, s, 4, "skret_list", `{}`)
	text, isErr = toolText(t, resp)
	require.False(t, isErr, text)
	assert.Equal(t, `["API_TOKEN","sub/NESTED_KEY"]`, text)
	for _, v := range pathedSecrets {
		assert.NotContains(t, marshalResp(t, resp), v)
	}
	var names []string
	require.NoError(t, json.Unmarshal([]byte(text), &names))
	for _, name := range names {
		_, isErr := toolText(t, toolCall(t, s, 5, "skret_get", mustJSON(map[string]string{"key": name})))
		assert.False(t, isErr, name)
	}
}

// The write tools resolve their key the same way: they store under the
// full name, answer with the relative name, and refuse a key outside the
// path or excluded by the key policy without touching the store.
func TestWriteToolsResolveKeysAgainstEnvironmentPath(t *testing.T) {
	s, _, dir := pathedServer(t, "  allow_write: true\n  denied_keys: [\"ADMIN_*\"]\n", Options{})
	secretsFile := filepath.Join(dir, ".secrets.shared.yaml")
	stored := func() map[string]string {
		raw, err := os.ReadFile(secretsFile)
		require.NoError(t, err)
		var f localFileShape
		require.NoError(t, yaml.Unmarshal(raw, &f))
		return f.Secrets
	}

	for _, tc := range []struct{ tool, args, want string }{
		{"skret_set", `{"key":"NEW_KEY","value":"new-1","confirm":true}`, "set NEW_KEY (env prod)"},
		{"skret_set", `{"key":"/myapp/prod/NEW_KEY","value":"new-2","confirm":true}`, "set NEW_KEY (env prod)"},
		{"skret_rotate", `{"key":"C:/Program Files/Git/myapp/prod/NEW_KEY","value":"new-3","confirm":true}`, "rotated NEW_KEY (env prod)"},
	} {
		text, isErr := toolText(t, toolCall(t, s, 2, tc.tool, tc.args))
		require.False(t, isErr, text)
		assert.Equal(t, tc.want, text)
	}
	assert.Equal(t, "new-3", stored()["/myapp/prod/NEW_KEY"])
	assert.NotContains(t, stored(), "NEW_KEY")

	text, isErr := toolText(t, toolCall(t, s, 3, "skret_delete", `{"key":"/myapp/prod/NEW_KEY","confirm":true}`))
	require.False(t, isErr, text)
	assert.Equal(t, "deleted NEW_KEY (env prod)", text)
	assert.NotContains(t, stored(), "/myapp/prod/NEW_KEY")

	before := stored()
	for _, tc := range []struct{ tool, args, want string }{
		{"skret_set", `{"key":"/myapp/dev/API_TOKEN","value":"hacked","confirm":true}`, `is outside the path /myapp/prod of environment "prod"`},
		{"skret_rotate", `{"key":"../dev/API_TOKEN","value":"hacked","confirm":true}`, `is outside the path /myapp/prod of environment "prod"`},
		{"skret_delete", `{"key":"/other/API_TOKEN","confirm":true}`, `is outside the path /myapp/prod of environment "prod"`},
		{"skret_set", `{"key":"/myapp/prod/ADMIN_SECRET","value":"hacked","confirm":true}`, `key "ADMIN_SECRET" is denied by mcp.denied_keys`},
		{"skret_delete", `{"key":"/myapp/prod/ADMIN_SECRET","confirm":true}`, `key "ADMIN_SECRET" is denied by mcp.denied_keys`},
	} {
		text, isErr := toolText(t, toolCall(t, s, 4, tc.tool, tc.args))
		require.True(t, isErr, "%s %s: %s", tc.tool, tc.args, text)
		assert.Contains(t, text, tc.want, tc.args)
		assert.NotContains(t, text, "hacked")
		assert.Equal(t, before, stored(), "%s %s must not touch the store", tc.tool, tc.args)
	}
}

// The session audit trail masks the relative name, so the bare and the full
// form of one key leave the same record.
func TestAuditMasksTheRelativeName(t *testing.T) {
	s, sink, _ := pathedServer(t, "", Options{})
	for _, key := range []string{"API_TOKEN", "/myapp/prod/API_TOKEN"} {
		_, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]string{"key": key})))
		require.False(t, isErr, key)
	}
	recs := sink.records(t)
	require.Len(t, recs, 2)
	for _, r := range recs {
		assert.Equal(t, []any{logging.Mask("API_TOKEN")}, r["keys"])
	}
	assert.NotContains(t, sink.String(), "/myapp/prod")
}

// --path overrides the path of every environment, and keys resolve against
// the override.
func TestPathOverrideScopesKeys(t *testing.T) {
	s, _, _ := pathedServer(t, "", Options{Path: "/myapp/dev"})
	text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", `{"key":"API_TOKEN"}`))
	require.False(t, isErr, text)
	assert.Equal(t, "dev-token-1", text)

	text, isErr = toolText(t, toolCall(t, s, 3, "skret_get", `{"key":"/myapp/prod/API_TOKEN"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, `is outside the path /myapp/dev of environment "prod"`)
	assert.NotContains(t, text, "prod-token-1")
}

// An environment whose configuration does not resolve is a tool error for
// a call that selects it.
func TestUnresolvableEnvironmentIsToolError(t *testing.T) {
	cfg := pathedConfig + "  broken:\n    provider: aws\n"
	dir := writeFixture(t, cfg, nil)
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", `{"key":"K","env":"broken"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, "failed to resolve configuration")
	assert.Contains(t, text, "path is required for aws provider")
}

// Key patterns are matched against names relative to the environment path,
// so a pattern no relative name can match, such as a full name or one with
// an empty, "." or ".." segment, would silently never apply. A denied
// pattern of that kind would leave the key it names readable, so the server
// refuses to start with it.
func TestUnmatchableKeyPatternFailsStartup(t *testing.T) {
	for _, tc := range []struct {
		field, pattern, key, env, hint string
	}{
		{"denied_keys", "/myapp/prod/ADMIN_SECRET", "ADMIN_SECRET", "prod", `write it as "ADMIN_SECRET"`},
		{"denied_keys", "/myapp/prod/*", "ADMIN_SECRET", "prod", `write it as "*"`},
		{"denied_keys", "/myapp/dev/API_*", "ADMIN_SECRET", "dev", `write it as "API_*"`},
		{"denied_keys", "/ADMIN_*", "ADMIN_SECRET", "dev", `without a leading "/"`},
		{"denied_keys", "./ADMIN_SECRET", "ADMIN_SECRET", "dev", `"." or ".." segments`},
		{"denied_keys", "sub/../ADMIN_SECRET", "ADMIN_SECRET", "dev", `"." or ".." segments`},
		{"denied_keys", "sub//NESTED_KEY", "sub/NESTED_KEY", "dev", "empty"},
		{"denied_keys", "/myapp/prod//NESTED_KEY", "sub/NESTED_KEY", "prod", `without a leading "/"`},
		{"allowed_keys", "/myapp/prod/API_TOKEN", "API_TOKEN", "prod", `write it as "API_TOKEN"`},
		{"allowed_keys", "API_TOKEN/", "API_TOKEN", "dev", "empty"},
	} {
		t.Run(tc.field+" "+tc.pattern, func(t *testing.T) {
			dir := pathedFixture(t, fmt.Sprintf("  %s: [%q]\n", tc.field, tc.pattern))
			s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
			if err == nil {
				_, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]string{"key": tc.key})))
				_ = s.Close()
				t.Fatalf("server started with mcp.%s [%q]; skret_get %s refused: %v", tc.field, tc.pattern, tc.key, isErr)
			}
			assert.Equal(t, skret.ExitConfigError, skret.ExitCode(err))
			assert.Contains(t, err.Error(), fmt.Sprintf("mcp.%s entry %q can never match a key of environment %q", tc.field, tc.pattern, tc.env))
			hint := skret.RemediationOf(err)
			assert.Contains(t, hint, "relative to the environment path")
			assert.Contains(t, hint, tc.hint)
		})
	}
}

// flatConfig declares a local environment without a path next to one with a
// path, so it can be scoped out with allowed_envs.
const flatConfig = `version: "1"
default_env: flat
environments:
  flat:
    provider: local
    file: .secrets.dev.yaml
  prod:
    provider: local
    file: .secrets.dev.yaml
    path: /myapp/prod
`

// Without an environment path key names are used as given, and a local
// store may hold names that begin with "/", so a pattern of that shape is
// kept for an environment without a path. The check covers only the
// environments the server may use whose configuration resolves.
func TestKeyPatternWithoutEnvironmentPathIsKept(t *testing.T) {
	secrets := map[string]string{"/legacy/TOKEN": "legacy-token-1", "PLAIN": "plain-1"}
	block := "mcp:\n  allowed_envs: [flat]\n  denied_keys: [\"/legacy/*\"]\n"
	dir := writeFixture(t, flatConfig+block, secrets)
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", `{"key":"/legacy/TOKEN"}`))
	require.True(t, isErr, "the denied pattern applies")
	assert.Contains(t, text, `key "/legacy/TOKEN" is denied by mcp.denied_keys`)
	text, isErr = toolText(t, toolCall(t, s, 3, "skret_get", `{"key":"PLAIN"}`))
	require.False(t, isErr, text)

	// prod is an aws environment without the path aws requires.
	broken := "version: \"1\"\ndefault_env: flat\nenvironments:\n  flat:\n    provider: local\n    file: .secrets.dev.yaml\n  prod:\n    provider: aws\n"
	dir = writeFixture(t, broken+"mcp:\n  denied_keys: [\"/legacy/*\"]\n", secrets)
	started, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
	require.NoError(t, err, "an environment that does not resolve serves no key")
	_ = started.Close()

	dir = writeFixture(t, flatConfig+block, secrets)
	_, err = New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard, Path: "/myapp/dev"})
	require.Error(t, err, "--path gives every environment a path")
	assert.Contains(t, err.Error(), `mcp.denied_keys entry "/legacy/*" can never match a key of environment "flat"`)
}

// fakeAccount stands in for a cloud store shared by every environment, such
// as one AWS account: secrets live under their full names, a lookup answers
// only to the exact full name, and List returns every name the account
// holds, so scoping a listing to the environment path is the server's job.
// It logs every provider call.
type fakeAccount struct {
	mu      sync.Mutex
	secrets map[string]string
	calls   []string
	opens   int
}

// open is the server's store constructor: it resolves the environment the
// way a skret client does and hands out a store over the account.
func (a *fakeAccount) open(cfg *config.Config) func(skret.Options) (secretStore, error) {
	return func(o skret.Options) (secretStore, error) {
		resolved, err := config.Resolve(cfg, config.ResolveOpts{Env: o.Env, Provider: o.Provider, Path: o.Path})
		if err != nil {
			return nil, err
		}
		a.mu.Lock()
		defer a.mu.Unlock()
		a.opens++
		return &fakeStore{acct: a, cfg: resolved}, nil
	}
}

func (a *fakeAccount) log(call string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, call)
}

func (a *fakeAccount) callLog() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.calls)
}

type fakeStore struct {
	acct *fakeAccount
	cfg  *config.ResolvedConfig
}

func (f *fakeStore) Get(_ context.Context, key string) (*provider.Secret, error) {
	f.acct.log("get " + key)
	f.acct.mu.Lock()
	defer f.acct.mu.Unlock()
	v, ok := f.acct.secrets[key]
	if !ok {
		return nil, fmt.Errorf("fake: get %q: %w", key, provider.ErrNotFound)
	}
	return &provider.Secret{Key: key, Value: v}, nil
}

func (f *fakeStore) List(context.Context) ([]*provider.Secret, error) {
	f.acct.log("list " + f.cfg.Path)
	f.acct.mu.Lock()
	defer f.acct.mu.Unlock()
	names := slices.Sorted(maps.Keys(f.acct.secrets))
	out := make([]*provider.Secret, 0, len(names))
	for _, n := range names {
		out = append(out, &provider.Secret{Key: n, Value: f.acct.secrets[n]})
	}
	return out, nil
}

func (f *fakeStore) Set(_ context.Context, key, value string, _ provider.SecretMeta) error {
	f.acct.log("set " + key)
	f.acct.mu.Lock()
	defer f.acct.mu.Unlock()
	f.acct.secrets[key] = value
	return nil
}

func (f *fakeStore) Delete(_ context.Context, key string) error {
	f.acct.log("delete " + key)
	f.acct.mu.Lock()
	defer f.acct.mu.Unlock()
	if _, ok := f.acct.secrets[key]; !ok {
		return fmt.Errorf("fake: delete %q: %w", key, provider.ErrNotFound)
	}
	delete(f.acct.secrets, key)
	return nil
}

func (f *fakeStore) Config() *config.ResolvedConfig    { return f.cfg }
func (f *fakeStore) Provider() provider.SecretProvider { return nil }
func (f *fakeStore) Close() error                      { return nil }

const awsLikeConfig = `version: "1"
default_env: prod
environments:
  dev:
    provider: aws
    path: /myapp/dev
    region: placeholder-region-1
  prod:
    provider: aws
    path: /myapp/prod
    region: placeholder-region-1
mcp:
  allow_write: true
  allowed_envs: [prod]
  denied_keys: ["ADMIN_*"]
`

// awsLikeServer serves the AWS-shaped project over a fake account; no real
// provider is ever constructed.
func awsLikeServer(t *testing.T) (*Server, *fakeAccount) {
	t.Helper()
	dir := writeFixture(t, awsLikeConfig, nil)
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	acct := &fakeAccount{secrets: maps.Clone(pathedSecrets)}
	s.openStore = acct.open(s.cfg)
	return s, acct
}

// The provider sees only full names under the environment path, and a call
// refused for its key or its environment never reaches it.
func TestProviderCallsUseFullNamesUnderThePath(t *testing.T) {
	s, acct := awsLikeServer(t)
	for _, tc := range []struct {
		tool, args string
		ok         bool
		calls      []string
	}{
		{"skret_get", `{"key":"API_TOKEN"}`, true, []string{"get /myapp/prod/API_TOKEN"}},
		{"skret_get", `{"key":"/myapp/prod/API_TOKEN"}`, true, []string{"get /myapp/prod/API_TOKEN"}},
		{"skret_get", `{"key":"C:/Program Files/Git/myapp/prod/API_TOKEN"}`, true, []string{"get /myapp/prod/API_TOKEN"}},
		{"skret_get", `{"key":"/myapp/dev/API_TOKEN"}`, false, nil},
		{"skret_get", `{"key":"../dev/API_TOKEN"}`, false, nil},
		{"skret_get", `{"key":"/myapp/prod/ADMIN_SECRET"}`, false, nil},
		{"skret_get", `{"key":"API_TOKEN","env":"dev"}`, false, nil},
		{"skret_set", `{"key":"NEW_KEY","value":"new-1","confirm":true}`, true, []string{"set /myapp/prod/NEW_KEY"}},
		{"skret_rotate", `{"key":"/myapp/prod/NEW_KEY","value":"new-2","confirm":true}`, true, []string{"set /myapp/prod/NEW_KEY"}},
		{"skret_delete", `{"key":"NEW_KEY","confirm":true}`, true, []string{"delete /myapp/prod/NEW_KEY"}},
		{"skret_set", `{"key":"/myapp/dev/API_TOKEN","value":"hacked","confirm":true}`, false, nil},
		{"skret_rotate", `{"key":"/other/API_TOKEN","value":"hacked","confirm":true}`, false, nil},
		{"skret_delete", `{"key":"/myapp/prod/ADMIN_SECRET","confirm":true}`, false, nil},
		{"skret_list", `{}`, true, []string{"list /myapp/prod"}},
	} {
		before := len(acct.callLog())
		text, isErr := toolText(t, toolCall(t, s, 2, tc.tool, tc.args))
		assert.Equal(t, !tc.ok, isErr, "%s %s: %s", tc.tool, tc.args, text)
		var calls []string
		calls = append(calls, acct.callLog()[before:]...)
		assert.Equal(t, tc.calls, calls, "%s %s", tc.tool, tc.args)
		if tc.tool == "skret_list" {
			assert.Equal(t, `["API_TOKEN","PUBLIC_URL","sub/NESTED_KEY"]`, text)
		}
	}
	assert.Equal(t, 1, acct.opens, "only the prod store was opened")
	assert.Equal(t, "dev-token-1", acct.secrets["/myapp/dev/API_TOKEN"])
	assert.Equal(t, "other-token-1", acct.secrets["/other/API_TOKEN"])
	assert.Equal(t, "prod-admin-1", acct.secrets["/myapp/prod/ADMIN_SECRET"])
}
