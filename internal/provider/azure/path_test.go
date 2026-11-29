package azure_test

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/n24q02m/skret/internal/config"
	"github.com/n24q02m/skret/internal/exec"
	"github.com/n24q02m/skret/internal/provider"
	skazure "github.com/n24q02m/skret/internal/provider/azure"
)

// foldingVault reads names case-insensitively, as Key Vault compares secret
// names, so a key spelled in another case reads the stored secret.
type foldingVault struct{ *fakeVault }

func (v foldingVault) GetSecret(ctx context.Context, name, version string, opts *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	for stored := range v.secrets {
		if strings.EqualFold(stored, name) {
			name = stored
			break
		}
	}
	return v.fakeVault.GetSecret(ctx, name, version, opts)
}

func pathSeed() map[string][]string {
	return map[string][]string{
		"myapp-prod-DB-URL":  {"db-value"},
		"MyApp-Prod-API-KEY": {"api-value"},
		"myapp-prodx-NOTE":   {"prodx-value"},
		"myapp-NOTE":         {"parent-value"},
		"other-KEY":          {"other-value"},
	}
}

func pathVault() foldingVault { return foldingVault{newFakeVault(pathSeed())} }

func listedValues(t *testing.T, secrets []*provider.Secret) map[string]string {
	t.Helper()
	got := make(map[string]string, len(secrets))
	for _, s := range secrets {
		got[s.Key] = s.Value
	}
	return got
}

// The CLI lists under the resolved path and reads a listed key back through
// config.ResolveKey, and env/run name each variable with exec.KeyToEnvName.
// Every listed key must therefore lie under the path, resolve to itself,
// read its own secret and name a variable without the path in it, for each
// spelling of the path the config accepts.
func TestPathScopedList_KeysResolveBackToTheirSecret(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		root string
	}{
		{"/myapp/prod", "/myapp/prod"},
		{"/myapp/prod/", "/myapp/prod"},
		{"myapp/prod", "/myapp/prod"},
		{"myapp-prod-", "/myapp-prod-"},
		{"/myapp-prod-", "/myapp-prod-"},
		{"/MyApp/Prod", "/MyApp/Prod"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			ctx := context.Background()
			path := config.NormalizeSSMPath(tc.raw)
			p := skazure.NewWithClient(pathVault(), path)

			secrets, err := p.List(ctx, path)
			require.NoError(t, err)
			want := map[string]string{
				tc.root + "/DB-URL":  "db-value",
				tc.root + "/API-KEY": "api-value",
			}
			assert.Equal(t, want, listedValues(t, secrets))

			names, err := p.ListNames(ctx, path)
			require.NoError(t, err)
			wantNames := []string{tc.root + "/API-KEY", tc.root + "/DB-URL"}
			sort.Strings(names)
			assert.Equal(t, wantNames, names, "ListNames names the keys List returns")

			fromEmpty, err := p.List(ctx, "")
			require.NoError(t, err)
			assert.Equal(t, want, listedValues(t, fromEmpty), "an empty prefix lists under the configured path")

			envNames := map[string]string{tc.root + "/DB-URL": "DB_URL", tc.root + "/API-KEY": "API_KEY"}
			for _, key := range names {
				resolved, mangled := config.ResolveKey(path, key)
				assert.False(t, mangled, key)
				assert.Equal(t, key, resolved, "a listed key resolves to itself")
				got, err := p.Get(ctx, resolved)
				require.NoError(t, err, key)
				assert.Equal(t, want[key], got.Value, key)
				assert.Equal(t, envNames[key], exec.KeyToEnvName(key, path), key)
			}

			for leaf, value := range map[string]string{"DB_URL": "db-value", "API_KEY": "api-value", "DB-URL": "db-value"} {
				resolved, _ := config.ResolveKey(path, leaf)
				got, err := p.Get(ctx, resolved)
				require.NoError(t, err, leaf)
				assert.Equal(t, value, got.Value, leaf)
			}
		})
	}
}

// A path without a trailing dash still scopes to whole name segments: the
// stored prefix is the sanitized path and a dash, so /myapp holds the
// myapp-* names and nothing that merely starts with the letters myapp.
func TestPathScopedList_ParentPath(t *testing.T) {
	seed := pathSeed()
	seed["myappx-KEY"] = []string{"myappx-value"}
	p := skazure.NewWithClient(foldingVault{newFakeVault(seed)}, "/myapp")
	names, err := p.ListNames(context.Background(), "/myapp")
	require.NoError(t, err)
	sort.Strings(names)
	assert.Equal(t, []string{"/myapp/NOTE", "/myapp/Prod-API-KEY", "/myapp/prod-DB-URL", "/myapp/prodx-NOTE"}, names)
	assert.Equal(t, "PROD_DB_URL", exec.KeyToEnvName("/myapp/prod-DB-URL", "/myapp"))
}

// The root path lists every name as stored, as before.
func TestPathScopedList_RootListsStoredNames(t *testing.T) {
	for _, path := range []string{"", "/"} {
		p := skazure.NewWithClient(pathVault(), path)
		names, err := p.ListNames(context.Background(), path)
		require.NoError(t, err, path)
		sort.Strings(names)
		assert.Equal(t, []string{"MyApp-Prod-API-KEY", "myapp-NOTE", "myapp-prod-DB-URL", "myapp-prodx-NOTE", "other-KEY"}, names, path)
	}
}

// A path with no character Key Vault keeps adds nothing to a stored name
// (CanonicalKey reads every name as under it), so it lists every name
// under the path, and each listed key reads its secret.
func TestPathScopedList_PathWithoutStoredCharacters(t *testing.T) {
	ctx := context.Background()
	p := skazure.NewWithClient(pathVault(), "/_")
	secrets, err := p.List(ctx, "/_")
	require.NoError(t, err)
	got := listedValues(t, secrets)
	assert.Len(t, got, 5)
	assert.Equal(t, "db-value", got["/_/myapp-prod-DB-URL"])
	for key, value := range got {
		read, err := p.Get(ctx, key)
		require.NoError(t, err, key)
		assert.Equal(t, value, read.Value, key)
	}
}

// A secret named exactly as the stored prefix has no name under the path
// and is not listed, so no empty key reaches env or run.
func TestPathScopedList_SkipsTheBarePrefixName(t *testing.T) {
	v := newFakeVault(map[string][]string{"myapp-prod-": {"bare"}, "myapp-prod-A": {"a"}})
	p := skazure.NewWithClient(v, "/myapp/prod")
	names, err := p.ListNames(context.Background(), "/myapp/prod")
	require.NoError(t, err)
	assert.Equal(t, []string{"/myapp/prod/A"}, names)
	secrets, err := p.List(context.Background(), "/myapp/prod")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"/myapp/prod/A": "a"}, listedValues(t, secrets))
}

// watch fingerprints the names under the path: a write to a key under the
// path changes it, a write outside the path does not.
func TestPathScopedFingerprint(t *testing.T) {
	ctx := context.Background()
	const path = "/myapp/prod"
	p := skazure.NewWithClient(pathVault(), path)

	before, err := p.Fingerprint(ctx, path)
	require.NoError(t, err)

	require.NoError(t, p.Set(ctx, "other-KEY", "other-2", provider.SecretMeta{}))
	outside, err := p.Fingerprint(ctx, path)
	require.NoError(t, err)
	assert.Equal(t, before, outside, "a write outside the path leaves the fingerprint")

	key, _ := config.ResolveKey(path, "DB_URL")
	require.NoError(t, p.Set(ctx, key, "db-2", provider.SecretMeta{}))
	inside, err := p.Fingerprint(ctx, path)
	require.NoError(t, err)
	assert.NotEqual(t, before, inside, "a write under the path changes the fingerprint")
}
