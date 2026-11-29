package oci

import (
	"context"
	"sort"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/secrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/n24q02m/skret/internal/config"
	"github.com/n24q02m/skret/internal/exec"
)

// newPathProvider builds a provider over mocks configured with path and
// seeded with secrets stored under several paths of one vault.
func newPathProvider(t *testing.T, path string) *Provider {
	t.Helper()
	sm := &mockSecretsClient{byName: map[string]secrets.SecretBundle{}, byVersion: map[string]map[int64]secrets.SecretBundle{}}
	vm := &mockVaultsClient{versionsByOCID: map[string][]int64{}, bundlesByOCID: map[string]map[int64]secrets.SecretBundle{}}
	p := NewWithClients(sm, vm, path, "ocid1.compartment.oc1..c", "ocid1.vault.oc1..v", "ocid1.key.oc1..k")
	for name, value := range map[string]string{
		"myapp-prod_DB_URL":      "db-value",
		"myapp-prod_sub-API-KEY": "api-value",
		"myapp-prodx_NOTE":       "prodx-value",
		"myapp_prod-NOTE":        "parent-value",
		"other_KEY":              "other-value",
	} {
		addSecret(t, p, sm, vm, name, 1, value)
	}
	return p
}

// The CLI lists under the resolved path, reads a listed key back through
// config.ResolveKey and names each env/run variable with exec.KeyToEnvName.
// OCI decodes every listed name into a key under the path, so each listed
// key resolves to itself, reads its own secret and names a variable
// without the path in it, for each spelling of the path the config accepts.
func TestPathScopedList_KeysResolveBackToTheirSecret(t *testing.T) {
	for _, raw := range []string{"/myapp/prod", "/myapp/prod/", "myapp/prod"} {
		t.Run(raw, func(t *testing.T) {
			ctx := context.Background()
			path := config.NormalizeSSMPath(raw)
			p := newPathProvider(t, path)

			secrets, err := p.List(ctx, path)
			require.NoError(t, err)
			got := make(map[string]string, len(secrets))
			for _, s := range secrets {
				got[s.Key] = s.Value
			}
			want := map[string]string{"/myapp/prod/DB_URL": "db-value", "/myapp/prod/sub-API-KEY": "api-value"}
			assert.Equal(t, want, got)

			names, err := p.ListNames(ctx, path)
			require.NoError(t, err)
			sort.Strings(names)
			assert.Equal(t, []string{"/myapp/prod/DB_URL", "/myapp/prod/sub-API-KEY"}, names)

			envNames := map[string]string{"/myapp/prod/DB_URL": "DB_URL", "/myapp/prod/sub-API-KEY": "SUB_API_KEY"}
			for _, key := range names {
				resolved, mangled := config.ResolveKey(path, key)
				assert.False(t, mangled, key)
				assert.Equal(t, key, resolved, "a listed key resolves to itself")
				read, err := p.Get(ctx, resolved)
				require.NoError(t, err, key)
				assert.Equal(t, want[key], read.Value, key)
				assert.Equal(t, envNames[key], exec.KeyToEnvName(key, path), key)
			}

			for leaf, value := range map[string]string{"DB_URL": "db-value", "sub/API-KEY": "api-value", "sub-API-KEY": "api-value"} {
				resolved, _ := config.ResolveKey(path, leaf)
				read, err := p.Get(ctx, resolved)
				require.NoError(t, err, leaf)
				assert.Equal(t, value, read.Value, leaf)
			}
		})
	}
}

// The root path lists every name as stored, and each one reads back.
func TestPathScopedList_RootListsStoredNames(t *testing.T) {
	ctx := context.Background()
	p := newPathProvider(t, "/")
	names, err := p.ListNames(ctx, "/")
	require.NoError(t, err)
	sort.Strings(names)
	assert.Equal(t, []string{"myapp-prod_DB_URL", "myapp-prod_sub-API-KEY", "myapp-prodx_NOTE", "myapp_prod-NOTE", "other_KEY"}, names)
	for _, key := range names {
		resolved, _ := config.ResolveKey("/", key)
		_, err := p.Get(ctx, resolved)
		require.NoError(t, err, key)
	}
}
