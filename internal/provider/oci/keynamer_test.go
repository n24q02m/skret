package oci

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keyNamer is the optional provider interface that names the secret a key
// reaches.
type keyNamer interface {
	CanonicalKey(key string) (string, error)
}

func namerOf(t *testing.T, p *Provider) keyNamer {
	t.Helper()
	n, ok := any(p).(keyNamer)
	require.True(t, ok, "the oci provider names the secret a key reaches")
	return n
}

// Every spelling of a key that reads one OCI secret has one canonical
// name: the key the secret name the read asks for decodes to under the
// configured path, which is also the key List returns for that secret.
func TestCanonicalKeyIsTheSecretNameTheReadAsksFor(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		path, stored, want string
		keys               []string
	}{
		{
			path: "/myapp/prod", stored: "myapp-prod_sub-X", want: "/myapp/prod/sub-X",
			keys: []string{"/myapp/prod/sub/X", "/myapp/prod/sub-X", "sub/X", "sub-X"},
		},
		{
			path: "", stored: "DB_PASSWORD", want: "DB_PASSWORD",
			keys: []string{"/DB_PASSWORD", "DB_PASSWORD"},
		},
	} {
		t.Run("path="+tc.path, func(t *testing.T) {
			_, sm, vm := newTestProvider()
			p := NewWithClients(sm, vm, tc.path, "ocid1.compartment.oc1..c", "ocid1.vault.oc1..v", "ocid1.key.oc1..k")
			addSecret(t, p, sm, vm, tc.stored, 1, "v1")
			namer := namerOf(t, p)
			for _, key := range tc.keys {
				sm.calls = nil
				s, err := p.Get(ctx, key)
				require.NoError(t, err, key)
				assert.Equal(t, "v1", s.Value, key)
				require.Equal(t, []string{"GetSecretBundleByName:" + tc.stored + "@0"}, sm.calls, key)

				got, err := namer.CanonicalKey(key)
				require.NoError(t, err, key)
				want, ok := secretKeyFor(tc.path, tc.stored)
				require.True(t, ok)
				assert.Equal(t, want, got, key)
				assert.Equal(t, tc.want, got, key)
			}

			listed, err := p.List(ctx, "")
			require.NoError(t, err)
			require.Len(t, listed, 1)
			got, err := namer.CanonicalKey(listed[0].Key)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got, "listed %s", listed[0].Key)
		})
	}
}

// A key the provider cannot store, or one outside the configured path, is
// an error, as Get refuses it.
func TestCanonicalKeyInvalidKeys(t *testing.T) {
	p, _, _ := newTestProvider()
	namer := namerOf(t, p)
	for _, key := range []string{"", "/myapp/prod", "/myapp/prod/", "/other/KEY", "/myapp/prod/BAD KEY"} {
		_, err := namer.CanonicalKey(key)
		require.Error(t, err, "%q", key)
		_, getErr := p.Get(context.Background(), key)
		require.Error(t, getErr, "%q", key)
	}
}

// The stored name of a key under a path is the secret name a provider
// configured with that path reads for it, whatever path the provider
// asked has, so keys of environments with different paths on one vault
// compare by it: the key myapp-prod_X under the root path and the key X
// under /myapp/prod name one secret, while the key prod/X under /myapp
// names another.
func TestStoredNameIsTheSecretNameTheReadUnderThatPathAsksFor(t *testing.T) {
	ctx := context.Background()
	asked, _, _ := newTestProvider()
	for _, tc := range []struct{ path, key, stored string }{
		{path: "", key: "myapp-prod_X", stored: "myapp-prod_X"},
		{path: "/", key: "/myapp-prod_X", stored: "myapp-prod_X"},
		{path: "/myapp/prod", key: "/myapp/prod/X", stored: "myapp-prod_X"},
		{path: "/myapp/prod/", key: "X", stored: "myapp-prod_X"},
		{path: "//myapp/prod", key: "//myapp/prod/X", stored: "myapp-prod_X"},
		{path: "/myapp", key: "/myapp/prod/X", stored: "myapp_prod-X"},
		{path: "/myapp_prod", key: "/myapp_prod/X", stored: "myapp_prod_X"},
	} {
		_, sm, vm := newTestProvider()
		p := NewWithClients(sm, vm, tc.path, "ocid1.compartment.oc1..c", "ocid1.vault.oc1..v", "ocid1.key.oc1..k")
		addSecret(t, p, sm, vm, tc.stored, 1, "v1")
		sm.calls = nil
		_, err := p.Get(ctx, tc.key)
		require.NoError(t, err, "%s %s", tc.path, tc.key)
		require.Equal(t, []string{"GetSecretBundleByName:" + tc.stored + "@0"}, sm.calls, "%s %s", tc.path, tc.key)

		got, err := asked.StoredName(tc.path, tc.key)
		require.NoError(t, err, "%s %s", tc.path, tc.key)
		assert.Equal(t, tc.stored, got, "%s %s", tc.path, tc.key)
	}
	for _, tc := range []struct{ path, key string }{{"/myapp/prod", "/other/X"}, {"", "BAD KEY"}, {"/myapp/prod", ""}} {
		_, err := asked.StoredName(tc.path, tc.key)
		require.Error(t, err, "%s %q", tc.path, tc.key)
	}
}
