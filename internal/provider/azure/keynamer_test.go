package azure_test

import (
	"context"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/n24q02m/skret/internal/provider"
	skazure "github.com/n24q02m/skret/internal/provider/azure"
)

// keyNamer is the optional provider interface that names the secret a key
// reaches.
type keyNamer interface {
	CanonicalKey(key string) (string, error)
}

func namerOf(t *testing.T, p provider.SecretProvider) keyNamer {
	t.Helper()
	n, ok := p.(keyNamer)
	require.True(t, ok, "the azure provider names the secret a key reaches")
	return n
}

// nameRecorder records the vault name every GetSecret call asks for.
type nameRecorder struct {
	*fakeVault
	names []string
}

func (r *nameRecorder) GetSecret(ctx context.Context, name, version string, opts *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	r.names = append(r.names, name)
	return r.fakeVault.GetSecret(ctx, name, version, opts)
}

// Every spelling of a key that reads one Key Vault secret has one
// canonical name: the vault name the read asks for, case folded, with the
// sanitized path prefix cut and the configured path put in front, so the
// name is relative to that path the way a hierarchical key is. A name List
// returns has the canonical name of the keys that read it.
func TestCanonicalKeyIsTheVaultNameTheReadAsksFor(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		path, prefix, want string
		listed             bool
	}{
		{path: "/myapp-prod-", prefix: "myapp-prod-", want: "/myapp-prod-/db-password", listed: true},
		{path: "", prefix: "", want: "db-password", listed: true},
		{path: "/myapp/prod", prefix: "myapp-prod-", want: "/myapp/prod/db-password"},
		// A path with no character Key Vault keeps adds nothing to a name.
		{path: "/_", prefix: "", want: "/_/db-password"},
	} {
		t.Run("path="+tc.path, func(t *testing.T) {
			vault := &nameRecorder{fakeVault: newFakeVault(map[string][]string{tc.prefix + "DB-PASSWORD": {"v1"}})}
			p := skazure.NewWithClient(vault, tc.path)
			namer := namerOf(t, p)
			root := strings.TrimRight(tc.path, "/")
			for _, spelling := range []string{"DB_PASSWORD", "DB-PASSWORD", "DB.PASSWORD", "db-password", "DB__PASSWORD"} {
				key := spelling
				if root != "" {
					key = root + "/" + spelling
				}
				vault.names = nil
				_, _ = p.Get(ctx, key)
				require.Len(t, vault.names, 1, key)
				read := vault.names[0]
				assert.True(t, strings.EqualFold(tc.prefix+"DB-PASSWORD", read), "%s reads %s", key, read)

				got, err := namer.CanonicalKey(key)
				require.NoError(t, err, key)
				want := strings.TrimPrefix(strings.ToLower(read), tc.prefix)
				if root != "" {
					want = root + "/" + want
				}
				assert.Equal(t, want, got, key)
				assert.Equal(t, tc.want, got, key)
			}
			if !tc.listed {
				return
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

// A key that reaches no secret under the configured path has a canonical
// name outside that path, so a caller scoping names to the path drops it,
// and a key Key Vault cannot hold is an error, where Get reads it as
// absent.
func TestCanonicalKeyOutsideThePathAndInvalidKeys(t *testing.T) {
	p := skazure.NewWithClient(newFakeVault(nil), "/myapp-prod-")
	namer := namerOf(t, p)
	for key, want := range map[string]string{
		"/myapp-prod-/-":     "myapp-prod",
		"/myapp-prod-/--":    "myapp-prod",
		"/other-app/DB_URL":  "other-app-db-url",
		"/myapp-prodDB_URL":  "myapp-proddb-url",
		"/MYAPP-PROD-DB_URL": "/myapp-prod-/db-url",
	} {
		got, err := namer.CanonicalKey(key)
		require.NoError(t, err, key)
		assert.Equal(t, want, got, key)
	}

	for _, key := range []string{"", "/", "___", "/_./"} {
		_, err := namer.CanonicalKey(key)
		require.Error(t, err, "%q", key)
		_, getErr := p.Get(context.Background(), key)
		require.ErrorIs(t, getErr, provider.ErrNotFound, "%q", key)
	}
}

// Key Vault keeps a secret under the sanitized key whatever path the
// provider is configured with, and compares names case-insensitively, so
// the stored name of a key is the vault name the read asks for, case
// folded, under every path.
func TestStoredNameIsTheVaultNameTheReadAsksFor(t *testing.T) {
	ctx := context.Background()
	for _, path := range []string{"", "/myapp/prod", "/other"} {
		vault := &nameRecorder{fakeVault: newFakeVault(nil)}
		p := skazure.NewWithClient(vault, path)
		namer, ok := p.(provider.KeyNamer)
		require.True(t, ok)
		for _, key := range []string{"/myapp/prod/DB_PASSWORD", "myapp-prod-db-password", "MYAPP.PROD.DB.PASSWORD"} {
			vault.names = nil
			_, _ = p.Get(ctx, key)
			require.Len(t, vault.names, 1, key)
			got, err := namer.StoredName("/unrelated", key)
			require.NoError(t, err, key)
			assert.Equal(t, strings.ToLower(vault.names[0]), got, "%s %s", path, key)
			assert.Equal(t, "myapp-prod-db-password", got, "%s %s", path, key)
		}
		_, err := namer.StoredName(path, "___")
		require.Error(t, err)
	}
}
