package gcp_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/n24q02m/skret/internal/provider"
)

// keyNamer is the optional provider interface that names the secret a key
// reaches.
type keyNamer interface {
	CanonicalKey(key string) (string, error)
}

func namerOf(t *testing.T, p provider.SecretProvider) keyNamer {
	t.Helper()
	n, ok := p.(keyNamer)
	require.True(t, ok, "the gcp provider names the secret a key reaches")
	return n
}

// Every spelling of a key that reads one GCP secret has one canonical
// name: the secret id the read asks for, which is also the key List
// returns for that secret.
func TestCanonicalKeyIsTheSecretIDTheReadAsksFor(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP()
	f.seed("DB_PASSWORD", 1, nil, nil, nil)
	p := newProvider(f)
	namer := namerOf(t, p)
	for _, key := range []string{"/DB_PASSWORD", "DB_PASSWORD"} {
		f.accessReqs = nil
		s, err := p.Get(ctx, key)
		require.NoError(t, err, key)
		assert.Equal(t, "v1", s.Value, key)
		require.Len(t, f.accessReqs, 1, key)
		id := strings.TrimSuffix(strings.TrimPrefix(f.accessReqs[0].GetName(), secretPrefix), "/versions/latest")

		got, err := namer.CanonicalKey(key)
		require.NoError(t, err, key)
		assert.Equal(t, id, got, key)
		assert.Equal(t, "DB_PASSWORD", got, key)
	}

	listed, err := p.List(ctx, "")
	require.NoError(t, err)
	require.Len(t, listed, 1)
	got, err := namer.CanonicalKey(listed[0].Key)
	require.NoError(t, err)
	assert.Equal(t, "DB_PASSWORD", got, "listed %s", listed[0].Key)
}

// A key that is no valid secret id is an error, as Get refuses it.
func TestCanonicalKeyInvalidKeys(t *testing.T) {
	p := newProvider(newFakeGCP())
	namer := namerOf(t, p)
	for _, key := range []string{"/", "app/db", "/myapp/prod/DB_PASSWORD", "DB.PASSWORD"} {
		_, err := namer.CanonicalKey(key)
		require.Error(t, err, "%q", key)
		_, getErr := p.Get(context.Background(), key)
		require.Error(t, getErr, "%q", key)
	}
}

// A secret is stored under the secret id of its key; the path argument
// changes nothing, as a gcp environment has no path, and a key that is no
// valid secret id is refused.
func TestStoredNameIsTheSecretID(t *testing.T) {
	namer, ok := newProvider(newFakeGCP()).(provider.KeyNamer)
	require.True(t, ok)
	for _, path := range []string{"", "/", "/myapp/prod"} {
		for _, key := range []string{"/DB_PASSWORD", "DB_PASSWORD"} {
			got, err := namer.StoredName(path, key)
			require.NoError(t, err, "%s %s", path, key)
			assert.Equal(t, "DB_PASSWORD", got, "%s %s", path, key)
		}
		_, err := namer.StoredName(path, "/myapp/prod/DB_PASSWORD")
		require.Error(t, err, path)
	}
}
