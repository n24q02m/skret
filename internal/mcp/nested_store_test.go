package mcp

import (
	"io"
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/n24q02m/skret/internal/config"
	"github.com/n24q02m/skret/internal/provider"
	"github.com/n24q02m/skret/internal/provider/azure"
	"github.com/n24q02m/skret/internal/provider/gcp"
	"github.com/n24q02m/skret/internal/provider/oci"
)

// Nested paths judged by the names a store keeps ------------------------------
//
// A secret belongs to the environment whose keys the store keeps it under,
// which is not always a matter of one path lying under another: OCI Vault
// joins a path token and a key with "_", Key Vault folds case and rewrites
// separators. The tests below pair environments on each provider by the
// names its store keeps.

// ociFields are the fields of an OCI environment after provider and path.
const ociFields = `    compartment_id: ocid1.compartment.oc1..placeholder
    vault_id: ocid1.vault.oc1..placeholder
    key_id: ocid1.key.oc1..placeholder
`

// ociServer serves cfgYAML with every environment on v.
func ociServer(t *testing.T, cfgYAML string, v *ociVault) *Server {
	t.Helper()
	return providerServer(t, cfgYAML, func(r *config.ResolvedConfig) provider.SecretProvider {
		return oci.NewWithClients(v, v, r.Path, r.CompartmentID, r.VaultID, r.KeyID)
	})
}

// OCI Vault stores a key of an environment whose path is /myapp/prod as
// myapp-prod_ followed by the key, and a key of an environment whose path
// is "/" under the key itself, so the root environment's key
// myapp-prod_ADMIN_SECRET is prod's ADMIN_SECRET. It is refused there,
// while myapp-prod-NOTE, which prod cannot name, is the root's own secret
// and is served.
func TestOCIRootPathEnvironmentRefusesTheSecretsOfAnInnerPath(t *testing.T) {
	v := &ociVault{secrets: map[string]string{
		"myapp-prod_ADMIN_SECRET": "oci-admin-1",
		"myapp-prod_API_TOKEN":    "oci-token-1",
		"myapp-prod-NOTE":         "oci-note-1",
		"TOP_TOKEN":               "oci-top-1",
	}}
	s := ociServer(t, `version: "1"
default_env: all
environments:
  all:
    provider: oci
    path: /
`+ociFields+`  prod:
    provider: oci
    path: /myapp/prod
`+ociFields+`mcp:
  allow_write: true
  allowed_envs: [all]
`, v)

	for _, key := range []string{"myapp-prod_ADMIN_SECRET", "/myapp-prod_ADMIN_SECRET", "myapp-prod_API_TOKEN"} {
		for _, c := range keyCalls(key) {
			text, isErr := toolText(t, toolCall(t, s, 2, c[0], c[1]))
			require.True(t, isErr, "%s %q: %s", c[0], key, text)
			assert.Contains(t, text, `lies under the path /myapp/prod of environment "prod"`, "%s %q", c[0], key)
			assert.NotContains(t, text, "oci-admin-1")
			assert.NotContains(t, text, "oci-token-1")
		}
	}
	assert.Empty(t, v.reachedNames(), "no refused key reached the vault")

	for key, want := range map[string]string{"myapp-prod-NOTE": "oci-note-1", "TOP_TOKEN": "oci-top-1"} {
		text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", mustJSON(map[string]any{"key": key})))
		require.False(t, isErr, "%s: %s", key, text)
		assert.Equal(t, want, text, key)
	}
	assert.Equal(t, []string{"TOP_TOKEN", "myapp-prod-NOTE"}, listNames(t, s, `{}`))
	text, isErr := toolText(t, toolCall(t, s, 4, "skret_get", `{"key":"API_TOKEN","env":"prod"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, "is not permitted by mcp.allowed_envs")
}

// Under a path other than "/", OCI Vault joins the path token and the key
// with "_" and writes "/" inside the key as "-". The keys of /myapp/prod
// (myapp-prod_X) are then no secret of /myapp, whose key prod/X is stored
// as myapp_prod-X, but every key of /myapp_prod (myapp_prod_X) is one: the
// /myapp key prod_X.
func TestOCIPathsJudgedByTheSecretNamesTheyShare(t *testing.T) {
	v := &ociVault{secrets: map[string]string{
		"myapp_prod-API_TOKEN":     "oci-outer-token-1",
		"myapp-prod_API_TOKEN":     "oci-prod-token-1",
		"myapp_prod_ADMIN_SECRET":  "oci-under-admin-1",
		"myapp_prod_API_TOKEN":     "oci-under-token-1",
		"myapp_production_API_KEY": "oci-outer-key-1",
	}}
	s := ociServer(t, `version: "1"
default_env: outer
environments:
  outer:
    provider: oci
    path: /myapp
`+ociFields+`  prod:
    provider: oci
    path: /myapp/prod
`+ociFields+`  under:
    provider: oci
    path: /myapp_prod
`+ociFields+`mcp:
  allowed_envs: [outer, prod, under]
  denied_keys: ["ADMIN_*"]
`, v)

	for _, key := range []string{"prod_ADMIN_SECRET", "/myapp/prod_ADMIN_SECRET", "prod_API_TOKEN"} {
		text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]any{"key": key})))
		require.True(t, isErr, "%q: %s", key, text)
		assert.Contains(t, text, `lies under the path /myapp_prod of environment "under"`, key)
		assert.NotContains(t, text, "oci-under-")
	}
	assert.Empty(t, v.reachedNames(), "no refused key reached the vault")

	for key, want := range map[string]string{
		"prod/API_TOKEN":     "oci-outer-token-1",
		"prod-API_TOKEN":     "oci-outer-token-1",
		"production_API_KEY": "oci-outer-key-1",
	} {
		text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", mustJSON(map[string]any{"key": key})))
		require.False(t, isErr, "%s: %s", key, text)
		assert.Equal(t, want, text, key)
	}
	assert.Equal(t, []string{"prod-API_TOKEN", "production_API_KEY"}, listNames(t, s, `{}`))

	text, isErr := toolText(t, toolCall(t, s, 4, "skret_get", `{"key":"API_TOKEN","env":"prod"}`))
	require.False(t, isErr, text)
	assert.Equal(t, "oci-prod-token-1", text)
	text, isErr = toolText(t, toolCall(t, s, 5, "skret_get", `{"key":"ADMIN_SECRET","env":"under"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, "is denied by mcp.denied_keys")
}

// Where an environment's secrets live is known from its provider and path
// alone, so an environment whose configuration is incomplete still holds
// its path: the outer environment refuses the keys under it.
func TestIncompleteInnerEnvironmentStillHoldsItsPath(t *testing.T) {
	dir := writeFixture(t, `version: "1"
default_env: prod
environments:
  prod:
    provider: local
    file: .secrets.dev.yaml
    path: /myapp/prod
  eu:
    provider: local
    path: /myapp/prod/eu
mcp:
  allowed_envs: [prod]
`, nestedSecrets)
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	for _, key := range []string{"eu/ADMIN_SECRET", "/myapp/prod/eu/API_TOKEN"} {
		text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]any{"key": key})))
		require.True(t, isErr, "%q: %s", key, text)
		assert.Contains(t, text, `lies under the path /myapp/prod/eu of environment "eu"`, key)
		assert.NotContains(t, text, "eu-admin-1")
		assert.NotContains(t, text, "eu-token-1")
	}
	assert.Empty(t, storeReads(t, dir), "no refused key reached the store")
	assert.Equal(t, []string{"API_TOKEN", "europe/KEY", "sub/NESTED_KEY"}, listNames(t, s, `{}`))
}

// nestedStore is one provider's store for the provider matrix below: an
// inner environment at app/env holds ADMIN_SECRET and API_TOKEN, and the
// root environment, whose path is "/", holds a secret whose name only
// begins like theirs and one more.
type nestedStore struct {
	fields string // the environment fields after provider and path
	// paths maps each spelling of the inner path to the path refusals name.
	paths map[string]string
	// denied is the denied_keys entry for ADMIN_* in the provider's names.
	denied string
	// refused are keys of the root environment that name an inner secret;
	// innerNames are the stored names of the inner secrets.
	refused, innerNames []string
	served              map[string]string // root key -> value
	list                []string          // skret_list of the root environment
	open                func(t *testing.T, cfg string) (*Server, func() []string)
}

const (
	innerAdminValue = "inner-admin-1"
	innerTokenValue = "inner-token-1"
	rootAlikeValue  = "root-alike-1"
	rootTopValue    = "root-top-1"
)

func nestedStores() map[string]nestedStore {
	rooted := map[string]string{"/app/env": "/app/env", "/app/env/": "/app/env", "app/env": "/app/env"}
	with := func(extra, shown string) map[string]string {
		paths := maps.Clone(rooted)
		paths[extra] = shown
		return paths
	}
	return map[string]nestedStore{
		"aws": {
			fields: "    region: placeholder-region-1\n", paths: rooted, denied: "ADMIN_*",
			refused:    []string{"/app/env/ADMIN_SECRET", "/app/env/API_TOKEN"},
			innerNames: []string{"/app/env/ADMIN_SECRET", "/app/env/API_TOKEN"},
			served:     map[string]string{"/app/envoy/NOTE": rootAlikeValue, "TOP_TOKEN": rootTopValue, "/TOP_TOKEN": rootTopValue},
			list:       []string{"/app/envoy/NOTE", "TOP_TOKEN"},
			open: func(t *testing.T, cfg string) (*Server, func() []string) {
				svc := &ssmService{params: map[string][]string{
					"/app/env/ADMIN_SECRET": {innerAdminValue},
					"/app/env/API_TOKEN":    {innerTokenValue},
					"/app/envoy/NOTE":       {rootAlikeValue},
					"TOP_TOKEN":             {rootTopValue},
				}}
				return ssmServer(t, cfg, svc), svc.reachedNames
			},
		},
		"azure": {
			fields: "    vault_name: placeholder-vault\n", paths: with("/App/Env", "/App/Env"), denied: "admin-*",
			refused:    []string{"app-env-admin-secret", "APP_ENV_ADMIN_SECRET", "/app/env/ADMIN_SECRET", "App.Env.Api.Token"},
			innerNames: []string{"app-env-ADMIN-SECRET", "app-env-API-TOKEN"},
			served:     map[string]string{"app-envoy-note": rootAlikeValue, "TOP_TOKEN": rootTopValue},
			list:       []string{"top-token", "app-envoy-note"},
			open: func(t *testing.T, cfg string) (*Server, func() []string) {
				kv := &keyVault{secrets: map[string]string{
					"app-env-ADMIN-SECRET": innerAdminValue,
					"app-env-API-TOKEN":    innerTokenValue,
					"app-envoy-NOTE":       rootAlikeValue,
					"TOP-TOKEN":            rootTopValue,
				}}
				s := providerServer(t, cfg, func(r *config.ResolvedConfig) provider.SecretProvider { return azure.NewWithClient(kv, r.Path) })
				return s, func() []string {
					var out []string
					for _, name := range kv.asked {
						if stored, ok := kv.find(name); ok {
							out = append(out, stored)
						}
					}
					return out
				}
			},
		},
		"oci": {
			fields: ociFields, paths: with("//app/env", "//app/env"), denied: "ADMIN_*",
			refused:    []string{"app-env_ADMIN_SECRET", "/app-env_ADMIN_SECRET", "app-env_API_TOKEN"},
			innerNames: []string{"app-env_ADMIN_SECRET", "app-env_API_TOKEN"},
			served:     map[string]string{"app-env-NOTE": rootAlikeValue, "TOP_TOKEN": rootTopValue},
			list:       []string{"TOP_TOKEN", "app-env-NOTE"},
			open: func(t *testing.T, cfg string) (*Server, func() []string) {
				v := &ociVault{secrets: map[string]string{
					"app-env_ADMIN_SECRET": innerAdminValue,
					"app-env_API_TOKEN":    innerTokenValue,
					"app-env-NOTE":         rootAlikeValue,
					"TOP_TOKEN":            rootTopValue,
				}}
				return ociServer(t, cfg, v), v.reachedNames
			},
		},
		"local": {
			fields: "    file: .secrets.dev.yaml\n", paths: rooted, denied: "ADMIN_*",
			refused:    []string{"/app/env/ADMIN_SECRET", "/app/env/API_TOKEN"},
			innerNames: []string{"/app/env/ADMIN_SECRET", "/app/env/API_TOKEN"},
			served:     map[string]string{"/app/envoy/NOTE": rootAlikeValue, "/TOP_TOKEN": rootTopValue},
			list:       []string{"/TOP_TOKEN", "/app/envoy/NOTE"},
			open: func(t *testing.T, cfg string) (*Server, func() []string) {
				dir := writeFixture(t, cfg, map[string]string{
					"/app/env/ADMIN_SECRET": innerAdminValue,
					"/app/env/API_TOKEN":    innerTokenValue,
					"/app/envoy/NOTE":       rootAlikeValue,
					"/TOP_TOKEN":            rootTopValue,
				})
				s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
				require.NoError(t, err)
				t.Cleanup(func() { _ = s.Close() })
				return s, func() []string { return slices.Concat(storeReads(t, dir)...) }
			},
		},
	}
}

// On every provider, and whichever way the inner path is spelled, a
// secret of the inner environment is reached only through that
// environment, where its key patterns judge it, and never through the root
// environment, while the root's own secrets, including one whose name only
// begins like the inner path, are served.
func TestInnerPathUnderTheRootPathOnEveryProvider(t *testing.T) {
	lf := string(rune(10))
	stores := nestedStores()
	for _, name := range slices.Sorted(maps.Keys(stores)) {
		st := stores[name]
		for _, spelling := range slices.Sorted(maps.Keys(st.paths)) {
			t.Run(name+" "+spelling, func(t *testing.T) {
				cfg := `version: "1"
default_env: all
environments:
  all:
    provider: ` + name + lf + `    path: /` + lf + st.fields + `  inner:
    provider: ` + name + lf + `    path: "` + spelling + `"` + lf + st.fields + `mcp:
  allow_write: true
  allowed_envs: [all, inner]
  denied_keys: ["` + st.denied + `"]
`
				s, reached := st.open(t, cfg)
				for _, key := range st.refused {
					for _, c := range keyCalls(key) {
						text, isErr := toolText(t, toolCall(t, s, 2, c[0], c[1]))
						require.True(t, isErr, "%s %q: %s", c[0], key, text)
						assert.Contains(t, text, `lies under the path `+st.paths[spelling]+` of environment "inner"`, "%s %q", c[0], key)
						assert.NotContains(t, text, innerAdminValue)
						assert.NotContains(t, text, innerTokenValue)
					}
				}
				for _, stored := range st.innerNames {
					assert.NotContains(t, reached(), stored, "no refused key reached %s", stored)
				}

				for key, want := range st.served {
					text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", mustJSON(map[string]any{"key": key})))
					require.False(t, isErr, "%s: %s", key, text)
					assert.Equal(t, want, text, key)
				}
				assert.Equal(t, st.list, listNames(t, s, `{}`))

				text, isErr := toolText(t, toolCall(t, s, 4, "skret_get", `{"key":"API_TOKEN","env":"inner"}`))
				require.False(t, isErr, text)
				assert.Equal(t, innerTokenValue, text)
				text, isErr = toolText(t, toolCall(t, s, 5, "skret_get", `{"key":"ADMIN_SECRET","env":"inner"}`))
				require.True(t, isErr, text)
				assert.Contains(t, text, "is denied by mcp.denied_keys")
				assert.NotContains(t, text, innerAdminValue)
			})
		}
	}
}

// GCP Secret Manager holds no path: an environment with one is refused, so
// no secret id lies under another environment's path and the root
// environment serves every id of its project.
func TestGCPEnvironmentsHoldNoPath(t *testing.T) {
	g := &gcpService{secrets: map[string]string{"app-env_API_TOKEN": "gcp-alike-1", "API_TOKEN": "gcp-token-1"}}
	s := providerServer(t, `version: "1"
default_env: all
environments:
  all:
    provider: gcp
    project: placeholder-project
  inner:
    provider: gcp
    project: placeholder-project
    path: /app/env
mcp:
  allowed_envs: [all, inner]
`, func(*config.ResolvedConfig) provider.SecretProvider {
		return gcp.NewWithClient(g, "placeholder-project", "", "")
	})

	for key, want := range map[string]string{"API_TOKEN": "gcp-token-1", "app-env_API_TOKEN": "gcp-alike-1"} {
		text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]any{"key": key})))
		require.False(t, isErr, "%s: %s", key, text)
		assert.Equal(t, want, text, key)
	}
	text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", `{"key":"/app/env/API_TOKEN"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, "is not a valid key name for environment")
	text, isErr = toolText(t, toolCall(t, s, 4, "skret_get", `{"key":"API_TOKEN","env":"inner"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, "path")
	assert.NotContains(t, text, "gcp-token-1")
}
