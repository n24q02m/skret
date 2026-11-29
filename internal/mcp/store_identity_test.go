package mcp

import (
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/n24q02m/skret/internal/config"
	"github.com/n24q02m/skret/internal/provider"
	skaws "github.com/n24q02m/skret/internal/provider/aws"
	"github.com/n24q02m/skret/internal/provider/azure"
)

// Environments on different stores -------------------------------------------
//
// The path of one environment holds the secrets of another only when both
// keep them in one store. Two environments of a provider are taken to be
// on different stores only when their configuration says so without
// doubt; any other pair is taken to share one store, so a key that may
// name a secret of the other environment is refused.

const identityNote = "identity-note-1"

// identityKeys is, per provider, the key of an environment whose path is
// "/" that names the secret NOTE of an environment whose path is /app/eu.
var identityKeys = map[string]string{
	"aws":   "/app/eu/NOTE",
	"azure": "app-eu-NOTE",
	"local": "/app/eu/NOTE",
	"oci":   "app-eu_NOTE",
}

// proxyProfile is a shared AWS configuration whose profile proxy sends
// every request to one endpoint; plainProfile names a profile plain that
// sets none.
const (
	proxyProfile = "[profile proxy]\nendpoint_url = http://127.0.0.1:1\n"
	plainProfile = "[profile plain]\nregion = placeholder-region-1\n"
)

// isolateAWSSharedConfig points the AWS SDK at a shared configuration file
// holding sharedConfig and skret at an empty credential store, and clears
// the variables that select a profile or an endpoint, so a test reads no
// configuration of the machine it runs on.
func isolateAWSSharedConfig(t testing.TB, sharedConfig string) {
	t.Helper()
	dir := t.TempDir()
	configFile, credentialsFile := filepath.Join(dir, "config"), filepath.Join(dir, "credentials")
	require.NoError(t, os.WriteFile(configFile, []byte(sharedConfig), 0o600))
	require.NoError(t, os.WriteFile(credentialsFile, nil, 0o600))
	t.Setenv("AWS_CONFIG_FILE", configFile)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", credentialsFile)
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	for _, k := range []string{"AWS_PROFILE", "AWS_DEFAULT_PROFILE", "SKRET_PROFILE", "SKRET_KEYRING", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SSM", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"} {
		t.Setenv(k, "")
	}
}

// identityServer serves cfg with every environment opening one store of
// providerName that holds, under the key of identityKeys, the secret
// identityNote. setup prepares the directory of a local fixture.
func identityServer(t *testing.T, providerName, cfg string, setup func(t *testing.T, dir string)) *Server {
	t.Helper()
	switch providerName {
	case "aws":
		return ssmServer(t, cfg, &ssmService{params: map[string][]string{"/app/eu/NOTE": {identityNote}}})
	case "azure":
		kv := &keyVault{secrets: map[string]string{"app-eu-NOTE": identityNote}}
		return providerServer(t, cfg, func(r *config.ResolvedConfig) provider.SecretProvider { return azure.NewWithClient(kv, r.Path) })
	case "oci":
		return ociServer(t, cfg, &ociVault{secrets: map[string]string{"app-eu_NOTE": identityNote}})
	}
	dir := writeFixture(t, cfg, map[string]string{"/app/eu/NOTE": identityNote})
	if setup != nil {
		setup(t, dir)
	}
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// writeLocalFile writes a local secrets file named name in dir.
func writeLocalFile(name string, secrets map[string]string) func(t *testing.T, dir string) {
	return func(t *testing.T, dir string) {
		t.Helper()
		raw := "version: \"1\"\nsecrets:\n"
		for _, k := range slices.Sorted(maps.Keys(secrets)) {
			raw += "  " + k + ": " + secrets[k] + "\n"
		}
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(raw), 0o600))
	}
}

// identityCase pairs a root environment with an environment whose path is
// /app/eu on one provider.
type identityCase struct {
	provider     string
	outer, inner string            // the environment fields after provider and path
	vars         map[string]string // provider variables the case sets
	sharedConfig string            // the shared AWS configuration file
	setup        func(t *testing.T, dir string)
	distinct     bool // whether the two environments are on different stores
}

func identityCases() map[string]identityCase {
	oneVault := ociFields
	otherVault := strings.ReplaceAll(ociFields, "vault.oc1..placeholder", "vault.oc1..placeholder-other")
	upperVault := strings.ReplaceAll(ociFields, "ocid1.vault.oc1..placeholder", "OCID1.VAULT.OC1..PLACEHOLDER")
	spacedVault := strings.ReplaceAll(ociFields, "ocid1.vault.oc1..placeholder", `" ocid1.vault.oc1..placeholder "`)
	return map[string]identityCase{
		"aws two regions": {provider: "aws", outer: "    region: placeholder-region-1\n", inner: "    region: placeholder-region-2\n", distinct: true},
		"aws one region":  {provider: "aws", outer: "    region: placeholder-region-1\n", inner: "    region: placeholder-region-1\n"},
		"aws region from AWS_REGION": {
			provider: "aws", outer: "    region: placeholder-region-1\n", inner: "    region: placeholder-region-2\n",
			vars: map[string]string{"AWS_REGION": "placeholder-region-3"},
		},
		"aws region from SKRET_REGION": {
			provider: "aws", outer: "    region: placeholder-region-1\n", inner: "    region: placeholder-region-2\n",
			vars: map[string]string{"SKRET_REGION": "placeholder-region-3"},
		},
		"aws region unset": {provider: "aws", outer: "    region: placeholder-region-1\n"},
		"aws endpoint override": {
			provider: "aws", outer: "    region: placeholder-region-1\n", inner: "    region: placeholder-region-2\n",
			vars: map[string]string{"AWS_ENDPOINT_URL_SSM": "http://127.0.0.1:1"},
		},
		"aws fips pseudo-region": {provider: "aws", outer: "    region: us-east-1\n", inner: "    region: fips-us-east-1\n"},
		"aws region case":        {provider: "aws", outer: "    region: us-east-1\n", inner: "    region: US-EAST-1\n"},
		"aws outer profile endpoint": {
			provider: "aws", outer: "    region: placeholder-region-1\n    profile: proxy\n", inner: "    region: placeholder-region-2\n",
			sharedConfig: proxyProfile,
		},
		"aws inner profile endpoint": {
			provider: "aws", outer: "    region: placeholder-region-1\n", inner: "    region: placeholder-region-2\n    profile: proxy\n",
			sharedConfig: proxyProfile,
		},
		"aws profile without endpoint": {
			provider: "aws", outer: "    region: placeholder-region-1\n    profile: plain\n", inner: "    region: placeholder-region-2\n    profile: plain\n",
			sharedConfig: plainProfile, distinct: true,
		},

		"local two files": {
			provider: "local", outer: "    file: .secrets.dev.yaml\n", inner: "    file: .secrets.eu.yaml\n",
			setup: writeLocalFile(".secrets.eu.yaml", map[string]string{"/app/eu/OTHER": "identity-other-1"}), distinct: true,
		},
		"local one file":  {provider: "local", outer: "    file: .secrets.dev.yaml\n", inner: "    file: ./sub/../.secrets.dev.yaml\n"},
		"local file case": {provider: "local", outer: "    file: .secrets.dev.yaml\n", inner: "    file: .SECRETS.DEV.YAML\n"},
		"local hard link": {
			provider: "local", outer: "    file: .secrets.dev.yaml\n", inner: "    file: .secrets.link.yaml\n",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				require.NoError(t, os.Link(filepath.Join(dir, ".secrets.dev.yaml"), filepath.Join(dir, ".secrets.link.yaml")))
			},
		},
		"local file missing": {provider: "local", outer: "    file: .secrets.dev.yaml\n", inner: "    file: .secrets.eu.yaml\n"},

		"oci two vaults":   {provider: "oci", outer: oneVault, inner: otherVault, distinct: true},
		"oci one vault":    {provider: "oci", outer: oneVault, inner: oneVault},
		"oci vault case":   {provider: "oci", outer: oneVault, inner: upperVault},
		"oci vault space":  {provider: "oci", outer: oneVault, inner: spacedVault},
		"azure two vaults": {provider: "azure", outer: "    vault_name: placeholder-vault\n", inner: "    vault_name: placeholder-other\n", distinct: true},
		"azure one vault by name and url": {
			provider: "azure", outer: "    vault_name: placeholder-vault\n", inner: "    vault_url: https://placeholder-vault.vault.azure.net\n",
		},
		"azure vault url case": {
			provider: "azure", outer: "    vault_url: https://placeholder-vault.vault.azure.net\n", inner: "    vault_url: https://PLACEHOLDER-VAULT.vault.azure.net/\n",
		},
		"azure vault url on another host": {
			provider: "azure", outer: "    vault_name: placeholder-vault\n", inner: "    vault_url: https://placeholder-other.proxy.example\n",
		},
	}
}

// An environment on another store holds none of the secrets of the root
// environment, so the root serves the key that would name its secret; an
// environment whose store is not told apart without doubt, by the store
// the provider reads, is taken to share it, and the key is refused.
func TestInnerPathOnAnotherStoreIsNotRefused(t *testing.T) {
	lf := string(rune(10))
	cases := identityCases()
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		tc := cases[name]
		t.Run(name, func(t *testing.T) {
			isolateAWSSharedConfig(t, tc.sharedConfig)
			for _, k := range []string{"AWS_REGION", "SKRET_REGION", "AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SSM"} {
				t.Setenv(k, tc.vars[k])
			}
			cfg := `version: "1"
default_env: all
environments:
  all:
    provider: ` + tc.provider + lf + `    path: /` + lf + tc.outer + `  eu:
    provider: ` + tc.provider + lf + `    path: /app/eu` + lf + tc.inner + `mcp:
  allowed_envs: [all, eu]
`
			s := identityServer(t, tc.provider, cfg, tc.setup)
			key := identityKeys[tc.provider]
			text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]any{"key": key})))
			if tc.distinct {
				require.False(t, isErr, "%s: %s", key, text)
				assert.Equal(t, identityNote, text)
				assert.Len(t, listNames(t, s, `{}`), 1)
				return
			}
			require.True(t, isErr, "%s: %s", key, text)
			assert.Contains(t, text, `lies under the path /app/eu of environment "eu"`)
			assert.NotContains(t, text, identityNote)
			assert.Empty(t, listNames(t, s, `{}`))
		})
	}
}

// distinctStores tells two environments of a provider apart only by the
// store the provider reads, and takes every pair it cannot tell apart that
// way as one store.
func TestDistinctStores(t *testing.T) {
	dir := t.TempDir()
	dev, eu := filepath.Join(dir, "dev.yaml"), filepath.Join(dir, "eu.yaml")
	for _, f := range []string{dev, eu} {
		require.NoError(t, os.WriteFile(f, []byte("version: \"1\"\n"), 0o600))
	}
	ociVaultA, ociVaultB := "ocid1.vault.oc1..placeholder-a", "ocid1.vault.oc1..placeholder-b"
	for _, tc := range []struct {
		name         string
		a, b         config.ResolvedConfig
		vars         map[string]string
		sharedConfig string
		distinct     bool
	}{
		{name: "local two files", a: config.ResolvedConfig{Provider: "local", File: dev}, b: config.ResolvedConfig{Provider: "local", File: eu}, distinct: true},
		{name: "local one file", a: config.ResolvedConfig{Provider: "local", File: dev}, b: config.ResolvedConfig{Provider: "local", File: dev}},
		{name: "local file unset", a: config.ResolvedConfig{Provider: "local", File: dev}, b: config.ResolvedConfig{Provider: "local"}},
		{name: "local file missing", a: config.ResolvedConfig{Provider: "local", File: dev}, b: config.ResolvedConfig{Provider: "local", File: filepath.Join(dir, "missing.yaml")}},
		{name: "aws two regions", a: config.ResolvedConfig{Provider: "aws", Region: "eu-west-1"}, b: config.ResolvedConfig{Provider: "aws", Region: "us-gov-west-1"}, distinct: true},
		{name: "aws one region", a: config.ResolvedConfig{Provider: "aws", Region: "eu-west-1"}, b: config.ResolvedConfig{Provider: "aws", Region: "eu-west-1"}},
		{name: "aws region unset", a: config.ResolvedConfig{Provider: "aws", Region: "eu-west-1"}, b: config.ResolvedConfig{Provider: "aws"}},
		{name: "aws fips pseudo-region", a: config.ResolvedConfig{Provider: "aws", Region: "fips-us-east-1"}, b: config.ResolvedConfig{Provider: "aws", Region: "us-east-2"}},
		{name: "aws fips suffix", a: config.ResolvedConfig{Provider: "aws", Region: "us-east-1-fips"}, b: config.ResolvedConfig{Provider: "aws", Region: "us-east-2"}},
		{name: "aws region case", a: config.ResolvedConfig{Provider: "aws", Region: "EU-WEST-1"}, b: config.ResolvedConfig{Provider: "aws", Region: "us-east-2"}},
		{name: "aws region space", a: config.ResolvedConfig{Provider: "aws", Region: " eu-west-1"}, b: config.ResolvedConfig{Provider: "aws", Region: "us-east-2"}},
		{
			name: "aws endpoint", a: config.ResolvedConfig{Provider: "aws", Region: "eu-west-1"}, b: config.ResolvedConfig{Provider: "aws", Region: "us-east-2"},
			vars: map[string]string{"AWS_ENDPOINT_URL": "http://127.0.0.1:1"},
		},
		{
			name: "aws ssm endpoint", a: config.ResolvedConfig{Provider: "aws", Region: "eu-west-1"}, b: config.ResolvedConfig{Provider: "aws", Region: "us-east-2"},
			vars: map[string]string{"AWS_ENDPOINT_URL_SSM": "http://127.0.0.1:1"},
		},
		{
			name: "aws profile endpoint", a: config.ResolvedConfig{Provider: "aws", Region: "eu-west-1", Profile: "proxy"},
			b: config.ResolvedConfig{Provider: "aws", Region: "us-east-2"}, sharedConfig: proxyProfile,
		},
		{
			name: "aws profile services endpoint", a: config.ResolvedConfig{Provider: "aws", Region: "eu-west-1", Profile: "proxy"},
			b:            config.ResolvedConfig{Provider: "aws", Region: "us-east-2"},
			sharedConfig: "[profile proxy]\nservices = local\n[services local]\nssm =\n  endpoint_url = http://127.0.0.1:1\n",
		},
		{
			name: "aws default profile endpoint", a: config.ResolvedConfig{Provider: "aws", Region: "eu-west-1"},
			b: config.ResolvedConfig{Provider: "aws", Region: "us-east-2"}, sharedConfig: "[default]\nendpoint_url = http://127.0.0.1:1\n",
		},
		{
			name: "aws missing profile", a: config.ResolvedConfig{Provider: "aws", Region: "eu-west-1", Profile: "absent"},
			b: config.ResolvedConfig{Provider: "aws", Region: "us-east-2"}, sharedConfig: plainProfile,
		},
		{
			name: "aws profile without endpoint", a: config.ResolvedConfig{Provider: "aws", Region: "eu-west-1", Profile: "plain"},
			b: config.ResolvedConfig{Provider: "aws", Region: "us-east-2", Profile: "plain"}, sharedConfig: plainProfile, distinct: true,
		},
		{name: "oci two vaults", a: config.ResolvedConfig{Provider: "oci", VaultID: ociVaultA}, b: config.ResolvedConfig{Provider: "oci", VaultID: ociVaultB}, distinct: true},
		{name: "oci one vault", a: config.ResolvedConfig{Provider: "oci", VaultID: ociVaultA}, b: config.ResolvedConfig{Provider: "oci", VaultID: ociVaultA}},
		{name: "oci vault case", a: config.ResolvedConfig{Provider: "oci", VaultID: ociVaultA}, b: config.ResolvedConfig{Provider: "oci", VaultID: strings.ToUpper(ociVaultA)}},
		{name: "oci vault unset", a: config.ResolvedConfig{Provider: "oci", VaultID: ociVaultA}, b: config.ResolvedConfig{Provider: "oci"}},
		{name: "oci vault space", a: config.ResolvedConfig{Provider: "oci", VaultID: ociVaultA}, b: config.ResolvedConfig{Provider: "oci", VaultID: " " + ociVaultA + "\t"}},
		{name: "oci vault blank", a: config.ResolvedConfig{Provider: "oci", VaultID: ociVaultA}, b: config.ResolvedConfig{Provider: "oci", VaultID: "  "}},
		{
			name: "azure two vaults", a: config.ResolvedConfig{Provider: "azure", VaultName: "placeholder-a"},
			b: config.ResolvedConfig{Provider: "azure", VaultURL: "https://placeholder-b.vault.azure.net"}, distinct: true,
		},
		{
			name: "azure one vault", a: config.ResolvedConfig{Provider: "azure", VaultName: "placeholder-a"},
			b: config.ResolvedConfig{Provider: "azure", VaultURL: "https://PLACEHOLDER-A.vault.azure.net:443/"},
		},
		{
			name: "azure one vault name in another cloud", a: config.ResolvedConfig{Provider: "azure", VaultURL: "https://placeholder-a.vault.azure.net"},
			b: config.ResolvedConfig{Provider: "azure", VaultURL: "https://placeholder-a.vault.azure.cn"},
		},
		{
			name: "azure two vaults in two sovereign clouds", a: config.ResolvedConfig{Provider: "azure", VaultURL: "https://placeholder-a.vault.usgovcloudapi.net"},
			b: config.ResolvedConfig{Provider: "azure", VaultURL: "https://placeholder-b.vault.azure.cn"}, distinct: true,
		},
		{
			name: "azure vault url on another host", a: config.ResolvedConfig{Provider: "azure", VaultName: "placeholder-a"},
			b: config.ResolvedConfig{Provider: "azure", VaultURL: "https://placeholder-b.proxy.example"},
		},
		{
			name: "azure vault url under a vault host", a: config.ResolvedConfig{Provider: "azure", VaultName: "placeholder-a"},
			b: config.ResolvedConfig{Provider: "azure", VaultURL: "https://placeholder-b.proxy.vault.azure.net"},
		},
		{
			name: "azure vault url without a vault name", a: config.ResolvedConfig{Provider: "azure", VaultName: "placeholder-a"},
			b: config.ResolvedConfig{Provider: "azure", VaultURL: "https://vault.azure.net"},
		},
		{name: "azure vault unset", a: config.ResolvedConfig{Provider: "azure", VaultName: "placeholder-a"}, b: config.ResolvedConfig{Provider: "azure"}},
		{
			name: "azure vault url invalid", a: config.ResolvedConfig{Provider: "azure", VaultName: "placeholder-a"},
			b: config.ResolvedConfig{Provider: "azure", VaultURL: "http://placeholder-b.vault.azure.net"},
		},
		{name: "gcp two projects", a: config.ResolvedConfig{Provider: "gcp", Project: "placeholder-a"}, b: config.ResolvedConfig{Provider: "gcp", Project: "placeholder-b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateAWSSharedConfig(t, tc.sharedConfig)
			for _, k := range []string{"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SSM"} {
				t.Setenv(k, tc.vars[k])
			}
			assert.Equal(t, tc.distinct, distinctStores(&tc.a, &tc.b, configuredEndpoint))
			assert.Equal(t, tc.distinct, distinctStores(&tc.b, &tc.a, configuredEndpoint), "the relation is symmetric")
		})
	}
}

// awsRegionsConfig is a configuration whose environment all, with path /,
// and n other environments each keep their secrets in an AWS region of
// their own, so the stores of all and of each other environment are told
// apart by region. The last environment reads the profile plain.
func awsRegionsConfig(n int) string {
	regions := []string{"eu-west-1", "eu-west-2", "eu-central-1", "us-east-2", "us-west-1", "us-west-2", "ap-south-1", "ap-northeast-1"}
	cfg := "version: \"1\"\ndefault_env: all\nenvironments:\n  all:\n    provider: aws\n    path: /\n    region: us-east-1\n"
	for i := range n {
		cfg += "  e" + strconv.Itoa(i) + ":\n    provider: aws\n    path: /app/e" + strconv.Itoa(i) + "\n    region: " + regions[i] + "\n"
		if i == n-1 {
			cfg += "    profile: plain\n"
		}
	}
	return cfg + "mcp:\n  allowed_envs: [all]\n"
}

// Telling AWS stores apart loads the shared AWS configuration to see
// whether a profile sets an endpoint. One call loads it once for each
// profile its environments read, however many environments it compares,
// and the next call loads it again, so a change made between calls counts.
func TestDistinctStoresLoadEachProfileOncePerCall(t *testing.T) {
	isolateAWSSharedConfig(t, plainProfile)
	t.Setenv("AWS_REGION", "")
	t.Setenv("SKRET_REGION", "")
	loads := map[string]int{}
	orig := configuredEndpoint
	configuredEndpoint = func(r *config.ResolvedConfig) bool {
		loads[r.Profile]++
		return orig(r)
	}
	t.Cleanup(func() { configuredEndpoint = orig })
	s := ssmServer(t, awsRegionsConfig(4), &ssmService{params: map[string][]string{"/app/e0/NOTE": {identityNote}}})
	for call := 1; call <= 2; call++ {
		text, isErr := toolText(t, toolCall(t, s, call+1, "skret_get", mustJSON(map[string]any{"key": "/app/e0/NOTE"})))
		require.False(t, isErr, text)
		assert.Equal(t, identityNote, text)
		assert.Equal(t, map[string]int{"": call, "plain": call}, loads, "loads per profile after call %d", call)
	}
}

// BenchmarkInnerEnvsAWSRegions measures the nesting check of one call on
// the environment all of awsRegionsConfig(n).
func BenchmarkInnerEnvsAWSRegions(b *testing.B) {
	for _, n := range []int{1, 4, 8} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			isolateAWSSharedConfig(b, plainProfile)
			b.Setenv("AWS_REGION", "")
			b.Setenv("SKRET_REGION", "")
			dir := b.TempDir()
			require.NoError(b, os.WriteFile(filepath.Join(dir, ".skret.yaml"), []byte(awsRegionsConfig(n)), 0o600))
			s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
			require.NoError(b, err)
			b.Cleanup(func() { _ = s.Close() })
			resolved, err := config.Resolve(s.cfg, config.ResolveOpts{Env: "all"})
			require.NoError(b, err)
			c := &providerStore{p: skaws.NewWithClient(&ssmService{}, resolved.Path), cfg: resolved}
			for b.Loop() {
				if inner, err := s.innerEnvs("all", "", c); err != nil || len(inner) != 0 {
					b.Fatalf("innerEnvs = %v, %v", inner, err)
				}
			}
		})
	}
}

// Two environments whose paths are one path spelled two ways name the same
// secrets: neither lies inside the other, so each serves the keys under
// that path, judged by the same key patterns, and an environment under
// that path lies inside both.
func TestEnvironmentsOnOnePathSpelledTwoWaysAreAliases(t *testing.T) {
	dir := writeFixture(t, `version: "1"
default_env: dev
environments:
  dev:
    provider: local
    file: .secrets.dev.yaml
    path: /app
  alias:
    provider: local
    file: .secrets.dev.yaml
    path: "app/"
  eu:
    provider: local
    file: .secrets.dev.yaml
    path: /app/eu
mcp:
  allowed_envs: [dev, alias]
  denied_keys: ["ADMIN_*"]
`, map[string]string{
		"/app/API_TOKEN":    "alias-token-1",
		"/app/ADMIN_SECRET": "alias-admin-1",
		"/app/eu/NOTE":      "alias-eu-note-1",
	})
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	for _, env := range []string{"dev", "alias"} {
		text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]any{"key": "API_TOKEN", "env": env})))
		require.False(t, isErr, "%s: %s", env, text)
		assert.Equal(t, "alias-token-1", text, env)

		text, isErr = toolText(t, toolCall(t, s, 3, "skret_get", mustJSON(map[string]any{"key": "ADMIN_SECRET", "env": env})))
		require.True(t, isErr, "%s: %s", env, text)
		assert.Contains(t, text, "is denied by mcp.denied_keys", env)
		assert.NotContains(t, text, "alias-admin-1")

		text, isErr = toolText(t, toolCall(t, s, 4, "skret_get", mustJSON(map[string]any{"key": "eu/NOTE", "env": env})))
		require.True(t, isErr, "%s: %s", env, text)
		assert.Contains(t, text, `lies under the path /app/eu of environment "eu"`, env)
		assert.NotContains(t, text, "alias-eu-note-1")

		assert.Equal(t, []string{"API_TOKEN"}, listNames(t, s, mustJSON(map[string]any{"env": env})), env)
	}
}

// The --provider override applies to every environment, so environments
// configured on another provider share the store it names: the inner
// environment is found on it and its key is refused.
func TestProviderOverrideAppliesToTheOtherEnvironments(t *testing.T) {
	svc := &ssmService{params: map[string][]string{"/app/API_TOKEN": {"forward-token-1"}, "/app/eu/NOTE": {"forward-note-1"}}}
	s := providerServerWith(t, Options{Provider: "aws"}, `version: "1"
default_env: dev
environments:
  dev:
    provider: local
    file: .secrets.dev.yaml
    path: /app
  eu:
    provider: local
    file: .secrets.dev.yaml
    path: /app/eu
mcp:
  allowed_envs: [dev]
`, func(r *config.ResolvedConfig) provider.SecretProvider {
		return skaws.NewWithClient(svc, r.Path)
	})

	text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", `{"key":"eu/NOTE"}`))
	require.True(t, isErr, text)
	assert.Contains(t, text, `lies under the path /app/eu of environment "eu"`)
	assert.NotContains(t, text, "forward-note-1")
	assert.Equal(t, []string{"API_TOKEN"}, listNames(t, s, `{}`))
}

// The --path override applies to every environment, so an environment
// configured under the path of another is, with it, an alias of it and
// holds no key of it.
func TestPathOverrideAppliesToTheOtherEnvironments(t *testing.T) {
	dir := writeFixture(t, `version: "1"
default_env: dev
environments:
  dev:
    provider: local
    file: .secrets.dev.yaml
    path: /app
  eu:
    provider: local
    file: .secrets.dev.yaml
    path: /app/eu
mcp:
  allowed_envs: [dev]
`, map[string]string{"/app/API_TOKEN": "forward-token-1", "/app/eu/NOTE": "forward-note-1"})
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard, Path: "/app"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", `{"key":"eu/NOTE"}`))
	require.False(t, isErr, text)
	assert.Equal(t, "forward-note-1", text)
	assert.Equal(t, []string{"API_TOKEN", "eu/NOTE"}, listNames(t, s, `{}`))
}
