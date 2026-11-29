package config_test

import (
	"path/filepath"
	"testing"

	"github.com/n24q02m/skret/internal/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolve_DefaultEnv(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "aws", Path: "/app/prod", Region: "us-east-1"},
		},
	}
	opts := config.ResolveOpts{}
	resolved, err := config.Resolve(cfg, opts)
	require.NoError(t, err)

	assert.Equal(t, "aws", resolved.Provider)
	assert.Equal(t, "/app/prod", resolved.Path)
	assert.Equal(t, "us-east-1", resolved.Region)
	assert.Equal(t, "prod", resolved.EnvName)
}

func TestResolve_ExplicitEnv(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod":    {Provider: "aws", Path: "/app/prod"},
			"staging": {Provider: "aws", Path: "/app/staging"},
		},
	}
	opts := config.ResolveOpts{Env: "staging"}
	resolved, err := config.Resolve(cfg, opts)
	require.NoError(t, err)

	assert.Equal(t, "/app/staging", resolved.Path)
	assert.Equal(t, "staging", resolved.EnvName)
}

func TestResolve_CLIFlagsOverride(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "aws", Path: "/app/prod", Region: "us-east-1"},
		},
	}
	opts := config.ResolveOpts{
		Provider: "local",
		Path:     "/override/path",
		Region:   "eu-west-1",
		File:     "./local.yaml",
	}
	resolved, err := config.Resolve(cfg, opts)
	require.NoError(t, err)

	assert.Equal(t, "local", resolved.Provider)
	assert.Equal(t, "/override/path", resolved.Path)
	assert.Equal(t, "eu-west-1", resolved.Region)
	assert.Equal(t, "./local.yaml", resolved.File)
}

func TestResolve_EnvVarsOverride(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod":    {Provider: "aws", Path: "/app/prod"},
			"staging": {Provider: "aws", Path: "/app/staging"},
		},
	}
	opts := config.ResolveOpts{Env: "staging"}
	t.Setenv("SKRET_PATH", "/env-override")
	t.Setenv("SKRET_REGION", "ap-northeast-1")

	resolved, err := config.Resolve(cfg, opts)
	require.NoError(t, err)

	assert.Equal(t, "/env-override", resolved.Path)
	assert.Equal(t, "ap-northeast-1", resolved.Region)
}

func TestResolve_EnvNotFound(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "aws", Path: "/app/prod"},
		},
	}
	opts := config.ResolveOpts{Env: "nonexistent"}
	_, err := config.Resolve(cfg, opts)
	assert.ErrorContains(t, err, "nonexistent")
}

func TestResolve_SingleEnvAutoSelect(t *testing.T) {
	cfg := &config.Config{
		Version: "1",
		Environments: map[string]config.Environment{
			"dev": {Provider: "local", File: "./secrets.yaml"},
		},
	}
	opts := config.ResolveOpts{}
	resolved, err := config.Resolve(cfg, opts)
	require.NoError(t, err)

	assert.Equal(t, "dev", resolved.EnvName)
	assert.Equal(t, "local", resolved.Provider)
}

func TestResolve_NoEnvNoDefault(t *testing.T) {
	cfg := &config.Config{
		Version: "1",
		Environments: map[string]config.Environment{
			"prod":    {Provider: "aws", Path: "/app/prod"},
			"staging": {Provider: "aws", Path: "/app/staging"},
		},
	}
	opts := config.ResolveOpts{}
	_, err := config.Resolve(cfg, opts)
	assert.ErrorContains(t, err, "no environment specified")
}

func TestResolve_CLIFlagsPrecedenceOverEnvVars(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "aws", Path: "/app/prod", Region: "us-east-1"},
		},
	}
	t.Setenv("SKRET_PATH", "/env-path")
	t.Setenv("SKRET_REGION", "env-region")
	opts := config.ResolveOpts{
		Path:   "/flag-path",
		Region: "flag-region",
	}
	resolved, err := config.Resolve(cfg, opts)
	require.NoError(t, err)

	assert.Equal(t, "/flag-path", resolved.Path)
	assert.Equal(t, "flag-region", resolved.Region)
}

func TestResolve_RequiredAndExclude(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "aws", Path: "/app/prod"},
		},
		Required: []string{"DB_URL", "API_KEY"},
		Exclude:  []string{"DEBUG_TOKEN"},
	}
	opts := config.ResolveOpts{}
	resolved, err := config.Resolve(cfg, opts)
	require.NoError(t, err)

	assert.Equal(t, []string{"DB_URL", "API_KEY"}, resolved.Required)
	assert.Equal(t, []string{"DEBUG_TOKEN"}, resolved.Exclude)
}

func TestResolve_KMSKeyIDPassthrough(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "aws", Path: "/app/prod", KMSKeyID: "arn:aws:kms:us-east-1:123:key/abc"},
		},
	}
	opts := config.ResolveOpts{}
	resolved, err := config.Resolve(cfg, opts)
	require.NoError(t, err)

	assert.Equal(t, "arn:aws:kms:us-east-1:123:key/abc", resolved.KMSKeyID)
}

func TestResolve_SKRETEnvOverride(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod":    {Provider: "aws", Path: "/app/prod"},
			"staging": {Provider: "aws", Path: "/app/staging"},
		},
	}
	t.Setenv("SKRET_ENV", "staging")
	opts := config.ResolveOpts{}
	resolved, err := config.Resolve(cfg, opts)
	require.NoError(t, err)

	assert.Equal(t, "staging", resolved.EnvName)
}

// --- Wave 2 T1: per-provider requirement checks moved from Validate() to
// Resolve(), scoped to only the selected env (fix C1 root cause 2 + I8) ---

func TestResolve_EnvironmentMissingProvider(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Path: "/p/prod"},
		},
	}
	_, err := config.Resolve(cfg, config.ResolveOpts{})
	assert.ErrorContains(t, err, "provider")
}

func TestResolve_AWSMissingPath(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "aws"},
		},
	}
	_, err := config.Resolve(cfg, config.ResolveOpts{})
	assert.ErrorContains(t, err, "path")
}

func TestResolve_LocalMissingFile(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "dev",
		Environments: map[string]config.Environment{
			"dev": {Provider: "local"},
		},
	}
	_, err := config.Resolve(cfg, config.ResolveOpts{})
	assert.ErrorContains(t, err, "file")
}

func TestResolve_UnknownProvider(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "hashicorp_vault", Path: "/p/prod"},
		},
	}
	_, err := config.Resolve(cfg, config.ResolveOpts{})
	assert.ErrorContains(t, err, "unknown provider")
}

// TestResolve_ScopedValidation_BrokenEnvDoesNotBlockGoodEnv is the direct
// regression guard for audit I8 / C1 root cause 2: a second, incomplete
// environment must not block Resolve() for a different, already-working
// one, and selecting the broken one directly must still error exactly as
// before ("env hỏng không được chặn env lành; chọn đúng env hỏng thì error
// như cũ" -- spec Wave 2 T1).
func TestResolve_ScopedValidation_BrokenEnvDoesNotBlockGoodEnv(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "dev",
		Environments: map[string]config.Environment{
			"dev":  {Provider: "local", File: "./.secrets.dev.yaml"},
			"prod": {Provider: "aws"}, // deliberately incomplete: no Path
		},
	}

	good, err := config.Resolve(cfg, config.ResolveOpts{Env: "dev"})
	require.NoError(t, err)
	assert.Equal(t, "local", good.Provider)

	_, err = config.Resolve(cfg, config.ResolveOpts{Env: "prod"})
	require.Error(t, err)
	assert.ErrorContains(t, err, "path is required for aws provider")
}

func TestResolve_EnvNotFound_ListsAvailable(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod":    {Provider: "aws", Path: "/app/prod"},
			"staging": {Provider: "aws", Path: "/app/staging"},
		},
	}
	_, err := config.Resolve(cfg, config.ResolveOpts{Env: "nonexistent"})
	require.Error(t, err)
	assert.ErrorContains(t, err, "nonexistent")
	assert.ErrorContains(t, err, "prod")
	assert.ErrorContains(t, err, "staging")
}

// --- Wave 2 T2: --path shell-mangling guard propagates through Resolve()
// (fix C2) ---

func TestResolve_PathMangled_RecoversAndFlags(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "aws", Path: "/fallback/prod"},
		},
	}
	opts := config.ResolveOpts{Path: "C:/Users/x/scoop/apps/git/2.54.0/myapp/dev"}
	resolved, err := config.Resolve(cfg, opts)
	require.NoError(t, err)
	assert.Equal(t, "/myapp/dev", resolved.Path)
	assert.True(t, resolved.PathMangled)
}

func TestResolve_PathNotMangled_FlagFalse(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "aws", Path: "/fallback/prod"},
		},
	}
	resolved, err := config.Resolve(cfg, config.ResolveOpts{})
	require.NoError(t, err)
	assert.Equal(t, "/fallback/prod", resolved.Path)
	assert.False(t, resolved.PathMangled)
}

// --- SK-GCP: gcp environments carry a project id; path must stay empty ---

func TestResolve_GCPProjectPassthrough(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "gcp", Project: "my-gcp-project"},
		},
	}
	resolved, err := config.Resolve(cfg, config.ResolveOpts{})
	require.NoError(t, err)
	assert.Equal(t, "my-gcp-project", resolved.Project)
	assert.Empty(t, resolved.Path)
}

func TestResolve_GCPProjectEnvVarWins(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "gcp", Project: "from-config"},
		},
	}
	t.Setenv("GOOGLE_CLOUD_PROJECT", "from-env")
	resolved, err := config.Resolve(cfg, config.ResolveOpts{})
	require.NoError(t, err)
	assert.Equal(t, "from-env", resolved.Project)
}

func TestResolve_GCPMissingProject(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "gcp"},
		},
	}
	_, err := config.Resolve(cfg, config.ResolveOpts{})
	require.Error(t, err)
	assert.ErrorContains(t, err, "project is required for gcp provider")
}

func TestResolve_GCPPathRejected(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "gcp", Project: "p", Path: "/app/prod"},
		},
	}
	_, err := config.Resolve(cfg, config.ResolveOpts{})
	require.Error(t, err)
	assert.ErrorContains(t, err, "path must be empty for gcp provider")
}

// An override cannot give a gcp environment the path its config may not
// hold: a path from --path or SKRET_PATH, or a switch to gcp by --provider
// or SKRET_PROVIDER in an environment with a path, is rejected, and the
// error names the setting the path came from.
func TestResolve_GCPPathOverrideRejected(t *testing.T) {
	gcpEnv := config.Environment{Provider: "gcp", Project: "p"}
	awsEnv := config.Environment{Provider: "aws", Path: "/app/prod"}
	for _, tc := range []struct {
		name    string
		env     config.Environment
		opts    config.ResolveOpts
		vars    map[string]string
		setting string
	}{
		{name: "path flag", env: gcpEnv, opts: config.ResolveOpts{Path: "/app/prod"}, setting: "--path"},
		{name: "path flag without a leading slash", env: gcpEnv, opts: config.ResolveOpts{Path: "app/prod"}, setting: "--path"},
		{name: "SKRET_PATH", env: gcpEnv, vars: map[string]string{"SKRET_PATH": "/app/prod"}, setting: "SKRET_PATH"},
		{name: "path flag over SKRET_PATH", env: gcpEnv, opts: config.ResolveOpts{Path: "/app/prod"}, vars: map[string]string{"SKRET_PATH": "/other"}, setting: "--path"},
		{name: "provider flag", env: awsEnv, opts: config.ResolveOpts{Provider: "gcp"}, setting: "the config"},
		{name: "SKRET_PROVIDER", env: awsEnv, vars: map[string]string{"SKRET_PROVIDER": "gcp"}, setting: "the config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SKRET_PATH", "")
			t.Setenv("SKRET_PROVIDER", "")
			for k, v := range tc.vars {
				t.Setenv(k, v)
			}
			cfg := &config.Config{
				Version:      "1",
				DefaultEnv:   "prod",
				Environments: map[string]config.Environment{"prod": tc.env},
			}
			resolved, err := config.Resolve(cfg, tc.opts)
			require.Error(t, err)
			assert.Nil(t, resolved)
			assert.Equal(t, `config: environment "prod": path "/app/prod" (from `+tc.setting+`) must be empty for gcp provider (GCP secret ids are flat; use one GCP project per environment)`, err.Error())

			// Where the environment keeps its secrets is still reported.
			location, err := config.ResolveLocation(cfg, tc.opts)
			require.NoError(t, err)
			assert.Equal(t, "gcp", location.Provider)
			assert.Equal(t, "/app/prod", location.Path)
		})
	}
}

func TestResolve_OCIMissingCompartmentID(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "oci", VaultID: "ocid1.vault.oc1..v"},
		},
	}
	_, err := config.Resolve(cfg, config.ResolveOpts{})
	require.Error(t, err)
	assert.Equal(t, `config: environment "prod": compartment_id is required for oci provider`, err.Error())
}

func TestResolve_OCIMissingVaultID(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "oci", CompartmentID: "ocid1.compartment.oc1..c"},
		},
	}
	_, err := config.Resolve(cfg, config.ResolveOpts{})
	require.Error(t, err)
	assert.Equal(t, `config: environment "prod": vault_id is required for oci provider`, err.Error())
}

// TestResolve_OCIFieldsFlowThrough proves a complete oci environment passes
// the scoped provider check and its OCIDs reach the resolved config; key_id
// stays optional (updates reuse the secret's existing key).
func TestResolve_OCIFieldsFlowThrough(t *testing.T) {
	t.Setenv("SKRET_ENV", "")
	t.Setenv("SKRET_PROVIDER", "")
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {
				Provider:      "oci",
				CompartmentID: "ocid1.compartment.oc1..c",
				VaultID:       "ocid1.vault.oc1..v",
				KeyID:         "ocid1.key.oc1..k",
			},
			"dev": {Provider: "oci", CompartmentID: "ocid1.compartment.oc1..c", VaultID: "ocid1.vault.oc1..v"},
		},
	}
	resolved, err := config.Resolve(cfg, config.ResolveOpts{})
	require.NoError(t, err)
	assert.Equal(t, "oci", resolved.Provider)
	assert.Equal(t, "ocid1.compartment.oc1..c", resolved.CompartmentID)
	assert.Equal(t, "ocid1.vault.oc1..v", resolved.VaultID)
	assert.Equal(t, "ocid1.key.oc1..k", resolved.KeyID)

	resolved, err = config.Resolve(cfg, config.ResolveOpts{Env: "dev"})
	require.NoError(t, err)
	assert.Empty(t, resolved.KeyID)
}

func TestAnchorToDir(t *testing.T) {
	dir := t.TempDir()
	other := t.TempDir()
	cfg := &config.Config{
		Version: "1",
		Environments: map[string]config.Environment{
			// relative paths anchor to dir; absolute pass through; empty
			// stays empty (cloud envs carry no file paths at all).
			"dev":  {Provider: "local", File: ".secrets.dev.yaml", AuditLog: "trails/dev.log"},
			"prod": {Provider: "local", File: filepath.Join(other, "prod.yaml")},
			"aws":  {Provider: "aws", Path: "/app/prod"},
		},
	}
	config.AnchorToDir(cfg, dir)

	dev := cfg.Environments["dev"]
	assert.Equal(t, filepath.Join(dir, ".secrets.dev.yaml"), dev.File)
	assert.Equal(t, filepath.Join(dir, "trails", "dev.log"), dev.AuditLog)
	assert.Equal(t, filepath.Join(other, "prod.yaml"), cfg.Environments["prod"].File,
		"absolute paths must not be rewritten")
	assert.Empty(t, cfg.Environments["aws"].File)
}

func TestAnchorToDirMakesProviderResolveConfigRelative(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "dev",
		Environments: map[string]config.Environment{
			"dev": {Provider: "local", File: ".secrets.dev.yaml"},
		},
	}
	config.AnchorToDir(cfg, dir)
	resolved, err := config.Resolve(cfg, config.ResolveOpts{})
	require.NoError(t, err)
	assert.True(t, filepath.IsAbs(resolved.File))
	assert.Equal(t, filepath.Join(dir, ".secrets.dev.yaml"), resolved.File)
}

// TestAnchorToDirAnchorsMCPAuditLog anchors a relative mcp.audit_log at the
// config directory and leaves absolute and empty values untouched.
func TestAnchorToDirAnchorsMCPAuditLog(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		Version:      "1",
		Environments: map[string]config.Environment{"dev": {Provider: "local", File: "s.yaml"}},
		MCP:          &config.MCPConfig{AuditLog: "trails/mcp.log"},
	}
	config.AnchorToDir(cfg, dir)
	assert.Equal(t, filepath.Join(dir, "trails", "mcp.log"), cfg.MCP.AuditLog)

	abs := filepath.Join(t.TempDir(), "mcp.log")
	cfg.MCP.AuditLog = abs
	config.AnchorToDir(cfg, dir)
	assert.Equal(t, abs, cfg.MCP.AuditLog)

	cfg.MCP = nil
	assert.NotPanics(t, func() { config.AnchorToDir(cfg, dir) }, "a config without an mcp block anchors nothing")
}

// --- ResolveLocation: where an environment keeps its secrets, even when its
// configuration is incomplete ---

func TestResolveLocation_IncompleteEnvironmentKeepsItsPath(t *testing.T) {
	cfg := &config.Config{
		Version:    "1",
		DefaultEnv: "prod",
		Environments: map[string]config.Environment{
			"prod": {Provider: "local", Path: "/myapp/prod", File: "./.secrets.yaml"},
			"eu":   {Provider: "local", Path: "myapp/prod/eu/"}, // deliberately incomplete: no File
		},
	}

	_, err := config.Resolve(cfg, config.ResolveOpts{Env: "eu"})
	require.ErrorContains(t, err, "file")

	loc, err := config.ResolveLocation(cfg, config.ResolveOpts{Env: "eu"})
	require.NoError(t, err)
	assert.Equal(t, "eu", loc.EnvName)
	assert.Equal(t, "local", loc.Provider)
	assert.Equal(t, "/myapp/prod/eu/", loc.Path)
	assert.Empty(t, loc.File)
}

// ResolveLocation gives what Resolve gives, by the same precedence: flags,
// then SKRET_* and provider variables, then the environment. That covers
// the fields that tell stores apart: the region, the file and the vault.
func TestResolveLocation_FollowsResolvePrecedence(t *testing.T) {
	envs := map[string]config.Environment{
		"prod":    {Provider: "aws", Path: "/app/prod", Region: "placeholder-region-1", File: "./.secrets.yaml"},
		"staging": {Provider: "aws", Path: "/app/staging", Region: "placeholder-region-2", File: "./.secrets.yaml"},
		"vault":   {Provider: "oci", Path: "/app/vault", CompartmentID: "ocid1.compartment.oc1..placeholder", VaultID: "ocid1.vault.oc1..placeholder", KeyID: "ocid1.key.oc1..placeholder"},
		"kv":      {Provider: "azure", VaultName: "placeholder-vault", VaultURL: "https://placeholder-vault.vault.azure.net"},
	}
	cfg := &config.Config{Version: "1", DefaultEnv: "prod", Environments: envs}
	cases := map[string]struct {
		opts                           config.ResolveOpts
		vars                           map[string]string
		wantProv, wantPath, wantRegion string
	}{
		"default env":       {wantProv: "aws", wantPath: "/app/prod", wantRegion: "placeholder-region-1"},
		"env var selection": {vars: map[string]string{"SKRET_ENV": "staging"}, wantProv: "aws", wantPath: "/app/staging", wantRegion: "placeholder-region-2"},
		"env var overrides": {
			opts: config.ResolveOpts{Env: "staging"}, vars: map[string]string{"SKRET_PROVIDER": "local", "SKRET_PATH": "env-override", "AWS_REGION": "placeholder-region-3"},
			wantProv: "local", wantPath: "/env-override", wantRegion: "placeholder-region-3",
		},
		"flag overrides": {
			opts: config.ResolveOpts{Env: "staging", Provider: "local", Path: "/flag/path"}, vars: map[string]string{"SKRET_PROVIDER": "aws", "SKRET_PATH": "/env-override", "SKRET_REGION": "placeholder-region-4"},
			wantProv: "local", wantPath: "/flag/path", wantRegion: "placeholder-region-4",
		},
		"mangled flag path": {opts: config.ResolveOpts{Path: "C:/Users/x/scoop/apps/git/2.54.0/myapp/dev"}, wantProv: "aws", wantPath: "/myapp/dev", wantRegion: "placeholder-region-1"},
		"oci vault":         {opts: config.ResolveOpts{Env: "vault"}, wantProv: "oci", wantPath: "/app/vault", wantRegion: ""},
		"azure vault":       {opts: config.ResolveOpts{Env: "kv"}, wantProv: "azure", wantPath: "", wantRegion: ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			for _, k := range []string{"SKRET_ENV", "SKRET_PROVIDER", "SKRET_PATH", "SKRET_REGION", "AWS_REGION"} {
				t.Setenv(k, tc.vars[k])
			}
			loc, err := config.ResolveLocation(cfg, tc.opts)
			require.NoError(t, err)
			assert.Equal(t, tc.wantProv, loc.Provider)
			assert.Equal(t, tc.wantPath, loc.Path)
			assert.Equal(t, tc.wantRegion, loc.Region)

			resolved, err := config.Resolve(cfg, tc.opts)
			require.NoError(t, err)
			assert.Equal(t, resolved, loc)
		})
	}
}

func TestResolveLocation_UnknownOrMissingEnvironment(t *testing.T) {
	cfg := &config.Config{
		Version: "1",
		Environments: map[string]config.Environment{
			"prod":    {Provider: "aws", Path: "/app/prod"},
			"staging": {Provider: "aws", Path: "/app/staging"},
		},
	}
	_, err := config.ResolveLocation(cfg, config.ResolveOpts{Env: "nonexistent"})
	assert.ErrorContains(t, err, "nonexistent")
	_, err = config.ResolveLocation(cfg, config.ResolveOpts{})
	assert.ErrorContains(t, err, "no environment specified")
}
