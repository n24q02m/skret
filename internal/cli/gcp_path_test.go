package cli_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	skret "github.com/n24q02m/skret/pkg/skret"
)

// A gcp environment has no path: GCP secret ids are flat, so a key under a
// path names no secret id, and a list under it reports ids that a read
// under the same path resolves to another, invalid id. A path set by
// --path or SKRET_PATH therefore fails the command as a configuration
// error, before the provider is built, and the error names the setting.
func TestGCPEnvironmentRejectsAPathOverride(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, ".skret.yaml")
	require.NoError(t, os.WriteFile(cfgPath, []byte(`version: "1"
default_env: prod
environments:
  prod:
    provider: gcp
    project: path-override-test
`), 0o644))
	// A missing credentials file stops provider construction before any
	// dial, so the command never reaches Secret Manager.
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(dir, "missing-adc.json"))
	t.Setenv("GOOGLE_CLOUD_PROJECT", "")
	t.Setenv("SKRET_ENV", "")
	t.Setenv("SKRET_PROVIDER", "")

	for _, tc := range []struct {
		name      string
		args      []string
		skretPath string
		setting   string
	}{
		{name: "list with --path", args: []string{"list", "--path", "/app/prod"}, setting: "--path"},
		{name: "get with --path", args: []string{"get", "DB_URL", "--path", "/app/prod"}, setting: "--path"},
		{name: "env with --path", args: []string{"env", "--path", "/app/prod"}, setting: "--path"},
		{name: "list with SKRET_PATH", args: []string{"list"}, skretPath: "/app/prod", setting: "SKRET_PATH"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SKRET_PATH", tc.skretPath)
			_, err := runCLICombined(t, append([]string{"--config", cfgPath}, tc.args...)...)
			require.Error(t, err)
			assert.Equal(t, skret.ExitConfigError, skret.ExitCode(err), err.Error())
			assert.ErrorContains(t, err, `path "/app/prod" (from `+tc.setting+`) must be empty for gcp provider`)
		})
	}
}
