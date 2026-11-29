package aws

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/n24q02m/skret/internal/auth"
	"github.com/n24q02m/skret/internal/config"
)

// ConfiguredEndpoint reports an endpoint wherever the SSM client New
// builds would take one from: the shared configuration profile New selects,
// its services section for SSM, or the endpoint variables. A profile that
// cannot be loaded reports one too, as its endpoint is unknown. The region
// does not change the answer.
func TestConfiguredEndpoint(t *testing.T) {
	const endpoint = "http://127.0.0.1:1"
	for _, tc := range []struct {
		name, sharedConfig, profile string
		vars                        map[string]string
		stored                      *auth.Credential
		want                        bool
	}{
		{name: "no endpoint", sharedConfig: "[profile plain]\nregion = eu-west-1\n", profile: "plain"},
		{name: "no shared configuration"},
		{name: "profile endpoint_url", sharedConfig: "[profile proxy]\nendpoint_url = " + endpoint + "\n", profile: "proxy", want: true},
		{name: "default profile endpoint_url", sharedConfig: "[default]\nendpoint_url = " + endpoint + "\n", want: true},
		{
			name:         "services section for SSM",
			sharedConfig: "[profile proxy]\nservices = local\n[services local]\nssm =\n  endpoint_url = " + endpoint + "\n",
			profile:      "proxy", want: true,
		},
		{
			name:         "services section for another service",
			sharedConfig: "[profile proxy]\nservices = local\n[services local]\nsts =\n  endpoint_url = " + endpoint + "\n",
			profile:      "proxy",
		},
		{
			name:         "endpoint of a profile not selected",
			sharedConfig: "[profile plain]\nregion = eu-west-1\n[profile proxy]\nendpoint_url = " + endpoint + "\n",
			profile:      "plain",
		},
		{
			name:         "configured endpoints ignored",
			sharedConfig: "[profile proxy]\nendpoint_url = " + endpoint + "\nignore_configured_endpoint_urls = true\n",
			profile:      "proxy",
		},
		{name: "AWS_ENDPOINT_URL", vars: map[string]string{"AWS_ENDPOINT_URL": endpoint}, want: true},
		{name: "AWS_ENDPOINT_URL_SSM", vars: map[string]string{"AWS_ENDPOINT_URL_SSM": endpoint}, want: true},
		{
			name: "AWS_ENDPOINT_URL ignored by the environment",
			vars: map[string]string{"AWS_ENDPOINT_URL": endpoint, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true"},
		},
		{
			name: "AWS_ENDPOINT_URL_SSM ignored by the environment",
			vars: map[string]string{"AWS_ENDPOINT_URL_SSM": endpoint, "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true"},
		},
		{name: "missing profile", sharedConfig: "[profile plain]\nregion = eu-west-1\n", profile: "absent", want: true},
		{
			name:         "stored profile",
			sharedConfig: "[profile proxy]\nendpoint_url = " + endpoint + "\n",
			stored:       &auth.Credential{Method: "profile", Metadata: map[string]string{"profile": "proxy"}},
			want:         true,
		},
		{
			name:         "stored access key reads the default profile",
			sharedConfig: "[default]\nendpoint_url = " + endpoint + "\n[profile plain]\nregion = eu-west-1\n",
			profile:      "plain",
			stored:       &auth.Credential{Method: "access-key", Token: "placeholder-secret", Metadata: map[string]string{"access_key_id": "placeholder-id"}},
			want:         true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateAWSConfig(t)
			configFile := filepath.Join(t.TempDir(), "config")
			require.NoError(t, os.WriteFile(configFile, []byte(tc.sharedConfig), 0o600))
			t.Setenv("AWS_CONFIG_FILE", configFile)
			for _, k := range []string{"AWS_ENDPOINT_URL", "AWS_ENDPOINT_URL_SSM", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS"} {
				t.Setenv(k, tc.vars[k])
			}
			stubStoredCredential(t, tc.stored)
			got := ConfiguredEndpoint(&config.ResolvedConfig{Provider: "aws", Region: "eu-west-1", Profile: tc.profile})
			assert.Equal(t, tc.want, got)
			for _, region := range []string{"", "us-gov-west-1"} {
				assert.Equal(t, tc.want, ConfiguredEndpoint(&config.ResolvedConfig{Provider: "aws", Region: region, Profile: tc.profile}),
					"region %q", region)
			}
		})
	}
}
