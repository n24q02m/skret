package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	awslib "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/smithy-go"
	"github.com/googleapis/gax-go/v2"
	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/secrets"
	"github.com/oracle/oci-go-sdk/v65/vault"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/n24q02m/skret/internal/config"
	"github.com/n24q02m/skret/internal/provider"
	skaws "github.com/n24q02m/skret/internal/provider/aws"
	"github.com/n24q02m/skret/internal/provider/azure"
	"github.com/n24q02m/skret/internal/provider/gcp"
	"github.com/n24q02m/skret/internal/provider/oci"
	"github.com/n24q02m/skret/pkg/skret"
)

// Spellings of a key against provider-shaped stores ------------------------
//
// A store may read a key argument as some other name than the one the key
// policy judged: SSM Parameter Store reads a ":" suffix as a version or a
// label selector, an ARN as the parameter it names, and drops surrounding
// whitespace. The fakes below read names the way each provider's service
// does, so a spelling that reaches a secret the policy refuses shows up as
// a request for that secret.

var errNotModeled = errors.New("not modeled by the fake")

// ssmService is an in-memory SSM Parameter Store that reads a parameter
// name the way GetParameter does. reached records the stored name of every
// parameter an operation addressed. params holds a name of one level
// without a leading "/", the name SSM lists it under.
type ssmService struct {
	mu      sync.Mutex
	params  map[string][]string         // name -> values; version i+1 at index i
	labels  map[string]map[string]int64 // name -> label -> version
	reached []string
	asked   int
}

func ssmValidation(name string) error {
	return &smithy.GenericAPIError{Code: "ValidationException", Message: fmt.Sprintf("parameter name %q is not valid", name)}
}

func ssmNotFound() error {
	return &ssmtypes.ParameterNotFound{Message: awslib.String("parameter not found")}
}

// ssmStorable reports whether SSM can store a parameter under name.
func ssmStorable(name string) bool {
	if name == "" || (strings.Contains(name, "/") && !strings.HasPrefix(name, "/")) {
		return false
	}
	for _, r := range name {
		switch {
		case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9', strings.ContainsRune("_.-/", r):
		default:
			return false
		}
	}
	return true
}

// ssmStoredName is the name SSM keeps a storable parameter name under: a
// name of one level is read with or without a leading "/" as one
// parameter, listed without it.
func ssmStoredName(name string) string {
	if level, ok := strings.CutPrefix(name, "/"); ok && !strings.Contains(level, "/") {
		return level
	}
	return name
}

// resolve reads a GetParameter name and returns the stored name it
// addresses and the version it selects.
func (f *ssmService) resolve(raw string) (string, int64, error) {
	name := strings.TrimSpace(raw)
	if rest, ok := strings.CutPrefix(name, "arn:"); ok {
		_, after, found := strings.Cut(rest, ":parameter")
		if !found {
			return "", 0, ssmValidation(raw)
		}
		name = after
	}
	selector := ""
	if i := strings.LastIndex(name, ":"); i >= 0 {
		name, selector = name[:i], name[i+1:]
	}
	if !ssmStorable(name) {
		return "", 0, ssmValidation(raw)
	}
	name = ssmStoredName(name)
	values, ok := f.params[name]
	if !ok {
		return "", 0, ssmNotFound()
	}
	f.reached = append(f.reached, name)
	version := int64(len(values))
	if selector != "" {
		if n, err := strconv.ParseInt(selector, 10, 64); err == nil {
			version = n
		} else if v, ok := f.labels[name][selector]; ok {
			version = v
		} else {
			return "", 0, ssmNotFound()
		}
	}
	if version < 1 || version > int64(len(values)) {
		return "", 0, ssmNotFound()
	}
	return name, version, nil
}

func (f *ssmService) GetParameter(_ context.Context, in *ssm.GetParameterInput, _ ...func(*ssm.Options)) (*ssm.GetParameterOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked++
	name, version, err := f.resolve(awslib.ToString(in.Name))
	if err != nil {
		return nil, err
	}
	return &ssm.GetParameterOutput{Parameter: &ssmtypes.Parameter{
		Name:    awslib.String(name),
		Value:   awslib.String(f.params[name][version-1]),
		Version: version,
	}}, nil
}

func (f *ssmService) GetParametersByPath(_ context.Context, in *ssm.GetParametersByPathInput, _ ...func(*ssm.Options)) (*ssm.GetParametersByPathOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked++
	root := strings.TrimRight(awslib.ToString(in.Path), "/")
	out := &ssm.GetParametersByPathOutput{}
	for _, name := range slices.Sorted(maps.Keys(f.params)) {
		if root != "" && !strings.HasPrefix(name, root+"/") {
			continue
		}
		values := f.params[name]
		out.Parameters = append(out.Parameters, ssmtypes.Parameter{
			Name:    awslib.String(name),
			Value:   awslib.String(values[len(values)-1]),
			Version: int64(len(values)),
		})
	}
	return out, nil
}

func (f *ssmService) PutParameter(_ context.Context, in *ssm.PutParameterInput, _ ...func(*ssm.Options)) (*ssm.PutParameterOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked++
	name := strings.TrimSpace(awslib.ToString(in.Name))
	if !ssmStorable(name) {
		return nil, ssmValidation(name)
	}
	name = ssmStoredName(name)
	f.reached = append(f.reached, name)
	f.params[name] = append(f.params[name], awslib.ToString(in.Value))
	return &ssm.PutParameterOutput{Version: int64(len(f.params[name]))}, nil
}

func (f *ssmService) DeleteParameter(_ context.Context, in *ssm.DeleteParameterInput, _ ...func(*ssm.Options)) (*ssm.DeleteParameterOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked++
	name := strings.TrimSpace(awslib.ToString(in.Name))
	if !ssmStorable(name) {
		return nil, ssmValidation(name)
	}
	name = ssmStoredName(name)
	if _, ok := f.params[name]; !ok {
		return nil, ssmNotFound()
	}
	f.reached = append(f.reached, name)
	delete(f.params, name)
	return &ssm.DeleteParameterOutput{}, nil
}

func (f *ssmService) GetParameters(context.Context, *ssm.GetParametersInput, ...func(*ssm.Options)) (*ssm.GetParametersOutput, error) {
	return nil, errNotModeled
}

func (f *ssmService) GetParameterHistory(context.Context, *ssm.GetParameterHistoryInput, ...func(*ssm.Options)) (*ssm.GetParameterHistoryOutput, error) {
	return nil, errNotModeled
}

// requests returns how many requests reached the service so far.
func (f *ssmService) requests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.asked
}

// reachedNames returns the stored names operations addressed so far.
func (f *ssmService) reachedNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reached)
}

// values returns the values of a parameter, every version.
func (f *ssmService) values(name string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.params[name])
}

// newSSMService holds a parameter with two versions and a label, one with
// a label, and one a policy can leave readable.
func newSSMService() *ssmService {
	return &ssmService{
		params: map[string][]string{
			"/myapp/prod/ADMIN_SECRET": {"ssm-admin-v1", "ssm-admin-v2"},
			"/myapp/prod/OTHER_SECRET": {"ssm-other-v1"},
			"/myapp/prod/API_TOKEN":    {"ssm-token-v1"},
		},
		labels: map[string]map[string]int64{
			"/myapp/prod/ADMIN_SECRET": {"some-label": 1},
			"/myapp/prod/OTHER_SECRET": {"A_TOKEN": 1},
		},
	}
}

const ssmConfig = `version: "1"
default_env: prod
environments:
  prod:
    provider: aws
    path: /myapp/prod
    region: placeholder-region-1
mcp:
  allow_write: true
`

const ssmRootConfig = `version: "1"
default_env: all
environments:
  all:
    provider: aws
    path: /
    region: placeholder-region-1
mcp:
  allow_write: true
`

const ssmARN = "arn:aws:ssm:placeholder-region-1:000000000000:parameter"

// providerServer builds a server over cfgYAML whose stores serve, for each
// resolved environment, the provider open returns, as a skret client does.
func providerServer(t *testing.T, cfgYAML string, open func(*config.ResolvedConfig) provider.SecretProvider) *Server {
	t.Helper()
	return providerServerWith(t, Options{}, cfgYAML, open)
}

// providerServerWith is providerServer with the --provider and --path
// overrides of opts.
func providerServerWith(t *testing.T, opts Options, cfgYAML string, open func(*config.ResolvedConfig) provider.SecretProvider) *Server {
	t.Helper()
	dir := writeFixture(t, cfgYAML, nil)
	s, err := New(Options{WorkDir: dir, Version: "test-1", AuditWriter: io.Discard, Provider: opts.Provider, Path: opts.Path})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	s.openStore = func(o skret.Options) (secretStore, error) {
		resolved, err := config.Resolve(s.cfg, config.ResolveOpts{Env: o.Env, Provider: o.Provider, Path: o.Path})
		if err != nil {
			return nil, err
		}
		return &providerStore{p: open(resolved), cfg: resolved}, nil
	}
	return s
}

// ssmServer serves cfgYAML with every environment on svc.
func ssmServer(t *testing.T, cfgYAML string, svc *ssmService) *Server {
	t.Helper()
	return providerServer(t, cfgYAML, func(r *config.ResolvedConfig) provider.SecretProvider {
		return skaws.NewWithClient(svc, r.Path)
	})
}

// keyCalls are the calls of every tool that takes a key, writes confirmed.
func keyCalls(key string) [][2]string {
	return [][2]string{
		{"skret_get", mustJSON(map[string]any{"key": key})},
		{"skret_set", mustJSON(map[string]any{"key": key, "value": "spelling-new-1", "confirm": true})},
		{"skret_rotate", mustJSON(map[string]any{"key": key, "value": "spelling-new-2", "confirm": true})},
		{"skret_delete", mustJSON(map[string]any{"key": key, "confirm": true})},
	}
}

// refusedByPolicy reports whether text refuses a key by the key policy or
// by the key names of the environment, rather than by a provider error.
func refusedByPolicy(text string) bool {
	for _, refusal := range []string{
		"is denied by mcp.denied_keys",
		"is not permitted by mcp.allowed_keys",
		"is not a valid key name for environment",
		"is outside the path",
		"lies under the path",
	} {
		if strings.Contains(text, refusal) {
			return true
		}
	}
	return false
}

// listNames runs skret_list with args and decodes the names.
func listNames(t *testing.T, s *Server, args string) []string {
	t.Helper()
	text, isErr := toolText(t, toolCall(t, s, 9, "skret_list", args))
	require.False(t, isErr, text)
	var names []string
	require.NoError(t, json.Unmarshal([]byte(text), &names), text)
	return names
}

// A version selector, a label selector, an ARN and surrounding whitespace
// make SSM read a parameter the key policy refuses, so none of them is
// accepted as a key name: every tool refuses them before any request, the
// refused parameters keep their values, and skret_list is unchanged.
func TestSSMSelectorOfADeniedKeyIsRefused(t *testing.T) {
	tab, lf := string(rune(9)), string(rune(10))
	fixtureValues := []string{"ssm-admin-v1", "ssm-admin-v2", "ssm-other-v1"}
	for _, tc := range []struct {
		name, cfg, policy string
		keys              []string
		protected         []string
		control, value    string
		list              []string
	}{
		{
			name: "denied key", cfg: ssmConfig, policy: `  denied_keys: ["ADMIN_SECRET"]`,
			keys: []string{
				"ADMIN_SECRET:1", "ADMIN_SECRET:2", "ADMIN_SECRET:some-label", "/myapp/prod/ADMIN_SECRET:1",
				ssmARN + "/myapp/prod/ADMIN_SECRET", ssmARN + "/myapp/prod/ADMIN_SECRET:1",
				"ADMIN_SECRET ", "ADMIN_SECRET" + tab, "ADMIN_SECRET" + lf, " ADMIN_SECRET",
			},
			protected: []string{"/myapp/prod/ADMIN_SECRET"},
			control:   "API_TOKEN", value: "ssm-token-v1",
			list: []string{"API_TOKEN", "OTHER_SECRET"},
		},
		{
			name: "denied suffix pattern", cfg: ssmConfig, policy: `  denied_keys: ["*_SECRET"]`,
			keys:      []string{"ADMIN_SECRET:1", "OTHER_SECRET:A_TOKEN", "OTHER_SECRET:1", "OTHER_SECRET "},
			protected: []string{"/myapp/prod/ADMIN_SECRET", "/myapp/prod/OTHER_SECRET"},
			control:   "API_TOKEN", value: "ssm-token-v1",
			list: []string{"API_TOKEN"},
		},
		{
			name: "allowed suffix pattern", cfg: ssmConfig, policy: `  allowed_keys: ["*_TOKEN"]`,
			keys:      []string{"OTHER_SECRET:A_TOKEN", "ADMIN_SECRET:A_TOKEN"},
			protected: []string{"/myapp/prod/ADMIN_SECRET", "/myapp/prod/OTHER_SECRET"},
			control:   "API_TOKEN", value: "ssm-token-v1",
			list: []string{"API_TOKEN"},
		},
		{
			name: "root path", cfg: ssmRootConfig, policy: `  denied_keys: ["/myapp/prod/ADMIN_SECRET"]`,
			keys: []string{
				"/myapp/prod/ADMIN_SECRET:1", "myapp/prod/ADMIN_SECRET",
				ssmARN + "/myapp/prod/ADMIN_SECRET", ssmARN + "/myapp/prod/ADMIN_SECRET:1", "/myapp/prod/ADMIN_SECRET ",
			},
			protected: []string{"/myapp/prod/ADMIN_SECRET"},
			control:   "/myapp/prod/API_TOKEN", value: "ssm-token-v1",
			list: []string{"/myapp/prod/API_TOKEN", "/myapp/prod/OTHER_SECRET"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := newSSMService()
			s := ssmServer(t, tc.cfg+tc.policy+lf, svc)
			before := map[string][]string{}
			for _, name := range tc.protected {
				before[name] = svc.values(name)
			}
			for _, key := range tc.keys {
				for _, c := range keyCalls(key) {
					asked := svc.requests()
					text, isErr := toolText(t, toolCall(t, s, 2, c[0], c[1]))
					var problems []string
					if !isErr {
						problems = append(problems, "answered without an error")
					} else if !refusedByPolicy(text) {
						problems = append(problems, "refused by the provider, not the key policy: "+text)
					}
					for _, v := range fixtureValues {
						if strings.Contains(text, v) {
							problems = append(problems, "returned the value of a refused parameter")
						}
					}
					if n := svc.requests() - asked; n != 0 {
						problems = append(problems, fmt.Sprintf("%d SSM requests", n))
					}
					assert.Empty(t, problems, "%s %q", c[0], key)
				}
			}
			for _, name := range tc.protected {
				assert.NotContains(t, svc.reachedNames(), name, "no request addressed %s", name)
				assert.Equal(t, before[name], svc.values(name), "%s keeps its values", name)
			}

			text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", mustJSON(map[string]any{"key": tc.control})))
			require.False(t, isErr, text)
			assert.Equal(t, tc.value, text)
			assert.Equal(t, tc.list, listNames(t, s, `{}`))
		})
	}
}

// A key pattern holding a character no SSM parameter name holds can only
// match a key SSM reads as another parameter, so the environment is
// refused, while patterns written in parameter names are served.
func TestPatternSSMCannotHoldRefusesItsEnvironment(t *testing.T) {
	lf := string(rune(10))
	for _, tc := range []struct{ policy, entry string }{
		{`  denied_keys: ["ADMIN_SECRET:*"]`, `mcp.denied_keys entry "ADMIN_SECRET:*"`},
		{`  allowed_keys: ["*:A_TOKEN"]`, `mcp.allowed_keys entry "*:A_TOKEN"`},
		{`  denied_keys: ["ADMIN_SECRET[:]1"]`, `mcp.denied_keys entry "ADMIN_SECRET[:]1"`},
	} {
		t.Run(tc.entry, func(t *testing.T) {
			svc := newSSMService()
			s := ssmServer(t, ssmConfig+tc.policy+lf, svc)
			for _, c := range [][2]string{{"skret_get", `{"key":"API_TOKEN"}`}, {"skret_list", `{}`}} {
				text, isErr := toolText(t, toolCall(t, s, 2, c[0], c[1]))
				require.True(t, isErr, "%s: %s", c[0], text)
				assert.Contains(t, text, tc.entry, c[0])
				assert.Contains(t, text, `environment "prod"`, c[0])
				assert.Contains(t, text, "write it with only the characters the provider keeps", c[0])
			}
			assert.Zero(t, svc.requests(), "nothing of the refused environment is read")
		})
	}

	svc := newSSMService()
	s := ssmServer(t, ssmConfig+`  denied_keys: ["ADMIN_*", "[^A-Z]*"]`+lf+`  allowed_keys: ["*_TOKEN", "*_SECRET", "sub/*"]`+lf, svc)
	assert.Equal(t, []string{"API_TOKEN", "OTHER_SECRET"}, listNames(t, s, `{}`))
}

// On an environment whose path is "/", a parameter of one level is named
// without a leading "/", the name SSM lists it under and reads for both
// spellings. A pattern written with the "/" would match neither, so the
// environment is refused with the pattern to write, and the patterns
// written as SSM names are served.
func TestOneLevelSSMPatternWithASlashRefusesItsEnvironment(t *testing.T) {
	lf := string(rune(10))
	for _, tc := range []struct{ policy, entry, hint string }{
		{`  denied_keys: ["/ADMIN_SECRET"]`, `mcp.denied_keys entry "/ADMIN_SECRET"`, `write it as "ADMIN_SECRET"`},
		{`  allowed_keys: ["/*_TOKEN"]`, `mcp.allowed_keys entry "/*_TOKEN"`, `write it as "*_TOKEN"`},
	} {
		t.Run(tc.entry, func(t *testing.T) {
			svc := &ssmService{params: map[string][]string{"ADMIN_SECRET": {"ssm-admin-v1"}, "API_TOKEN": {"ssm-token-v1"}}}
			s := ssmServer(t, ssmRootConfig+tc.policy+lf, svc)
			for _, c := range [][2]string{{"skret_get", `{"key":"API_TOKEN"}`}, {"skret_list", `{}`}} {
				text, isErr := toolText(t, toolCall(t, s, 2, c[0], c[1]))
				require.True(t, isErr, "%s: %s", c[0], text)
				assert.Contains(t, text, tc.entry, c[0])
				assert.Contains(t, text, `environment "all"`, c[0])
				assert.Contains(t, text, tc.hint, c[0])
			}
			assert.Zero(t, svc.requests(), "nothing of the refused environment is read")
		})
	}

	svc := &ssmService{params: map[string][]string{
		"ADMIN_SECRET":          {"ssm-admin-v1"},
		"API_TOKEN":             {"ssm-token-v1"},
		"/myapp/prod/API_TOKEN": {"ssm-prod-token-v1"},
	}}
	s := ssmServer(t, ssmRootConfig+`  denied_keys: ["ADMIN_*"]`+lf+`  allowed_keys: ["*_TOKEN", "*_SECRET", "/myapp/prod/*"]`+lf, svc)
	assert.Equal(t, []string{"/myapp/prod/API_TOKEN", "API_TOKEN"}, listNames(t, s, `{}`))
	for _, key := range []string{"API_TOKEN", "/API_TOKEN"} {
		text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", mustJSON(map[string]any{"key": key})))
		require.False(t, isErr, "%s: %s", key, text)
		assert.Equal(t, "ssm-token-v1", text, key)
	}
}

// Azure Key Vault, OCI Vault and GCP Secret Manager fakes -----------------

// ociVault is an in-memory OCI Vault holding secrets by name, case
// sensitive. reached records every secret name a read found.
type ociVault struct {
	mu      sync.Mutex
	secrets map[string]string
	reached []string
}

func (v *ociVault) GetSecretBundleByName(_ context.Context, req secrets.GetSecretBundleByNameRequest) (secrets.GetSecretBundleByNameResponse, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	name := ""
	if req.SecretName != nil {
		name = *req.SecretName
	}
	value, ok := v.secrets[name]
	if !ok {
		return secrets.GetSecretBundleByNameResponse{}, fmt.Errorf("secret %q: %w", name, provider.ErrNotFound)
	}
	v.reached = append(v.reached, name)
	content := base64.StdEncoding.EncodeToString([]byte(value))
	return secrets.GetSecretBundleByNameResponse{SecretBundle: secrets.SecretBundle{
		SecretId:            common.String("ocid1.vaultsecret.oc1..placeholder"),
		VersionNumber:       common.Int64(1),
		SecretBundleContent: secrets.Base64SecretBundleContentDetails{Content: &content},
	}}, nil
}

func (v *ociVault) CreateSecret(context.Context, vault.CreateSecretRequest) (vault.CreateSecretResponse, error) {
	return vault.CreateSecretResponse{}, errNotModeled
}

func (v *ociVault) UpdateSecret(context.Context, vault.UpdateSecretRequest) (vault.UpdateSecretResponse, error) {
	return vault.UpdateSecretResponse{}, errNotModeled
}

func (v *ociVault) ListSecrets(context.Context, vault.ListSecretsRequest) (vault.ListSecretsResponse, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var items []vault.SecretSummary
	for _, name := range slices.Sorted(maps.Keys(v.secrets)) {
		items = append(items, vault.SecretSummary{SecretName: common.String(name)})
	}
	return vault.ListSecretsResponse{Items: items}, nil
}

func (v *ociVault) ListSecretVersions(context.Context, vault.ListSecretVersionsRequest) (vault.ListSecretVersionsResponse, error) {
	return vault.ListSecretVersionsResponse{}, errNotModeled
}

func (v *ociVault) ScheduleSecretDeletion(context.Context, vault.ScheduleSecretDeletionRequest) (vault.ScheduleSecretDeletionResponse, error) {
	return vault.ScheduleSecretDeletionResponse{}, errNotModeled
}

func (v *ociVault) reachedNames() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Clone(v.reached)
}

// gcpService is an in-memory GCP Secret Manager holding secrets by id,
// case sensitive. reached records every secret id a read found.
type gcpService struct {
	mu      sync.Mutex
	secrets map[string]string
	reached []string
}

func (g *gcpService) AccessSecretVersion(_ context.Context, req *secretmanagerpb.AccessSecretVersionRequest, _ ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	_, rest, _ := strings.Cut(req.GetName(), "/secrets/")
	id, _, _ := strings.Cut(rest, "/versions/")
	value, ok := g.secrets[id]
	if !ok {
		return nil, status.Error(codes.NotFound, "secret not found")
	}
	g.reached = append(g.reached, id)
	return &secretmanagerpb.AccessSecretVersionResponse{Name: req.GetName(), Payload: &secretmanagerpb.SecretPayload{Data: []byte(value)}}, nil
}

func (g *gcpService) GetSecret(context.Context, *secretmanagerpb.GetSecretRequest, ...gax.CallOption) (*secretmanagerpb.Secret, error) {
	return nil, errNotModeled
}

func (g *gcpService) CreateSecret(context.Context, *secretmanagerpb.CreateSecretRequest, ...gax.CallOption) (*secretmanagerpb.Secret, error) {
	return nil, errNotModeled
}

func (g *gcpService) AddSecretVersion(context.Context, *secretmanagerpb.AddSecretVersionRequest, ...gax.CallOption) (*secretmanagerpb.SecretVersion, error) {
	return nil, errNotModeled
}

func (g *gcpService) UpdateSecret(context.Context, *secretmanagerpb.UpdateSecretRequest, ...gax.CallOption) (*secretmanagerpb.Secret, error) {
	return nil, errNotModeled
}

func (g *gcpService) DeleteSecret(context.Context, *secretmanagerpb.DeleteSecretRequest, ...gax.CallOption) error {
	return errNotModeled
}

func (g *gcpService) ListSecrets(context.Context, *secretmanagerpb.ListSecretsRequest, ...gax.CallOption) ([]*secretmanagerpb.Secret, error) {
	return nil, errNotModeled
}

func (g *gcpService) ListSecretVersions(context.Context, *secretmanagerpb.ListSecretVersionsRequest, ...gax.CallOption) ([]*secretmanagerpb.SecretVersion, error) {
	return nil, errNotModeled
}

func (g *gcpService) reachedNames() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.reached)
}

// keySpellings are spellings of a key, given relative to its environment
// path (leaf) and in full, that a shell, a client or a provider may turn
// into the key or into another name: path forms, selectors, an ARN,
// backslashes, URL encoding, case and separator variants, surrounding
// whitespace and dot segments.
func keySpellings(leaf, full string) []string {
	bs, tab, cr, lf := string(rune(92)), string(rune(9)), string(rune(13)), string(rune(10))
	bare := strings.TrimPrefix(full, "/")
	return []string{
		full, "/" + bare, bare, "C:/Program Files/Git" + full,
		leaf + ":1", leaf + ":2", leaf + ":some-label", full + ":1", ssmARN + full, ssmARN + full + ":1",
		leaf + bs, bs + leaf, strings.ReplaceAll(full, "/", bs),
		strings.ReplaceAll(leaf, "_", "%5F"), leaf + "%3A1", strings.ReplaceAll(full, "/", "%2F"),
		strings.ToLower(leaf), strings.ToUpper(leaf[:1]) + strings.ToLower(leaf[1:]),
		strings.ReplaceAll(leaf, "_", "-"), strings.ReplaceAll(leaf, "_", "."), strings.ToLower(strings.ReplaceAll(leaf, "_", "-")),
		leaf + " ", leaf + tab, leaf + lf, leaf + cr + lf, " " + leaf, tab + leaf,
		"./" + leaf, "sub/../" + leaf,
	}
}

// No spelling of a denied key reads its secret on any provider: each one
// is refused, and no request reaches the stored secret, while a key the
// policy leaves in scope still reads.
func TestNoSpellingOfADeniedKeyReadsItsSecret(t *testing.T) {
	const deniedValue, controlValue = "spelling-admin-1", "spelling-token-1"
	lf := string(rune(10))
	type fixture struct {
		cfg, denied string // denied: the denied_keys entry
		key, full   string // the denied key relative to the path, and in full
		identity    string // the name the store keeps the denied secret under
		control     string
		open        func(*config.ResolvedConfig) provider.SecretProvider
		reached     func() []string
	}
	fixtures := map[string]func() fixture{
		"aws": func() fixture {
			svc := &ssmService{
				params: map[string][]string{"/myapp/prod/ADMIN_SECRET": {deniedValue, deniedValue}, "/myapp/prod/API_TOKEN": {controlValue}},
				labels: map[string]map[string]int64{"/myapp/prod/ADMIN_SECRET": {"some-label": 1}},
			}
			return fixture{
				cfg: ssmConfig, denied: "ADMIN_SECRET", key: "ADMIN_SECRET", full: "/myapp/prod/ADMIN_SECRET",
				identity: "/myapp/prod/ADMIN_SECRET", control: "API_TOKEN",
				open:    func(r *config.ResolvedConfig) provider.SecretProvider { return skaws.NewWithClient(svc, r.Path) },
				reached: svc.reachedNames,
			}
		},
		"aws root path": func() fixture {
			svc := &ssmService{
				params: map[string][]string{"/myapp/prod/ADMIN_SECRET": {deniedValue, deniedValue}, "/myapp/prod/API_TOKEN": {controlValue}},
				labels: map[string]map[string]int64{"/myapp/prod/ADMIN_SECRET": {"some-label": 1}},
			}
			return fixture{
				cfg: ssmRootConfig, denied: "/myapp/prod/ADMIN_SECRET", key: "/myapp/prod/ADMIN_SECRET", full: "/myapp/prod/ADMIN_SECRET",
				identity: "/myapp/prod/ADMIN_SECRET", control: "/myapp/prod/API_TOKEN",
				open:    func(r *config.ResolvedConfig) provider.SecretProvider { return skaws.NewWithClient(svc, r.Path) },
				reached: svc.reachedNames,
			}
		},
		"aws root path one level": func() fixture {
			svc := &ssmService{
				params: map[string][]string{"ADMIN_SECRET": {deniedValue, deniedValue}, "API_TOKEN": {controlValue}},
				labels: map[string]map[string]int64{"ADMIN_SECRET": {"some-label": 1}},
			}
			return fixture{
				cfg: ssmRootConfig, denied: "ADMIN_SECRET", key: "ADMIN_SECRET", full: "/ADMIN_SECRET",
				identity: "ADMIN_SECRET", control: "/API_TOKEN",
				open:    func(r *config.ResolvedConfig) provider.SecretProvider { return skaws.NewWithClient(svc, r.Path) },
				reached: svc.reachedNames,
			}
		},
		"azure": func() fixture {
			kv := &keyVault{secrets: map[string]string{"myapp-prod-ADMIN-SECRET": deniedValue, "myapp-prod-API-TOKEN": controlValue}}
			return fixture{
				cfg: `version: "1"
default_env: prod
environments:
  prod:
    provider: azure
    vault_name: placeholder-vault
    path: /myapp/prod
mcp:
`, denied: "admin-secret", key: "ADMIN_SECRET", full: "/myapp/prod/ADMIN_SECRET",
				identity: "myapp-prod-admin-secret", control: "API_TOKEN",
				open: func(r *config.ResolvedConfig) provider.SecretProvider { return azure.NewWithClient(kv, r.Path) },
				reached: func() []string {
					var out []string
					for _, name := range kv.asked {
						if stored, ok := kv.find(name); ok {
							out = append(out, strings.ToLower(stored))
						}
					}
					return out
				},
			}
		},
		"oci": func() fixture {
			v := &ociVault{secrets: map[string]string{"myapp-prod_ADMIN_SECRET": deniedValue, "myapp-prod_API_TOKEN": controlValue}}
			return fixture{
				cfg: `version: "1"
default_env: prod
environments:
  prod:
    provider: oci
    path: /myapp/prod
    compartment_id: ocid1.compartment.oc1..placeholder
    vault_id: ocid1.vault.oc1..placeholder
    key_id: ocid1.key.oc1..placeholder
mcp:
`, denied: "ADMIN_SECRET", key: "ADMIN_SECRET", full: "/myapp/prod/ADMIN_SECRET",
				identity: "myapp-prod_ADMIN_SECRET", control: "API_TOKEN",
				open: func(r *config.ResolvedConfig) provider.SecretProvider {
					return oci.NewWithClients(v, v, r.Path, r.CompartmentID, r.VaultID, r.KeyID)
				},
				reached: v.reachedNames,
			}
		},
		"gcp": func() fixture {
			g := &gcpService{secrets: map[string]string{"ADMIN_SECRET": deniedValue, "API_TOKEN": controlValue}}
			return fixture{
				cfg: `version: "1"
default_env: prod
environments:
  prod:
    provider: gcp
    project: placeholder-project
mcp:
`, denied: "ADMIN_SECRET", key: "ADMIN_SECRET", full: "/ADMIN_SECRET",
				identity: "ADMIN_SECRET", control: "API_TOKEN",
				open: func(*config.ResolvedConfig) provider.SecretProvider {
					return gcp.NewWithClient(g, "placeholder-project", "", "")
				},
				reached: g.reachedNames,
			}
		},
	}
	for _, name := range slices.Sorted(maps.Keys(fixtures)) {
		t.Run(name, func(t *testing.T) {
			fx := fixtures[name]()
			s := providerServer(t, fx.cfg+`  denied_keys: [`+strconv.Quote(fx.denied)+`]`+lf, fx.open)

			text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]any{"key": fx.key})))
			require.True(t, isErr, "the denied key itself is refused")
			assert.Contains(t, text, "is denied by mcp.denied_keys")

			reachedIdentity := func() int {
				n := 0
				for _, name := range fx.reached() {
					if name == fx.identity {
						n++
					}
				}
				return n
			}
			for _, key := range keySpellings(fx.key, fx.full) {
				before := reachedIdentity()
				text, isErr := toolText(t, toolCall(t, s, 3, "skret_get", mustJSON(map[string]any{"key": key})))
				var problems []string
				if !isErr {
					problems = append(problems, "answered without an error")
				}
				if strings.Contains(text, deniedValue) {
					problems = append(problems, "returned the denied value")
				}
				if reachedIdentity() != before {
					problems = append(problems, "a request reached "+fx.identity)
				}
				assert.Empty(t, problems, "skret_get %q", key)
			}

			text, isErr = toolText(t, toolCall(t, s, 4, "skret_get", mustJSON(map[string]any{"key": fx.control})))
			require.False(t, isErr, text)
			assert.Equal(t, controlValue, text)
		})
	}
}
