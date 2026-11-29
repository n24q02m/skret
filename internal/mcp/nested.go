package mcp

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/n24q02m/skret/internal/config"
	"github.com/n24q02m/skret/internal/provider"
	skaws "github.com/n24q02m/skret/internal/provider/aws"
	"github.com/n24q02m/skret/internal/provider/azure"
	"github.com/n24q02m/skret/pkg/skret"
)

// Environments whose paths nest ----------------------------------------------
//
// Environments on one provider may share its store, and the path of one
// may then hold the secrets of another: on AWS /myapp/prod/eu lies under
// /myapp/prod, and an OCI vault keeps the key X of path /myapp/prod as the
// secret myapp-prod_X, which an environment with path / names
// myapp-prod_X. The inner environment's secret then also has a name
// relative to the outer path, and mcp.allowed_envs and the key patterns,
// written for names relative to the inner path, would not judge it under
// that name. Nesting is therefore judged on the names the store keeps
// secrets under (provider.KeyNamer.StoredName), not on how the paths are
// spelled: an environment is inner when every name its keys are stored
// under begins with a stored prefix that is longer than, and begins with,
// the stored prefix of the outer environment. A key of the outer
// environment stored under the prefix of an inner one is refused, whether
// or not mcp.allowed_envs permits the inner environment, and skret_list
// leaves such keys out, so a secret is reached only through the
// environment with the most specific stored prefix that holds it. Two
// environments with one stored prefix, one path spelled two ways, are
// aliases: neither lies inside the other, and both serve the same
// secrets. An environment is inner whether or not its
// configuration is complete, since its path alone says where its secrets
// are kept.
//
// Two environments on one provider are on different stores, and neither
// lies inside the other, only when their configuration tells the stores
// apart without doubt (distinctStores); any other pair is taken to share
// one store.

// innerEnv is an environment whose secrets the store keeps under names
// that begin with prefix, inside the names of the environment a call
// names.
type innerEnv struct {
	env, path, prefix string
}

// innerEnvs returns the environments other than env, on the store of env
// that c opens, whose stored prefix lies inside that of root, the path of
// env. Environments resolve exactly as envPath resolves them, but an
// environment whose configuration is incomplete is still counted. An
// environment on another provider, or on a store distinctStores tells
// apart, is left out; any other is taken to share the store. An
// environment that cannot be resolved fails the call.
func (s *Server) innerEnvs(env, root string, c secretStore) ([]innerEnv, error) {
	namer := keyNamerOf(c)
	// A root under which the provider stores no key leaves own empty; no
	// key of env is then stored, so none is refused here.
	own, _ := storedPrefix(namer, root)
	envCfg := c.Config()
	// Whether an AWS environment has a configured endpoint depends on its
	// profile alone (skaws.ConfiguredEndpoint), and finding out loads the
	// shared AWS configuration, so this call loads it once per profile, not
	// twice per environment.
	endpoints := map[string]bool{}
	endpoint := func(r *config.ResolvedConfig) bool {
		configured, ok := endpoints[r.Profile]
		if !ok {
			configured = configuredEndpoint(r)
			endpoints[r.Profile] = configured
		}
		return configured
	}
	var inner []innerEnv
	for _, other := range s.envNames() {
		if other == env {
			continue
		}
		o, err := config.ResolveLocation(s.cfg, config.ResolveOpts{Env: other, Provider: s.opts.Provider, Path: s.opts.Path})
		if err != nil {
			return nil, skret.NewError(skret.ExitConfigError, "failed to resolve configuration", err)
		}
		if o.Provider != envCfg.Provider || distinctStores(envCfg, o, endpoint) {
			continue
		}
		path := strings.TrimRight(o.Path, "/")
		if prefix, ok := storedPrefix(namer, path); ok && len(prefix) > len(own) && strings.HasPrefix(prefix, own) {
			inner = append(inner, innerEnv{env: other, path: path, prefix: prefix})
		}
	}
	return inner, nil
}

// distinctStores reports whether a and b, environments on one provider,
// keep their secrets in different stores. Only what tells two stores
// apart without doubt counts: two local files that both exist and are not
// one file, by any spelling or link; two AWS region codes, while neither
// client has a configured endpoint that may send both to one endpoint;
// two OCI vault OCIDs, compared without surrounding space and case folded;
// two Key Vault names read from vault hosts of a known Azure cloud. Every
// other pair is taken as one store, among them a local file not yet
// created, an AWS region left to the shared configuration, a vault URL on
// any other host, the same vault name in two clouds, and every GCP pair,
// which holds no path. endpoint reports whether the client of an AWS
// environment has a configured endpoint, as configuredEndpoint does.
func distinctStores(a, b *config.ResolvedConfig, endpoint func(*config.ResolvedConfig) bool) bool {
	switch a.Provider {
	case "local":
		return distinctFiles(a.File, b.File)
	case "aws":
		return awsRegion(a.Region) && awsRegion(b.Region) && a.Region != b.Region &&
			!endpoint(a) && !endpoint(b)
	case "oci":
		va, vb := strings.TrimSpace(a.VaultID), strings.TrimSpace(b.VaultID)
		return va != "" && vb != "" && !strings.EqualFold(va, vb)
	case "azure":
		va, okA := keyVaultName(a)
		vb, okB := keyVaultName(b)
		return okA && okB && va != vb
	}
	return false
}

// configuredEndpoint is skaws.ConfiguredEndpoint, a variable so tests can
// count the calls.
var configuredEndpoint = skaws.ConfiguredEndpoint

// distinctFiles reports whether a and b are two existing files that are
// not one file.
func distinctFiles(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	return errA == nil && errB == nil && !os.SameFile(fa, fb)
}

// regionCode is the form of an AWS region code, such as eu-west-1.
var regionCode = regexp.MustCompile(`^[a-z]+(-[a-z]+)+-\d+$`)

// awsRegion reports whether region is an AWS region code that names one
// region's store: a FIPS pseudo-region (fips-us-east-1, us-east-1-fips)
// reaches the store of another region, and any other spelling is not told
// apart from the region it may name.
func awsRegion(region string) bool {
	return regionCode.MatchString(region) && !slices.Contains(strings.Split(region, "-"), "fips")
}

// vaultSuffixes are the Key Vault DNS suffixes of the Azure clouds: the
// public cloud, Azure China and Azure US Government.
var vaultSuffixes = []string{"vault.azure.net", "vault.azure.cn", "vault.usgovcloudapi.net"}

// keyVaultName returns the name of the vault r reads, case folded: the
// first label of its host, when the rest of the host is the Key Vault
// suffix of an Azure cloud. ok is false for any other host, such as a
// proxy, whose vault the host does not name.
func keyVaultName(r *config.ResolvedConfig) (string, bool) {
	raw, err := azure.ResolveVaultURL(r.VaultURL, r.VaultName)
	if err != nil {
		return "", false
	}
	// ResolveVaultURL returns a URL it has parsed.
	u, _ := url.Parse(raw)
	name, suffix, _ := strings.Cut(strings.ToLower(u.Hostname()), ".")
	return name, name != "" && slices.Contains(vaultSuffixes, suffix)
}

// storedName returns the name the store keeps the secret of key under,
// with the provider configured with path: the key itself when namer is
// nil, as the provider then stores every key under its own name.
func storedName(namer provider.KeyNamer, path, key string) (string, error) {
	if namer == nil {
		return key, nil
	}
	return namer.StoredName(path, key)
}

// storedPrefix returns the beginning shared by the stored names of the
// keys under path: the part of those names that path itself contributes.
// ok is false when the provider stores no key under path.
func storedPrefix(namer provider.KeyNamer, path string) (string, bool) {
	var names [2]string
	for i, rel := range []string{"a", "b"} {
		key := rel
		if path != "" {
			key = path + "/" + rel
		}
		name, err := storedName(namer, path, key)
		if err != nil {
			return "", false
		}
		names[i] = name
	}
	a, b := names[0], names[1]
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return a[:n], true
}

// innerEnvOf returns the inner environment whose stored prefix begins
// stored, the name a key of the outer environment is stored under: the one
// with the longest prefix when several do.
func innerEnvOf(inner []innerEnv, stored string) (innerEnv, bool) {
	var found innerEnv
	for _, e := range inner {
		if strings.HasPrefix(stored, e.prefix) && len(e.prefix) > len(found.prefix) {
			found = e
		}
	}
	return found, found.env != ""
}

// innerKeyErr refuses raw, a key of env that lies under the path of the
// inner environment e.
func innerKeyErr(env, raw string, e innerEnv) error {
	return deny(reasonKeyOutsidePath, skret.WithRemediation(
		skret.NewError(skret.ExitValidationError, fmt.Sprintf("key %q of environment %q lies under the path %s of environment %q", raw, env, e.path, e.env), nil),
		"pass env "+e.env+" with the key name relative to "+e.path+"/; mcp.allowed_envs and the key patterns apply to it there"))
}
