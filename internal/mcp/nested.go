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
	var inner []innerEnv
	for _, other := range s.envNames() {
		if other == env {
			continue
		}
		o, err := config.ResolveLocation(s.cfg, config.ResolveOpts{Env: other, Provider: s.opts.Provider, Path: s.opts.Path})
		if err != nil {
			return nil, skret.NewError(skret.ExitConfigError, "failed to resolve configuration", err)
		}
		if o.Provider != envCfg.Provider || distinctStores(envCfg, o) {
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
// one file, by any spelling or link; two AWS region codes, while no
// endpoint override may send both to one endpoint; two OCI vault OCIDs,
// case folded; two Key Vault names. Every other pair is taken as one
// store, among them a local file not yet created, an AWS region left to
// the shared configuration, the same vault name in two clouds, and every
// GCP pair, which holds no path.
func distinctStores(a, b *config.ResolvedConfig) bool {
	switch a.Provider {
	case "local":
		return distinctFiles(a.File, b.File)
	case "aws":
		return os.Getenv("AWS_ENDPOINT_URL_SSM") == "" && os.Getenv("AWS_ENDPOINT_URL") == "" &&
			awsRegion(a.Region) && awsRegion(b.Region) && a.Region != b.Region
	case "oci":
		return a.VaultID != "" && b.VaultID != "" && !strings.EqualFold(a.VaultID, b.VaultID)
	case "azure":
		va, okA := keyVaultName(a)
		vb, okB := keyVaultName(b)
		return okA && okB && va != vb
	}
	return false
}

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

// keyVaultName returns the name of the vault r reads, the first label of
// its host, case folded.
func keyVaultName(r *config.ResolvedConfig) (string, bool) {
	raw, err := azure.ResolveVaultURL(r.VaultURL, r.VaultName)
	if err != nil {
		return "", false
	}
	// ResolveVaultURL returns a URL it has parsed.
	u, _ := url.Parse(raw)
	name, _, _ := strings.Cut(strings.ToLower(u.Hostname()), ".")
	return name, name != ""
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
