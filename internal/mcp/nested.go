package mcp

import (
	"fmt"
	"strings"

	"github.com/n24q02m/skret/internal/config"
	"github.com/n24q02m/skret/internal/provider"
	"github.com/n24q02m/skret/pkg/skret"
)

// Environments whose paths nest ----------------------------------------------
//
// Environments on one provider are taken to share its store, and the path
// of one may hold the secrets of another: on AWS /myapp/prod/eu lies under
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
// environment with the most specific stored prefix that holds it. An
// environment is inner whether or not its configuration is complete, since
// its path alone says where its secrets are kept.

// innerEnv is an environment whose secrets the store keeps under names
// that begin with prefix, inside the names of the environment a call
// names.
type innerEnv struct {
	env, path, prefix string
}

// innerEnvs returns the environments other than env, on the provider of c,
// the store of env, whose stored prefix lies inside that of root, the path
// of env. Providers and paths resolve exactly as envPath resolves them,
// but an environment whose configuration is incomplete is still counted.
// An environment on another provider names another store and is left out;
// one on the same provider is taken to share the store. An environment
// that cannot be resolved fails the call.
func (s *Server) innerEnvs(env, root string, c secretStore) ([]innerEnv, error) {
	namer := keyNamerOf(c)
	// A root under which the provider stores no key leaves own empty; no
	// key of env is then stored, so none is refused here.
	own, _ := storedPrefix(namer, root)
	providerName := c.Config().Provider
	var inner []innerEnv
	for _, other := range s.envNames() {
		if other == env {
			continue
		}
		p, path, err := config.ResolveLocation(s.cfg, config.ResolveOpts{Env: other, Provider: s.opts.Provider, Path: s.opts.Path})
		if err != nil {
			return nil, skret.NewError(skret.ExitConfigError, "failed to resolve configuration", err)
		}
		if p != providerName {
			continue
		}
		path = strings.TrimRight(path, "/")
		if prefix, ok := storedPrefix(namer, path); ok && len(prefix) > len(own) && strings.HasPrefix(prefix, own) {
			inner = append(inner, innerEnv{env: other, path: path, prefix: prefix})
		}
	}
	return inner, nil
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
