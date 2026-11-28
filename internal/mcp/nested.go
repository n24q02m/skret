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
// The path of one environment may lie under the path of another, as
// /myapp/prod/eu lies under /myapp/prod. Every secret of the inner
// environment then also has a name relative to the outer path
// (eu/API_TOKEN), and mcp.allowed_envs and the key patterns, written for
// names relative to the inner path, would not judge it under that name. A
// secret is therefore reached only through the environment with the most
// specific path that holds it: a key of the outer environment under the
// path of an inner one is refused, whether or not mcp.allowed_envs permits
// the inner environment, and skret_list leaves such keys out.

// innerEnv is an environment whose path lies under the path of the
// environment a call names. prefix begins the canonical name, relative to
// the outer path, of every key under path.
type innerEnv struct {
	env, path, prefix string
}

// innerEnvs returns the environments other than env, on the provider of c,
// the store of env, whose path lies under root, the path of env. Paths
// resolve exactly as envPath resolves them. An environment on another
// provider names another store and is left out; one on the same provider
// is taken to share the store.
func (s *Server) innerEnvs(env, root string, c secretStore) []innerEnv {
	namer := keyNamerOf(c)
	providerName := c.Config().Provider
	var inner []innerEnv
	for _, other := range s.envNames() {
		if other == env {
			continue
		}
		resolved, err := config.Resolve(s.cfg, config.ResolveOpts{Env: other, Provider: s.opts.Provider, Path: s.opts.Path})
		if err != nil || resolved.Provider != providerName {
			continue
		}
		path := strings.TrimRight(resolved.Path, "/")
		if path == "" || path == root {
			continue
		}
		if prefix, ok := innerPrefix(namer, root, path); ok {
			inner = append(inner, innerEnv{env: other, path: path, prefix: prefix})
		}
	}
	return inner
}

// innerPrefix returns the beginning shared by the canonical names,
// relative to root, of the keys under path: the part of those names that
// path itself contributes. ok is false when path does not lie under root.
func innerPrefix(namer provider.KeyNamer, root, path string) (string, bool) {
	a, okA, errA := canonicalLeaf(namer, root, path+"/a")
	b, okB, errB := canonicalLeaf(namer, root, path+"/b")
	if errA != nil || errB != nil || !okA || !okB {
		return "", false
	}
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}
	return a[:n], n > 0
}

// innerEnvOf returns the inner environment whose path holds leaf, a
// canonical key name relative to the outer path: the one with the most
// specific path when several do.
func innerEnvOf(inner []innerEnv, leaf string) (innerEnv, bool) {
	var found innerEnv
	for _, e := range inner {
		if strings.HasPrefix(leaf, e.prefix) && len(e.prefix) > len(found.prefix) {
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
