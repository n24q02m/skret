package mcp

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/n24q02m/skret/internal/config"
	"github.com/n24q02m/skret/pkg/skret"
)

// Deny reasons recorded in the audit trail. The set is closed so an
// operator can alert on exact values.
const (
	reasonUnknownTool      = "unknown_tool"
	reasonInvalidParams    = "invalid_params"
	reasonToolNotAllowed   = "tool_not_allowed"
	reasonWriteDisabled    = "write_disabled"
	reasonEnvNotAllowed    = "env_not_allowed"
	reasonEnvUnknown       = "env_unknown"
	reasonKeyDenied        = "key_denied"
	reasonKeyNotAllowed    = "key_not_allowed"
	reasonKeyOutsidePath   = "key_outside_path"
	reasonInvalidArguments = "invalid_arguments"
	reasonConfirmRequired  = "confirm_required"
)

// denial is a tool call refused before any provider access, by the MCP
// policy or because of its own arguments. reason is the audit deny reason;
// err carries the message and remediation shown to the caller.
type denial struct {
	reason string
	err    error
}

func (d *denial) Error() string { return d.err.Error() }
func (d *denial) Unwrap() error { return d.err }

func deny(reason string, err error) error { return &denial{reason: reason, err: err} }

// denyReason returns the deny reason carried by err, or "" when err is not
// a refusal (a provider or audit failure of an allowed call).
func denyReason(err error) string {
	var d *denial
	if errors.As(err, &d) {
		return d.reason
	}
	return ""
}

// writeTools are the mutating tools gated by mcp.allow_write.
var writeTools = []string{"skret_set", "skret_delete", "skret_rotate"}

func isWriteTool(name string) bool { return slices.Contains(writeTools, name) }

// toolAllowed reports whether mcp.allowed_tools admits name. An empty
// allowlist admits every tool.
func (s *Server) toolAllowed(name string) bool {
	if s.cfg.MCP == nil || len(s.cfg.MCP.AllowedTools) == 0 {
		return true
	}
	return slices.Contains(s.cfg.MCP.AllowedTools, name)
}

// toolsPolicySet reports whether the operator set mcp.allowed_tools.
func (s *Server) toolsPolicySet() bool {
	return s.cfg.MCP != nil && len(s.cfg.MCP.AllowedTools) > 0
}

// toolVisible reports whether tools/list shows name. Without
// mcp.allowed_tools every tool is listed, as before the policy existed, and
// a disabled write tool is refused only on call. Once the operator sets
// mcp.allowed_tools, tools/list shows the tools a call can actually use:
// the allowlist, minus the write tools while mcp.allow_write is off.
func (s *Server) toolVisible(name string) bool {
	if !s.toolsPolicySet() {
		return true
	}
	return s.toolAllowed(name) && (!isWriteTool(name) || s.allowWrite())
}

// toolGate applies the tool-level policy to a known tool name.
func (s *Server) toolGate(name string) error {
	if !s.toolAllowed(name) {
		return deny(reasonToolNotAllowed, skret.WithRemediation(
			skret.NewError(skret.ExitConfigError, name+": tool is not permitted by mcp.allowed_tools for this skret-mcp server", nil),
			"ask the operator to add "+name+" to mcp.allowed_tools in .skret.yaml (then restart the server), or use a tool from tools/list"))
	}
	if isWriteTool(name) && !s.allowWrite() {
		return deny(reasonWriteDisabled, skret.WithRemediation(
			skret.NewError(skret.ExitConfigError, name+": write operations are disabled for this skret-mcp server", nil),
			"set mcp.allow_write: true in .skret.yaml (then restart the server) if the operator intends to allow secret mutation through MCP"))
	}
	return nil
}

// keyDecision applies mcp.denied_keys and mcp.allowed_keys to a key name
// and returns "" when the key is in scope, else the deny reason. A denied
// pattern always wins. Patterns are path.Match globs over the whole name;
// config validation rejects malformed ones, and should one reach here a
// malformed denied pattern denies every key while a malformed allowed
// pattern admits none (fail closed both ways).
func (s *Server) keyDecision(key string) string {
	if s.cfg.MCP == nil {
		return ""
	}
	if matchesAny(s.cfg.MCP.DeniedKeys, key, true) {
		return reasonKeyDenied
	}
	if len(s.cfg.MCP.AllowedKeys) > 0 && !matchesAny(s.cfg.MCP.AllowedKeys, key, false) {
		return reasonKeyNotAllowed
	}
	return ""
}

// matchesAny reports whether any pattern matches key; badPattern is the
// answer for a malformed pattern.
func matchesAny(patterns []string, key string, badPattern bool) bool {
	for _, p := range patterns {
		ok, err := path.Match(p, key)
		if err != nil {
			if badPattern {
				return true
			}
			continue
		}
		if ok {
			return true
		}
	}
	return false
}

// checkKey turns a key decision into the caller-facing refusal.
func (s *Server) checkKey(key string) error {
	switch s.keyDecision(key) {
	case reasonKeyDenied:
		return deny(reasonKeyDenied, skret.WithRemediation(
			skret.NewError(skret.ExitConfigError, fmt.Sprintf("key %q is denied by mcp.denied_keys", key), nil),
			"the operator excluded this key from MCP access; it cannot be read or changed through this server"))
	case reasonKeyNotAllowed:
		return deny(reasonKeyNotAllowed, skret.WithRemediation(
			skret.NewError(skret.ExitConfigError, fmt.Sprintf("key %q is not permitted by mcp.allowed_keys", key), nil),
			"ask the operator to add a matching pattern to mcp.allowed_keys in .skret.yaml (then restart the server); skret_list shows the keys in scope"))
	}
	return nil
}

// resolveEnv picks the environment of a tool call (the argument overrides
// the server default) and applies mcp.allowed_envs. It never touches a
// provider.
func (s *Server) resolveEnv(argEnv string) (string, error) {
	env := argEnv
	if env == "" {
		env = s.defaultEnv()
	}
	if env == "" {
		return "", deny(reasonEnvUnknown, skret.WithRemediation(
			skret.NewError(skret.ExitConfigError, "no environment selected", nil),
			"pass an env argument, set default_env in .skret.yaml, or start skret-mcp with --env"))
	}
	if !s.envAllowed(env) {
		return env, deny(reasonEnvNotAllowed, skret.WithRemediation(
			skret.NewError(skret.ExitConfigError, fmt.Sprintf("environment %q is not permitted by mcp.allowed_envs", env), nil),
			"ask the operator to add "+env+" to mcp.allowed_envs in .skret.yaml, or use one of: "+strings.Join(s.allowedEnvs(), ", ")))
	}
	if _, ok := s.cfg.Environments[env]; !ok {
		return env, deny(reasonEnvUnknown, skret.WithRemediation(
			skret.NewError(skret.ExitNotFoundError, fmt.Sprintf("environment %q not found in config", env), nil),
			"declared environments: "+strings.Join(s.envNames(), ", ")))
	}
	return env, nil
}

// envPath returns the path the key names of env are relative to: the
// environment's path with the --path override, SKRET_PATH and
// normalization applied exactly as the environment's skret client resolves
// it, without a trailing slash. It is empty when the environment has no
// path, as with the local provider, and then key names are used as given.
func (s *Server) envPath(env string) (string, error) {
	resolved, err := config.Resolve(s.cfg, config.ResolveOpts{Env: env, Provider: s.opts.Provider, Path: s.opts.Path})
	if err != nil {
		return "", skret.NewError(skret.ExitConfigError, "failed to resolve configuration", err)
	}
	return strings.TrimRight(resolved.Path, "/"), nil
}

// leafOf returns a provider key name relative to root, the path of an
// environment. ok is false when name does not lie under root or its
// relative part has an empty, "." or ".." segment, so every secret under
// root has exactly one relative name and no relative name points outside
// root. Without a root every name is its own relative name.
func leafOf(root, name string) (string, bool) {
	if root == "" {
		return name, true
	}
	leaf, found := strings.CutPrefix(name, root+"/")
	if !found {
		return "", false
	}
	for seg := range strings.SplitSeq(leaf, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
	}
	return leaf, true
}

// relativePattern reports whether a key pattern can match a name relative
// to an environment path. Such a name has no leading "/" and no empty, "."
// or ".." segment, and path.Match never matches "/" with a wildcard, so a
// pattern with a segment of that kind matches no relative name.
func relativePattern(pattern string) bool {
	for seg := range strings.SplitSeq(pattern, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// checkKeyPatterns refuses a mcp.allowed_keys or mcp.denied_keys pattern
// that no key name of an environment the server may use can match, because
// that environment has a path and key names are relative to it. A full
// name such as /myapp/prod/DB_PASSWORD is the likely mistake, and as a
// denied pattern it would leave the key it names readable. Environments
// without a path are skipped, since their names are used as given and a
// local store may hold names that begin with "/", and so are environments
// whose configuration does not resolve, since they serve no key.
func (s *Server) checkKeyPatterns() error {
	if s.cfg.MCP == nil {
		return nil
	}
	var envs []string
	roots := map[string]string{}
	for _, env := range s.allowedEnvs() {
		if root, err := s.envPath(env); err == nil && root != "" {
			envs = append(envs, env)
			roots[env] = root
		}
	}
	if len(envs) == 0 {
		return nil
	}
	for _, f := range []struct {
		field    string
		patterns []string
	}{{"allowed_keys", s.cfg.MCP.AllowedKeys}, {"denied_keys", s.cfg.MCP.DeniedKeys}} {
		for _, p := range f.patterns {
			if relativePattern(p) {
				continue
			}
			env := envs[0]
			for _, e := range envs {
				if strings.HasPrefix(p, roots[e]+"/") {
					env = e
					break
				}
			}
			return s.keyPatternErr(f.field, p, env, roots[env])
		}
	}
	return nil
}

// keyPatternErr is the startup refusal of a key pattern that cannot match a
// key name of env, whose path is root. When the pattern is a full name
// under root, the remediation gives the relative pattern to write instead.
func (s *Server) keyPatternErr(field, pattern, env, root string) error {
	hint := "key patterns are matched against key names relative to the environment path, as skret_list returns them; "
	if leaf, ok := strings.CutPrefix(pattern, root+"/"); ok && relativePattern(leaf) {
		hint += fmt.Sprintf("write it as %q", leaf)
	} else {
		hint += `write it without a leading "/" and without empty, "." or ".." segments (for example DB_PASSWORD, not ` + root + `/DB_PASSWORD)`
	}
	return skret.WithRemediation(
		skret.NewError(skret.ExitConfigError, fmt.Sprintf("skret-mcp: mcp.%s entry %q can never match a key of environment %q, whose key names are relative to its path %s", field, pattern, env, root), nil),
		hint+" in "+s.cfgPath+", then restart the server")
}

// keyRef is a key argument resolved against the environment path: full is
// the key passed to the provider, as the CLI passes it, and leaf the
// canonical name relative to the path (see canonicalLeaf) that the key
// policy, the audit trail and tool results use.
type keyRef struct {
	full string
	leaf string
}

// resolveKey maps the key argument of a call in env, whose path is root,
// the way the CLI maps its key arguments (config.ResolveKey): a bare name
// is joined to root, and a full name under root or one a POSIX-emulation
// shell rewrote is accepted. A key that does not end up under root is
// refused.
func resolveKey(env, root, raw string) (keyRef, error) {
	full, _ := config.ResolveKey(root, raw)
	leaf, ok := leafOf(root, full)
	if !ok {
		return keyRef{}, keyOutsidePathErr(env, root, raw)
	}
	return keyRef{full: full, leaf: leaf}, nil
}

// keyOutsidePathErr refuses a key that does not name a secret under root,
// the path of env.
func keyOutsidePathErr(env, root, raw string) error {
	return deny(reasonKeyOutsidePath, skret.WithRemediation(
		skret.NewError(skret.ExitValidationError, fmt.Sprintf("key %q is outside the path %s of environment %q", raw, root, env), nil),
		"pass the key name relative to the environment path (for example DB_PASSWORD) or its full name under "+root+"/; "+
			"a key of another environment is reached with that environment's env argument, which mcp.allowed_envs still governs"))
}

// authorize resolves the call's environment and that environment's path,
// recording the environment on st for the audit trail, and returns the
// path. It touches no provider.
func (s *Server) authorize(st *callState) (string, error) {
	env, err := s.resolveEnv(argEnv(st.args))
	st.env = env
	if err != nil {
		return "", err
	}
	return s.envPath(env)
}

// authorizeKey authorizes a call on one key and returns the client of the
// call's environment with the resolved key: it resolves the environment,
// resolves the key against the environment path, names it as the
// environment's provider does (see canonicalLeaf), refuses it when the
// store keeps it under the path of an inner environment (see innerEnvs)
// and applies the key policy to that name, recording the key on st for
// the audit trail. It is
// the one place a key argument is resolved. Opening the client reads no
// secret, so a refused key that exists and one that does not answer alike.
func (s *Server) authorizeKey(st *callState, raw string) (secretStore, keyRef, error) {
	st.keys = []string{raw}
	root, err := s.authorize(st)
	if err != nil {
		return nil, keyRef{}, err
	}
	ref, err := resolveKey(st.env, root, raw)
	if err != nil {
		return nil, keyRef{}, err
	}
	st.keys = []string{ref.leaf}
	c, _, err := s.clientFor(st.env)
	if err != nil {
		return nil, keyRef{}, err
	}
	namer := keyNamerOf(c)
	leaf, ok, err := canonicalLeaf(namer, root, ref.full)
	if err != nil {
		return nil, keyRef{}, invalidKeyErr(st.env, raw, err)
	}
	if !ok {
		return nil, keyRef{}, keyOutsidePathErr(st.env, root, raw)
	}
	ref.leaf = leaf
	st.keys = []string{leaf}
	inner, err := s.innerEnvs(st.env, root, c)
	if err != nil {
		return nil, keyRef{}, err
	}
	stored, err := storedName(namer, root, ref.full)
	if err != nil {
		return nil, keyRef{}, invalidKeyErr(st.env, raw, err)
	}
	if e, nested := innerEnvOf(inner, stored); nested {
		return nil, keyRef{}, innerKeyErr(st.env, raw, e)
	}
	if err := s.checkKey(leaf); err != nil {
		return nil, keyRef{}, err
	}
	return c, ref, nil
}
