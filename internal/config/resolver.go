package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// ResolveOpts holds CLI flag overrides for config resolution.
type ResolveOpts struct {
	Env      string // --env flag or SKRET_ENV
	Provider string // --provider flag
	Path     string // --path flag
	Region   string // --region flag
	Profile  string // --profile flag
	File     string // --file flag
}

// ResolvedConfig is the final resolved configuration after precedence resolution.
type ResolvedConfig struct {
	EnvName     string
	Provider    string
	Path        string
	PathMangled bool // true when ResolvePath recovered (or flagged) a shell-mangled --path (audit C2)
	Region      string
	Profile     string
	KMSKeyID    string
	File        string
	// Project is the GCP project id resolved for gcp environments:
	// GOOGLE_CLOUD_PROJECT env var wins over the environment's `project`.
	Project string
	// Encrypted is the local provider's write-side encryption intent
	// (env config `encrypted: true`). See Environment.Encrypted.
	Encrypted bool
	// AuditLog is the local provider's audit trail path (env config
	// `audit_log`). Empty means the default sibling of the secrets file.
	AuditLog string
	// CompartmentID, VaultID and KeyID are the oci provider's OCIDs
	// (env config compartment_id / vault_id / key_id).
	CompartmentID string
	VaultID       string
	KeyID         string
	// Azure Key Vault endpoint fields (env config vault_url/vault_name).
	VaultURL  string
	VaultName string
	Required  []string
	Exclude   []string
	// Notify carries the .skret.yaml notify block (nil when absent) so
	// mutation commands can report webhook notifications without re-loading
	// the config file.
	Notify *NotifyConfig
}

// Resolve applies the precedence chain: CLI flags > env vars > config file > defaults.
func Resolve(cfg *Config, opts ResolveOpts) (*ResolvedConfig, error) {
	envName, env, err := selectEnv(cfg, opts)
	if err != nil {
		return nil, err
	}
	// Per-provider requirement check, scoped to ONLY the selected env (see
	// schema.go's Validate() doc comment -- this used to run for every
	// declared env at Load() time, which meant one incomplete env blocked
	// every command touching a different, working one).
	if err := env.validate(envName); err != nil {
		return nil, err
	}
	resolved := resolveEnv(cfg, opts, envName, env)
	// env.validate sees the environment as configured; an override can still
	// hand a gcp environment a path (--path, SKRET_PATH) or switch an
	// environment with a path to gcp (--provider, SKRET_PROVIDER). GCP secret
	// ids are flat, so under a path a key names no secret id and a listed id
	// does not read back.
	if resolved.Provider == "gcp" && resolved.Path != "" {
		flagPath, _ := ResolvePath(opts.Path)
		_, setting := pathSetting(flagPath, env)
		return nil, fmt.Errorf("config: environment %q: path %q (from %s) must be empty for gcp provider (GCP secret ids are flat; use one GCP project per environment)", envName, resolved.Path, setting)
	}
	return resolved, nil
}

// ResolveLocation returns what Resolve returns for the environment opts
// selects, by the same precedence, without the check that the
// environment's configuration is complete: where an environment keeps its
// secrets is known even when it cannot be opened.
func ResolveLocation(cfg *Config, opts ResolveOpts) (*ResolvedConfig, error) {
	envName, env, err := selectEnv(cfg, opts)
	if err != nil {
		return nil, err
	}
	return resolveEnv(cfg, opts, envName, env), nil
}

// resolveEnv applies the precedence chain to env, the environment envName
// that opts selects.
func resolveEnv(cfg *Config, opts ResolveOpts, envName string, env Environment) *ResolvedConfig {
	flagPath, pathMangled := ResolvePath(opts.Path)
	return &ResolvedConfig{
		EnvName:       envName,
		Provider:      resolveProvider(opts, env),
		Path:          resolvePath(flagPath, env),
		PathMangled:   pathMangled,
		Region:        firstNonEmpty(opts.Region, os.Getenv("SKRET_REGION"), os.Getenv("AWS_REGION"), env.Region),
		Profile:       firstNonEmpty(opts.Profile, os.Getenv("SKRET_PROFILE"), os.Getenv("AWS_PROFILE"), env.Profile),
		KMSKeyID:      env.KMSKeyID,
		File:          firstNonEmpty(opts.File, env.File),
		Project:       firstNonEmpty(os.Getenv("GOOGLE_CLOUD_PROJECT"), env.Project),
		Encrypted:     env.Encrypted,
		AuditLog:      env.AuditLog,
		CompartmentID: env.CompartmentID,
		VaultID:       env.VaultID,
		KeyID:         env.KeyID,
		VaultURL:      env.VaultURL,
		VaultName:     env.VaultName,
		Required:      cfg.Required,
		Exclude:       cfg.Exclude,
		Notify:        cfg.Notify,
	}
}

// selectEnv returns the environment opts selects: the --env flag, else
// SKRET_ENV, else default_env, else the only environment declared.
func selectEnv(cfg *Config, opts ResolveOpts) (string, Environment, error) {
	envName := firstNonEmpty(opts.Env, os.Getenv("SKRET_ENV"), cfg.DefaultEnv)
	if envName == "" && len(cfg.Environments) == 1 {
		for name := range cfg.Environments {
			envName = name
		}
	}
	if envName == "" {
		return "", Environment{}, fmt.Errorf("resolve: no environment specified (use --env or set default_env)")
	}
	env, ok := cfg.Environments[envName]
	if !ok {
		return "", Environment{}, fmt.Errorf("resolve: environment %q not found in config (available: %v)", envName, envNames(cfg.Environments))
	}
	return envName, env, nil
}

// resolveProvider is the provider of env: the --provider flag, else
// SKRET_PROVIDER, else the environment's provider.
func resolveProvider(opts ResolveOpts, env Environment) string {
	return firstNonEmpty(opts.Provider, os.Getenv("SKRET_PROVIDER"), env.Provider)
}

// resolvePath is the path of env, normalized, as pathSetting picks it.
func resolvePath(flagPath string, env Environment) string {
	value, _ := pathSetting(flagPath, env)
	return NormalizeSSMPath(value)
}

// pathSetting returns the path of env and the setting it comes from:
// flagPath (the --path flag as ResolvePath recovered it), else SKRET_PATH,
// else the environment's path.
func pathSetting(flagPath string, env Environment) (value, setting string) {
	if flagPath != "" {
		return flagPath, "--path"
	}
	if v := os.Getenv("SKRET_PATH"); v != "" {
		return v, "SKRET_PATH"
	}
	return env.Path, "the config"
}

// AnchorToDir rewrites every environment's relative `file` and `audit_log`
// paths to absolute, anchored at dir -- the directory of the discovered
// config. Absolute paths pass through untouched. Consumers that resolve a
// config in one directory and then construct providers from another
// working directory (the library API, the skret-mcp server's --workdir)
// need this so `file: .secrets.dev.yaml` keeps meaning "next to the
// config", the same place the CLI resolves it from the project root.
// A relative `mcp.audit_log` is anchored the same way.
func AnchorToDir(c *Config, dir string) {
	for name := range c.Environments {
		env := c.Environments[name]
		env.File = anchorPath(env.File, dir)
		env.AuditLog = anchorPath(env.AuditLog, dir)
		c.Environments[name] = env
	}
	if c.MCP != nil {
		c.MCP.AuditLog = anchorPath(c.MCP.AuditLog, dir)
	}
}

func anchorPath(p, dir string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

// envNames returns the sorted environment names declared in a config, for
// actionable "environment not found" error messages (audit I6).
func envNames(environments map[string]Environment) []string {
	names := make([]string, 0, len(environments))
	for name := range environments {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
