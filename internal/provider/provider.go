package provider

import (
	"context"
	"errors"
	"time"
)

var (
	ErrNotFound               = errors.New("secret not found")
	ErrCapabilityNotSupported = errors.New("provider does not support this operation")
)

// Capability is the write-safety contract for one target operation. These are
// deliberately strict values: an unknown capability must never be treated as
// a safe default.
type Capability string

const (
	CapabilityNativeCAS         Capability = "native_cas"
	CapabilityEnforcedExclusive Capability = "enforced_exclusive"
	CapabilityOwnerRiskGate     Capability = "owner_risk_gate"
	CapabilityBlocked           Capability = "blocked"
)

// Valid reports whether c is one of the capability values understood by the
// offline sync-state journal.
func (c Capability) Valid() bool {
	switch c {
	case CapabilityNativeCAS, CapabilityEnforcedExclusive, CapabilityOwnerRiskGate, CapabilityBlocked:
		return true
	default:
		return false
	}
}

// Secret holds a secret key-value pair with metadata.
type Secret struct {
	Key     string
	Value   string
	Version int64
	Meta    SecretMeta
}

// SecretMeta holds optional metadata about a secret.
type SecretMeta struct {
	Description string
	Tags        map[string]string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	CreatedBy   string
	// ExpiresAt records when the value should be rotated or retired
	// (set with `--ttl`). Providers that cannot store it natively ignore
	// it; the local provider persists it as file metadata and the AWS
	// provider mirrors it to the "skret-expires-at" resource tag.
	ExpiresAt time.Time
}

// Capabilities describes what a provider supports.
type Capabilities struct {
	Write      bool
	Versioning bool
	Tagging    bool
	Rotation   bool
	AuditLog   bool
	MaxValueKB int
}

// VersionedReader fetches one immutable provider version. Callers that bind a
// launch or rollback to an exact version must require this interface rather
// than accepting SecretProvider.Get's moving latest value.
type VersionedReader interface {
	GetVersion(ctx context.Context, key string, version int64) (*Secret, error)
}

// KeyNamer is implemented by providers that store a secret under a name
// derived from its key in a way that is not one to one, so that several
// spellings of a key read the same secret: Azure Key Vault rewrites
// characters it cannot hold and compares names case-insensitively, OCI Vault
// encodes "/" inside a key, GCP Secret Manager drops a leading "/", and AWS
// SSM Parameter Store reads a ":" suffix as a version or label selector, an
// ARN as the parameter it names, and surrounding whitespace as absent.
//
// CanonicalKey maps a key, as passed to Get or as returned by List, to the
// one name shared by every spelling that reaches the same secret. A secret
// under the configured path P is named P + "/" + its name relative to P
// (P without a trailing "/"), so callers scope canonical names to P the way
// they scope hierarchical keys. A key the provider cannot store, or would
// read as the name of another secret, is an error. CanonicalKey does no I/O
// and is safe for concurrent use.
//
// StoredName maps a key, as CanonicalKey takes it, to the name the store
// keeps its secret under when the provider is configured with path, which
// stands in for the provider's own path. Keys of environments on one store,
// whatever path each is configured with, reach the same secret exactly
// when their stored names are equal; the name is case folded where the
// store compares names that way. A key the provider cannot store is an
// error. StoredName does no I/O and is safe for concurrent use.
type KeyNamer interface {
	CanonicalKey(key string) (string, error)
	StoredName(path, key string) (string, error)
}

// SecretProvider is the core abstraction for all secret backends.
type SecretProvider interface {
	Name() string
	Capabilities() Capabilities

	Get(ctx context.Context, key string) (*Secret, error)
	GetBatch(ctx context.Context, keys []string) ([]*Secret, error)
	List(ctx context.Context, pathPrefix string) ([]*Secret, error)
	// ListNames returns secret key names under pathPrefix WITHOUT decrypting
	// values (no KMS calls). Use for completion and name-only listing.
	ListNames(ctx context.Context, pathPrefix string) ([]string, error)
	// Fingerprint returns a stable hash of the current secret set under
	// pathPrefix WITHOUT incurring decryption cost where it matters (aws uses
	// parameter versions, not values). Used by `run --watch` to detect change.
	Fingerprint(ctx context.Context, pathPrefix string) (string, error)

	Set(ctx context.Context, key string, value string, meta SecretMeta) error
	Delete(ctx context.Context, key string) error
	GetHistory(ctx context.Context, key string) ([]*Secret, error)
	Rollback(ctx context.Context, key string, version int64) error

	Close() error
}
