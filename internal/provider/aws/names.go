package aws

import (
	"fmt"
	"strings"

	"github.com/n24q02m/skret/internal/provider"
)

var _ provider.KeyNamer = (*Provider)(nil)

// CanonicalKey implements provider.KeyNamer. A parameter name is its own
// canonical name, except that SSM reads a name of one level with or
// without a leading "/" as one parameter and lists it without the "/", so
// "/API_TOKEN" is named API_TOKEN. Any other key is refused, because
// GetParameter does not read it as the parameter of that name: a ":"
// suffix selects a version or a label, an ARN names the parameter it
// holds, and surrounding whitespace is removed.
func (p *Provider) CanonicalKey(key string) (string, error) {
	if !parameterName(key) {
		return "", fmt.Errorf("aws: key %q: not a parameter name: a parameter name holds only letters, digits and the characters _ . - with / between hierarchy levels", key)
	}
	if level, rooted := strings.CutPrefix(key, "/"); rooted && !strings.Contains(level, "/") {
		return level, nil
	}
	return key, nil
}

// StoredName implements provider.KeyNamer: a parameter is stored under its
// canonical name, whatever the path.
func (p *Provider) StoredName(_, key string) (string, error) {
	return p.CanonicalKey(key)
}

// parameterName reports whether key is a name SSM stores a parameter
// under: letters, digits, "_", "." and "-", in hierarchy levels separated
// by "/" after a leading "/", none of them empty, "." or "..". The length
// and depth limits of a name are left to SSM, which refuses a name past
// them rather than reading another parameter.
func parameterName(key string) bool {
	levels := key
	if strings.Contains(key, "/") {
		var rooted bool
		if levels, rooted = strings.CutPrefix(key, "/"); !rooted {
			return false
		}
	}
	for level := range strings.SplitSeq(levels, "/") {
		if level == "" || level == "." || level == ".." {
			return false
		}
		for i := 0; i < len(level); i++ {
			switch c := level[i]; {
			case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '_', c == '.', c == '-':
			default:
				return false
			}
		}
	}
	return true
}
