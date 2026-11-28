package mcp

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/n24q02m/skret/internal/provider"
	"github.com/n24q02m/skret/pkg/skret"
)

// Key names a provider rewrites ----------------------------------------------
//
// Some providers store a secret under a name derived from its key in a way
// that is not one to one (provider.KeyNamer): Azure Key Vault rewrites
// characters it cannot hold and compares names case-insensitively, OCI
// Vault encodes "/" inside a key, GCP Secret Manager drops a leading "/",
// and AWS SSM Parameter Store reads a ":" suffix as a version or label
// selector, an ARN as the parameter it names, and a name with surrounding
// whitespace as the trimmed name. Several spellings of a key then read one
// secret. The key policy, the audit trail and every name a tool returns
// use the canonical name the provider gives all of them, relative to the
// environment path, which is the name skret_list shows, and a key the
// provider would read as another name is refused, so no spelling reaches a
// secret the policy refuses. Provider calls still pass the key as
// resolved, so a write names a new secret exactly as the CLI does.

// keyNamerOf returns the key namer of the store's provider, or nil when the
// provider stores every key under its own name.
func keyNamerOf(c secretStore) provider.KeyNamer {
	n, _ := c.Provider().(provider.KeyNamer)
	return n
}

// canonicalLeaf returns the name relative to root that the key policy, the
// audit trail and tool results use for name, a provider key: its canonical
// name when namer is set, else name itself. ok is false when that name
// does not lie under root (see leafOf); err is the provider's refusal of a
// key it cannot store.
func canonicalLeaf(namer provider.KeyNamer, root, name string) (leaf string, ok bool, err error) {
	if namer != nil {
		if name, err = namer.CanonicalKey(name); err != nil {
			return "", false, err
		}
	}
	leaf, ok = leafOf(root, name)
	return leaf, ok, nil
}

// invalidKeyErr refuses a key the provider of env cannot store.
func invalidKeyErr(env, raw string, err error) error {
	return deny(reasonInvalidArguments, skret.WithRemediation(
		skret.NewError(skret.ExitValidationError, fmt.Sprintf("key %q is not a valid key name for environment %q", raw, env), err),
		"pass a key name the provider of the environment can store; skret_list shows the keys in scope"))
}

// checkCanonicalPatterns refuses to serve env, whose store c has just been
// opened, when a mcp.allowed_keys or mcp.denied_keys pattern is not written
// in the canonical names of the store's provider under the path the store
// resolved. Such a pattern does not match the keys it spells (a denied
// DB_* would leave the Azure key DB_URL, canonically db-url, readable), so
// the environment fails closed until the operator rewrites the pattern.
// Other environments are not affected.
func (s *Server) checkCanonicalPatterns(c secretStore, env string) error {
	namer := keyNamerOf(c)
	if namer == nil || s.cfg.MCP == nil {
		return nil
	}
	resolved := c.Config()
	root := strings.TrimRight(resolved.Path, "/")
	for _, f := range []struct {
		field    string
		patterns []string
	}{{"allowed_keys", s.cfg.MCP.AllowedKeys}, {"denied_keys", s.cfg.MCP.DeniedKeys}} {
		for _, p := range f.patterns {
			if hint, ok := canonicalPattern(namer, root, p); !ok {
				return s.canonicalPatternErr(resolved.Provider, f.field, p, env, hint)
			}
		}
	}
	return nil
}

// canonicalPatternErr is the refusal of env for a key pattern its provider,
// named providerName, does not name keys with. hint, when set, is the
// pattern to write instead.
func (s *Server) canonicalPatternErr(providerName, field, pattern, env, hint string) error {
	fix := "key patterns are matched against key names as skret_list returns them; "
	if hint != "" {
		fix += fmt.Sprintf("write it as %q", hint)
	} else {
		fix += "write it with only the characters the provider keeps in a key name, in the form skret_list shows"
	}
	return skret.WithRemediation(
		skret.NewError(skret.ExitConfigError, fmt.Sprintf("skret-mcp: mcp.%s entry %q does not match key names of environment %q as written: its %s provider stores key names in another form", field, pattern, env, providerName), nil),
		fix+" in "+s.cfgPath+", then restart the server")
}

// patternTerm is one term of a path.Match pattern: a literal character, or
// a wildcard ("*", "?" or a character class). text is the term as written.
type patternTerm struct {
	text     string
	literal  rune
	wildcard bool
	ranges   [][2]rune // a class's character ranges
}

// maxClassProbe bounds the characters probed for one class; a wider class
// is treated as holding a character the provider rewrites.
const maxClassProbe = 1024

// canonicalPattern reports whether pattern, a key pattern of an environment
// whose path is root, is written in the canonical names namer gives keys
// under root (see patternKept). When it is not, hint is the pattern with
// its literal text renamed by the provider, provided that pattern is
// canonical and keeps every wildcard in order, and empty otherwise.
func canonicalPattern(namer provider.KeyNamer, root, pattern string) (hint string, ok bool) {
	if patternKept(namer, root, pattern) {
		return "", true
	}
	terms, valid := splitPattern(pattern)
	if !valid {
		return "", false
	}
	sample, holders := patternSample(terms)
	named, inPath := nameUnder(namer, root, sample)
	if !inPath {
		return "", false
	}
	hint, restored := restoreWildcards(named, holders)
	if !restored || !patternKept(namer, root, hint) {
		return "", false
	}
	return hint, false
}

// patternKept reports whether the provider names keys the way pattern is
// written: its literal text, with every wildcard held by a placeholder,
// names itself under root, and so does every character of each character
// class between two letters. A negated class is probed too: the characters
// it lists are the ones a key may not hold, and a character the provider
// rewrites would let through every key spelled with it.
func patternKept(namer provider.KeyNamer, root, pattern string) bool {
	terms, valid := splitPattern(pattern)
	if !valid {
		return false
	}
	sample, _ := patternSample(terms)
	named, ok := nameUnder(namer, root, sample)
	return ok && named == sample && classesKept(namer, root, terms)
}

// placeholderFor is the stand-in of the i-th wildcard of a pattern: letters
// and digits every provider keeps as they are.
func placeholderFor(i int) string { return fmt.Sprintf("zq%dzq", i) }

// patternSample writes terms as a key name, each wildcard replaced by its
// placeholder, and returns the placeholders paired with the wildcard text
// in pattern order.
func patternSample(terms []patternTerm) (string, [][2]string) {
	var b strings.Builder
	var holders [][2]string
	for _, t := range terms {
		if !t.wildcard {
			b.WriteRune(t.literal)
			continue
		}
		h := placeholderFor(len(holders))
		holders = append(holders, [2]string{h, t.text})
		b.WriteString(h)
	}
	return b.String(), holders
}

// restoreWildcards puts the wildcards back in place of their placeholders
// in a renamed sample, escaping literal characters path.Match would read as
// syntax. kept is false unless every placeholder appears once, in order.
func restoreWildcards(named string, holders [][2]string) (string, bool) {
	var b strings.Builder
	next := 0
	for i := 0; i < len(named); {
		if next < len(holders) && strings.HasPrefix(named[i:], holders[next][0]) {
			b.WriteString(holders[next][1])
			i += len(holders[next][0])
			next++
			continue
		}
		r, n := utf8.DecodeRuneInString(named[i:])
		if strings.ContainsRune(`*?[\`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
		i += n
	}
	restored := b.String()
	if next != len(holders) {
		return "", false
	}
	for _, h := range holders {
		if strings.Contains(restored, h[0]) {
			return "", false
		}
	}
	return restored, true
}

// classesKept reports whether every character of every character class in
// terms, negated or not, names itself between two letters.
func classesKept(namer provider.KeyNamer, root string, terms []patternTerm) bool {
	for _, t := range terms {
		if !t.wildcard || t.ranges == nil {
			continue
		}
		probed := 0
		for _, rg := range t.ranges {
			for r := rg[0]; r <= rg[1]; r++ {
				probed++
				if probed > maxClassProbe {
					return false
				}
				member := "a" + string(r) + "a"
				if named, ok := nameUnder(namer, root, member); !ok || named != member {
					return false
				}
			}
		}
	}
	return true
}

// nameUnder returns the canonical name relative to root of the key rel
// names under root. ok is false when the provider cannot store that key or
// its canonical name lies outside root.
func nameUnder(namer provider.KeyNamer, root, rel string) (string, bool) {
	key := rel
	if root != "" {
		key = root + "/" + rel
	}
	leaf, ok, err := canonicalLeaf(namer, root, key)
	return leaf, ok && err == nil
}

// splitPattern splits a path.Match pattern into its terms; valid is false
// for a malformed pattern.
func splitPattern(pattern string) (terms []patternTerm, valid bool) {
	for i := 0; i < len(pattern); {
		switch pattern[i] {
		case '*', '?':
			terms = append(terms, patternTerm{text: pattern[i : i+1], wildcard: true})
			i++
		case '[':
			t, n, ok := splitClass(pattern[i:])
			if !ok {
				return nil, false
			}
			terms = append(terms, t)
			i += n
		default:
			r, n, ok := patternChar(pattern[i:])
			if !ok {
				return nil, false
			}
			terms = append(terms, patternTerm{text: pattern[i : i+n], literal: r})
			i += n
		}
	}
	return terms, true
}

// splitClass reads the character class at the start of s and returns it
// with the bytes it spans. As in path.Match, a range whose end comes before
// its start holds no character.
func splitClass(s string) (patternTerm, int, bool) {
	t := patternTerm{wildcard: true}
	i := 1
	if i < len(s) && s[i] == '^' {
		i++
	}
	for {
		if i >= len(s) {
			return patternTerm{}, 0, false
		}
		if s[i] == ']' && len(t.ranges) > 0 {
			i++
			break
		}
		lo, n, ok := classChar(s[i:])
		if !ok {
			return patternTerm{}, 0, false
		}
		i += n
		hi := lo
		if i < len(s) && s[i] == '-' {
			if hi, n, ok = classChar(s[i+1:]); !ok {
				return patternTerm{}, 0, false
			}
			i += 1 + n
		}
		t.ranges = append(t.ranges, [2]rune{lo, hi})
	}
	t.text = s[:i]
	return t, i, true
}

// classChar reads one character of a class range, which may be escaped.
func classChar(s string) (rune, int, bool) {
	if s == "" || s[0] == '-' || s[0] == ']' {
		return 0, 0, false
	}
	return patternChar(s)
}

// patternChar reads one literal character, which may be escaped.
func patternChar(s string) (rune, int, bool) {
	if s[0] != '\\' {
		r, n := utf8.DecodeRuneInString(s)
		return r, n, r != utf8.RuneError || n > 1
	}
	if len(s) < 2 {
		return 0, 0, false
	}
	r, n := utf8.DecodeRuneInString(s[1:])
	return r, 1 + n, r != utf8.RuneError || n > 1
}
