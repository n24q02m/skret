package aws_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/n24q02m/skret/internal/provider"
	skaws "github.com/n24q02m/skret/internal/provider/aws"
)

func awsNamer(t *testing.T) provider.KeyNamer {
	t.Helper()
	n, ok := skaws.NewWithClient(&mockSSMClient{}, "/myapp/prod").(provider.KeyNamer)
	require.True(t, ok, "the aws provider names the parameter a key reaches")
	return n
}

// A parameter name is its own canonical name.
func TestCanonicalKeyKeepsAParameterName(t *testing.T) {
	namer := awsNamer(t)
	for _, key := range []string{
		"/myapp/prod/API_TOKEN",
		"/myapp/prod/sub/NESTED_KEY",
		"/myapp/prod/a.b-c_D9",
		"/myapp/API_TOKEN",
		"API_TOKEN",
	} {
		got, err := namer.CanonicalKey(key)
		require.NoError(t, err, key)
		assert.Equal(t, key, got, key)
	}
}

// ssmSpellings are spellings of parameter names as tried against SSM
// Parameter Store, each with the name SSM lists the parameter it read and
// wrote for that spelling under, or "" when SSM refused the spelling. A
// name of one level is one parameter with or without a leading "/", names
// that differ in case are different parameters, and SSM refused a name
// with an empty level, one ending in "/" and one of several levels without
// its leading "/".
var ssmSpellings = []struct{ key, parameter string }{
	{"API_TOKEN", "API_TOKEN"},
	{"/API_TOKEN", "API_TOKEN"},
	{"/a.b-c_D9", "a.b-c_D9"},
	{"api_token", "api_token"},
	{"//API_TOKEN", ""},
	{"API_TOKEN/", ""},
	{"///API_TOKEN", ""},
	{"/API_TOKEN/", ""},
	{"/myapp/API_TOKEN", "/myapp/API_TOKEN"},
	{"/myapp/api_token", "/myapp/api_token"},
	{"myapp/API_TOKEN", ""},
	{"/myapp//API_TOKEN", ""},
	{"/myapp/API_TOKEN/", ""},
	{"//myapp/API_TOKEN", ""},
	{"/myapp/API_TOKEN//", ""},
	{"myapp//API_TOKEN", ""},
}

// Every spelling SSM reads is named as SSM lists its parameter, so the
// spellings of one parameter share one canonical name and those of two
// parameters do not, and every spelling SSM refused is refused, whatever
// the path.
func TestCanonicalKeyNamesEachSpellingAsSSMListsItsParameter(t *testing.T) {
	namer := awsNamer(t)
	for _, sp := range ssmSpellings {
		got, err := namer.CanonicalKey(sp.key)
		if sp.parameter == "" {
			require.Error(t, err, "%q", sp.key)
			assert.Empty(t, got, "%q", sp.key)
		} else {
			require.NoError(t, err, "%q", sp.key)
			assert.Equal(t, sp.parameter, got, "%q", sp.key)
		}
		for _, path := range []string{"", "/", "/myapp"} {
			stored, err := namer.StoredName(path, sp.key)
			assert.Equal(t, got, stored, "%s %q", path, sp.key)
			assert.Equal(t, sp.parameter == "", err != nil, "%s %q", path, sp.key)
		}
	}
}

// A key GetParameter does not read as that name, or that SSM cannot store,
// is refused: a ":" selector, an ARN, surrounding whitespace, characters
// outside a parameter name and malformed hierarchies.
func TestCanonicalKeyRefusesWhatSSMReadsAsAnotherName(t *testing.T) {
	namer := awsNamer(t)
	tab, lf, bs := string(rune(9)), string(rune(10)), string(rune(92))
	for _, key := range []string{
		"/myapp/prod/ADMIN_SECRET:1",
		"/myapp/prod/ADMIN_SECRET:some-label",
		"ADMIN_SECRET:1",
		"arn:aws:ssm:placeholder-region-1:000000000000:parameter/myapp/prod/ADMIN_SECRET",
		"/myapp/prod/ADMIN_SECRET ",
		" /myapp/prod/ADMIN_SECRET",
		"/myapp/prod/ADMIN_SECRET" + tab,
		"/myapp/prod/ADMIN_SECRET" + lf,
		"/myapp/prod/ADMIN" + bs + "SECRET",
		"/myapp/prod/ADMIN%5FSECRET",
		"/myapp/prod/ADMIN SECRET",
		"/myapp/prod/ÄDMIN_SECRET",
		"",
		"/",
		"myapp/prod/ADMIN_SECRET",
		"//myapp/prod/ADMIN_SECRET",
		"/myapp//prod/ADMIN_SECRET",
		"/myapp/prod/../dev/ADMIN_SECRET",
		"/myapp/prod/./ADMIN_SECRET",
		"/myapp/prod/",
	} {
		got, err := namer.CanonicalKey(key)
		require.Error(t, err, "%q", key)
		assert.Empty(t, got, "%q", key)
		assert.Contains(t, err.Error(), "not a parameter name", "%q", key)
		assert.True(t, strings.HasPrefix(err.Error(), "aws: "), "%q", key)
	}
}

// A parameter is stored under its canonical name, whatever path the
// provider is configured with, and a key that is no parameter name is
// refused there as CanonicalKey refuses it.
func TestStoredNameIsTheParameterName(t *testing.T) {
	namer := awsNamer(t)
	for _, path := range []string{"", "/", "/myapp", "/myapp/prod", "/other"} {
		for key, want := range map[string]string{
			"/myapp/prod/API_TOKEN": "/myapp/prod/API_TOKEN",
			"/API_TOKEN":            "API_TOKEN",
			"API_TOKEN":             "API_TOKEN",
		} {
			got, err := namer.StoredName(path, key)
			require.NoError(t, err, "%s %s", path, key)
			assert.Equal(t, want, got, "%s %s", path, key)
		}
	}
	for _, key := range []string{"/myapp/prod/API_TOKEN:1", "myapp/prod/API_TOKEN", " /API_TOKEN"} {
		_, err := namer.StoredName("/myapp/prod", key)
		require.Error(t, err, "%q", key)
	}
}
