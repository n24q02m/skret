package mcp

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const ssmAppConfig = `version: "1"
default_env: app
environments:
  app:
    provider: aws
    path: /app
    region: placeholder-region-1
mcp:
  allow_write: true
`

// ssmSpelling is a key argument and what the server must make of it:
// verdict "denied" when it names the denied parameter, then denied under
// the canonical name detail; "refused" when SSM refused the spelling or it
// lies outside the path, then refused before any request; "other" when it
// names another parameter, then read with value detail.
type ssmSpelling struct{ key, verdict, detail string }

// Each spelling of a denied key gets the verdict of the parameter SSM
// reads for it. The spellings are those tried against SSM Parameter Store:
// a name of one level is one parameter with or without a leading "/",
// names that differ in case are different parameters, and SSM refused a
// name with an empty level, one ending in "/" and one of several levels
// without its leading "/". A spelling of the denied parameter is denied
// under its canonical name by every tool, a refused one is refused before
// any request, and neither reaches the parameter, while a spelling of
// another parameter reads that one.
func TestEachSSMSpellingOfADeniedKeyGetsItsParametersVerdict(t *testing.T) {
	const deniedValue = "ssm-alias-denied-1"
	lf := string(rune(10))
	denied := func(key, leaf string) ssmSpelling { return ssmSpelling{key, "denied", leaf} }
	refused := func(key string) ssmSpelling { return ssmSpelling{key, "refused", ""} }
	other := func(key, value string) ssmSpelling { return ssmSpelling{key, "other", value} }
	for _, tc := range []struct {
		name, cfg, policy string
		params            map[string][]string
		protected         []string
		spellings         []ssmSpelling
		control, value    string
		list              []string
	}{
		{
			name: "root path", cfg: ssmRootConfig, policy: `  denied_keys: ["ADMIN_SECRET", "/app/ADMIN_SECRET"]`,
			params: map[string][]string{
				"ADMIN_SECRET":      {deniedValue},
				"/app/ADMIN_SECRET": {deniedValue},
				"admin_secret":      {"ssm-alias-other-1"},
				"/app/admin_secret": {"ssm-alias-other-2"},
				"API_TOKEN":         {"ssm-alias-token-1"},
			},
			protected: []string{"ADMIN_SECRET", "/app/ADMIN_SECRET"},
			spellings: []ssmSpelling{
				denied("ADMIN_SECRET", "ADMIN_SECRET"),
				denied("/ADMIN_SECRET", "ADMIN_SECRET"),
				refused("//ADMIN_SECRET"),
				refused("ADMIN_SECRET/"),
				refused("///ADMIN_SECRET"),
				refused("/ADMIN_SECRET/"),
				other("admin_secret", "ssm-alias-other-1"),
				denied("/app/ADMIN_SECRET", "/app/ADMIN_SECRET"),
				refused("app/ADMIN_SECRET"),
				refused("/app//ADMIN_SECRET"),
				refused("/app/ADMIN_SECRET/"),
				refused("//app/ADMIN_SECRET"),
				refused("/app/ADMIN_SECRET//"),
				refused("app//ADMIN_SECRET"),
				other("/app/admin_secret", "ssm-alias-other-2"),
			},
			control: "/API_TOKEN", value: "ssm-alias-token-1",
			list: []string{"/app/admin_secret", "API_TOKEN", "admin_secret"},
		},
		{
			name: "path /app", cfg: ssmAppConfig, policy: `  denied_keys: ["ADMIN_SECRET"]`,
			params: map[string][]string{
				"/app/ADMIN_SECRET":     {deniedValue},
				"ADMIN_SECRET":          {deniedValue},
				"/app/admin_secret":     {"ssm-alias-other-1"},
				"/app/app/ADMIN_SECRET": {"ssm-alias-other-2"},
				"/app/API_TOKEN":        {"ssm-alias-token-1"},
			},
			protected: []string{"/app/ADMIN_SECRET", "ADMIN_SECRET"},
			spellings: []ssmSpelling{
				denied("ADMIN_SECRET", "ADMIN_SECRET"),
				denied("/app/ADMIN_SECRET", "ADMIN_SECRET"),
				denied("//app/ADMIN_SECRET", "ADMIN_SECRET"),
				refused("ADMIN_SECRET/"),
				refused("/app//ADMIN_SECRET"),
				refused("/app/ADMIN_SECRET/"),
				refused("/app/ADMIN_SECRET//"),
				refused("app//ADMIN_SECRET"),
				refused("/ADMIN_SECRET"),
				refused("//ADMIN_SECRET"),
				other("admin_secret", "ssm-alias-other-1"),
				other("app/ADMIN_SECRET", "ssm-alias-other-2"),
			},
			control: "API_TOKEN", value: "ssm-alias-token-1",
			list: []string{"API_TOKEN", "admin_secret", "app/ADMIN_SECRET"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := &ssmService{params: tc.params}
			s := ssmServer(t, tc.cfg+tc.policy+lf, svc)
			before := map[string][]string{}
			for _, name := range tc.protected {
				before[name] = svc.values(name)
			}
			for _, sp := range tc.spellings {
				if sp.verdict == "other" {
					text, isErr := toolText(t, toolCall(t, s, 2, "skret_get", mustJSON(map[string]any{"key": sp.key})))
					assert.False(t, isErr, "skret_get %q: %s", sp.key, text)
					assert.Equal(t, sp.detail, text, "skret_get %q", sp.key)
					continue
				}
				for _, c := range keyCalls(sp.key) {
					asked := svc.requests()
					text, isErr := toolText(t, toolCall(t, s, 3, c[0], c[1]))
					var problems []string
					switch {
					case !isErr:
						problems = append(problems, "answered without an error")
					case sp.verdict == "denied" && !strings.Contains(text, fmt.Sprintf("key %q is denied by mcp.denied_keys", sp.detail)):
						problems = append(problems, "not denied as "+sp.detail+": "+text)
					case !refusedByPolicy(text):
						problems = append(problems, "refused by the provider, not before the request: "+text)
					}
					if strings.Contains(text, deniedValue) {
						problems = append(problems, "returned the denied value")
					}
					if n := svc.requests() - asked; n != 0 {
						problems = append(problems, fmt.Sprintf("%d SSM requests", n))
					}
					assert.Empty(t, problems, "%s %q (%s)", c[0], sp.key, sp.verdict)
				}
			}
			for _, name := range tc.protected {
				assert.NotContains(t, svc.reachedNames(), name, "no request addressed %s", name)
				assert.Equal(t, before[name], svc.values(name), "%s keeps its values", name)
			}

			text, isErr := toolText(t, toolCall(t, s, 4, "skret_get", mustJSON(map[string]any{"key": tc.control})))
			require.False(t, isErr, text)
			assert.Equal(t, tc.value, text)
			assert.Equal(t, tc.list, listNames(t, s, `{}`))
		})
	}
}
