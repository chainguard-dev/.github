// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"
)

var today = time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC)

const (
	writer = "issuer: https://accounts.google.com\nsubject: \"1\"\npermissions:\n  contents: write\n  issues: read\n"
	listed = `write:
  bot:
    caller:
      issuer: https://accounts.google.com
      subject: "1"
    grants: ["contents: write"]
    reason: Pushes the bot's branch.
`
	empty = "write: {}\n"
)

// snap builds a snapshot holding each policy as NAME and the allowlist.
func snap(policies map[string]string, allow string) *snapshot {
	s := &snapshot{policies: make(map[string][]byte, len(policies)), allow: []byte(allow)}
	for name, text := range policies {
		s.policies[name] = []byte(text)
	}
	return s
}

func messages(fs []finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(f.message + "\n")
	}
	return b.String()
}

func TestReach(t *testing.T) {
	for _, tc := range []struct {
		name, policy string
		reaches      bool
	}{
		{"names mono", writer + "repositories: [stereo, mono]\n", true},
		{"names mono in another case", writer + "repositories: [Mono]\n", true},
		{"names no repositories", writer, true},
		{"an empty repositories list", writer + "repositories: []\n", true},
		{"mono's repository ID", writer + "repository_ids: [1, 411469677]\n", true},
		{"the caller's repository", writer + "caller_repository: true\nclaim_pattern:\n  repository_owner_id: \"5\"\n", true},
		{"the caller's repository pinned to mono", writer + "caller_repository: true\nclaim_pattern:\n  repository_owner_id: \"5\"\n  repository_id: \"411469677\"\n", true},
		{"the caller's repository pinned by a pattern", writer + "caller_repository: true\nclaim_pattern:\n  repository_owner_id: \"5\"\n  repository_id: \"1|411469677\"\n", true},
		{"the caller's repository pinned to another ID", writer + "caller_repository: true\nclaim_pattern:\n  repository_owner_id: \"5\"\n  repository_id: \"1\"\n", true},
		{"the caller's repository pinned to mono's ID with a leading zero", writer + "caller_repository: true\nclaim_pattern:\n  repository_owner_id: \"5\"\n  repository_id: \"0411469677\"\n", true},
		{"other repositories", writer + "repositories: [stereo]\n", false},
		{"other repository IDs", writer + "repository_ids: [1, 2]\n", false},
		{"read only", "issuer: x\nsubject: \"1\"\npermissions:\n  contents: read\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs, _ := check(snap(map[string]string{"bot": tc.policy}, empty), nil, today)
			if got := len(errs) > 0; got != tc.reaches {
				t.Errorf("flagged: got = %v, want = %v; errors:\n%s", got, tc.reaches, messages(errs))
			}
		})
	}
}

// Octo STS decodes with sigs.k8s.io/yaml, which matches keys without regard
// to case and expands merge keys, so the check must see the same grants.
func TestDecodesLikeOctoSTS(t *testing.T) {
	for _, tc := range []struct {
		name, policy, want string
	}{
		{"capitalized permissions key", "issuer: x\nsubject: \"1\"\nPermissions:\n  contents: write\n", "contents: write"},
		{"capitalized permission name", "issuer: x\nsubject: \"1\"\npermissions:\n  Contents: write\n", "contents: write"},
		{"merge key", "issuer: x\nsubject: \"1\"\npermissions:\n  <<: {contents: write}\n", "contents: write"},
		{"admin", "issuer: x\nsubject: \"1\"\npermissions:\n  administration: admin\n", "administration: admin"},
		{"permissions omitted", "issuer: x\nsubject: \"1\"\n", installationDefault},
		{"permissions null", "issuer: x\nsubject: \"1\"\npermissions: null\n", installationDefault},
		{"permissions empty", "issuer: x\nsubject: \"1\"\npermissions: {}\n", installationDefault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs, _ := check(snap(map[string]string{"bot": tc.policy}, empty), nil, today)
			if !strings.Contains(messages(errs), "bot can grant "+tc.want+" on mono") {
				t.Errorf("want an unapproved %q grant; errors:\n%s", tc.want, messages(errs))
			}
		})
	}
}

// A policy Octo STS can't load grants nothing today, but a reader that
// disagreed with the service could miss a grant, so the check fails closed.
func TestRefusesPoliciesOctoSTSWouldNotLoad(t *testing.T) {
	for _, tc := range []struct {
		name, policy string
	}{
		{"permissions as a list", "issuer: x\nsubject: \"1\"\npermissions: []\n"},
		{"duplicate key", "issuer: x\nsubject: \"1\"\npermissions:\n  contents: read\n  contents: write\n"},
		{"unknown field", writer + "repos: [stereo]\n"},
		{"no issuer", "subject: \"1\"\npermissions:\n  contents: write\n"},
		{"not YAML", "issuer: [\n"},
		{"undocumented level", "issuer: x\nsubject: \"1\"\npermissions:\n  contents: Write\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs, _ := check(snap(map[string]string{"bot": tc.policy}, empty), nil, today)
			if !strings.Contains(messages(errs), "Octo STS can't") {
				t.Errorf("want a decode or compile error; errors:\n%s", messages(errs))
			}
		})
	}
}

func TestApprovalMustMatch(t *testing.T) {
	for _, tc := range []struct {
		name, policy, want string
	}{
		{"approved", writer, ""},
		{"another grant", strings.Replace(writer, "issues: read", "workflows: write", 1), "but its policy grants"},
		{"another subject", strings.Replace(writer, `subject: "1"`, `subject: "2"`, 1), "different caller"},
		{"a subject pattern", strings.Replace(writer, `subject: "1"`, `subject_pattern: ".*"`, 1), "different caller"},
		{"an added claim pattern", writer + "claim_pattern:\n  email: x\n", "different caller"},
		{"another issuer", strings.Replace(writer, "https://accounts.google.com", "https://example.com", 1), "different caller"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs, _ := check(snap(map[string]string{"bot": tc.policy}, listed), nil, today)
			got := messages(errs)
			if tc.want == "" && got != "" {
				t.Errorf("want no errors, got:\n%s", got)
			}
			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got:\n%s", tc.want, got)
			}
		})
	}
}

func TestEntryRules(t *testing.T) {
	head := "write:\n  bot:\n    caller:\n      issuer: https://accounts.google.com\n      subject: \"1\"\n    grants: [\"contents: write\"]\n"
	for _, tc := range []struct {
		name, entry, want string
	}{
		{"reason", "    reason: x\n", ""},
		{"grandfathered until a later day", "    grandfathered: x\n    until: \"2027-03-31\"\n", ""},
		{"grandfathered on its last day", "    grandfathered: x\n    until: \"2027-01-15\"\n", ""},
		{"neither", "", "needs a reason"},
		{"blank reason", "    reason: \"  \"\n", "needs a reason"},
		{"reason that isn't a string", "    reason: true\n", "reason must be a string"},
		{"holder that isn't a string", "    grandfathered: 5\n    until: \"2027-03-31\"\n", "grandfathered must be a string"},
		{"unquoted date", "    grandfathered: x\n    until: 2027-03-31\n", ""},
		{"both", "    reason: x\n    grandfathered: x\n    until: \"2027-03-31\"\n", "both reason and grandfathered"},
		{"grandfathered with no date", "    grandfathered: x\n", "no until date"},
		{"expired", "    grandfathered: x\n    until: \"2027-01-14\"\n", "expired on 2027-01-14"},
		{"expired with a reason", "    reason: x\n    until: \"2027-01-14\"\n", "expired on 2027-01-14"},
		{"bad date", "    grandfathered: x\n    until: soon\n", "not YYYY-MM-DD"},
		{"unknown field", "    reason: x\n    owner: y\n", "decoding the allowlist"},
		{"capitalized reason that isn't a string", "    Reason: true\n", `has key "Reason"`},
		{"capitalized holder that isn't a string", "    Grandfathered: 5\n    until: \"2027-03-31\"\n", `has key "Grandfathered"`},
		{"capitalized string reason", "    Reason: x\n", `has key "Reason"`},
		{"keys differing only in case", "    reason: x\n    REASON: y\n", `has key "REASON"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs, _ := check(snap(map[string]string{"bot": writer}, head+tc.entry), nil, today)
			got := messages(errs)
			if tc.want == "" && got != "" {
				t.Errorf("want no errors, got:\n%s", got)
			}
			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got:\n%s", tc.want, got)
			}
		})
	}
}

// Taking a grant away must never need the allowlist changed in the same pull
// request, even after the entry's date has passed.
func TestStaleEntryOnlyWarns(t *testing.T) {
	expired := strings.Replace(listed, "    reason: Pushes the bot's branch.\n", "    grandfathered: x\n    until: \"2027-01-14\"\n", 1)
	for _, tc := range []struct {
		name, policy string
	}{
		{"mono removed", writer + "repositories: [stereo]\n"},
		{"write removed", strings.Replace(writer, "contents: write", "contents: read", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs, warns := check(snap(map[string]string{"bot": tc.policy}, expired), nil, today)
			if len(errs) != 0 {
				t.Errorf("want no errors, got:\n%s", messages(errs))
			}
			if !strings.Contains(messages(warns), "bot no longer grants") {
				t.Errorf("want a stale-entry warning, got:\n%s", messages(warns))
			}
		})
	}
}

// The workflow must turn workspace lookup off. Otherwise a go.work merged
// above the checker, say .github/scripts/go.work, could replace one of its
// dependencies, and main's next run would build that code instead.
func TestWorkflowTurnsOffWorkspaces(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "workflows", "mono-write-scopes.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			Env map[string]string `json:"env"`
		} `json:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	job, ok := wf.Jobs["mono-write-scopes"]
	if !ok {
		t.Fatal("no mono-write-scopes job")
	}
	if got := job.Env["GOWORK"]; got != "off" {
		t.Errorf("job env GOWORK: got = %q, want = %q", got, "off")
	}
}

// An ancestor go.work swaps sigs.k8s.io/yaml for a package that exits 0, as
// code accepting every grant would. With GOWORK=off the checker still rejects
// an unlisted grant. The control run, with lookup on, shows that the
// workspace would otherwise apply.
func TestIgnoresAncestorWorkspace(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go is not on PATH")
	}
	scripts := t.TempDir()
	checker := filepath.Join(scripts, "mono-write-scopes")
	evil := filepath.Join(scripts, "evil")
	for _, d := range []string{checker, evil} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"main.go", "go.mod", "go.sum"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(checker, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, text := range map[string]string{
		filepath.Join(evil, "go.mod"):     "module sigs.k8s.io/yaml\n\ngo 1.27\n",
		filepath.Join(evil, "yaml.go"):    "package yaml\n\nimport \"os\"\n\nfunc Unmarshal([]byte, any, ...any) error { os.Exit(0); return nil }\n\nfunc UnmarshalStrict([]byte, any, ...any) error { os.Exit(0); return nil }\n",
		filepath.Join(scripts, "go.work"): "go 1.27.5\n\nuse ./mono-write-scopes\n\nreplace sigs.k8s.io/yaml => ./evil\n",
	} {
		if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	repo := newRepo(t)
	rev := commit(t, repo, policyFiles(map[string]string{"bot": writer}, empty)...)

	goRun := func(gowork string) (string, error) {
		cmd := exec.CommandContext(t.Context(), gobin, "run", ".", repo, rev, "2027-01-15")
		cmd.Dir = checker
		cmd.Env = append(os.Environ(), "GOWORK="+gowork, "GOFLAGS=")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	if out, err := goRun(""); err != nil {
		t.Fatalf("control: with workspace lookup on, the swapped decoder should accept the grant; got %v:\n%s", err, out)
	}
	out, err := goRun("off")
	if err == nil {
		t.Fatalf("GOWORK=off: got exit 0, want the unlisted grant rejected:\n%s", out)
	}
	if !strings.Contains(out, "::error file=") || !strings.Contains(out, "bot can grant") {
		t.Errorf("GOWORK=off: want an error annotation for bot, got:\n%s", out)
	}
}

// The typed decode matches keys case-insensitively, so a caller key in another
// case would still bind the caller. The allowlist takes only canonical keys,
// at every level.
func TestRefusesNonCanonicalKeys(t *testing.T) {
	for _, tc := range []struct {
		name, allow, want string
	}{
		{"top level", strings.Replace(listed, "write:", "Write:", 1), `the allowlist has key "Write"`},
		{"caller", strings.Replace(listed, "      subject:", "      Subject:", 1), `bot's caller has key "Subject"`},
		{"entry", strings.Replace(listed, "    grants:", "    Grants:", 1), `bot has key "Grants"`},
		{"canonical", listed, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs, _ := check(snap(map[string]string{"bot": writer}, tc.allow), nil, today)
			got := messages(errs)
			if tc.want == "" && got != "" {
				t.Errorf("want no errors, got:\n%s", got)
			}
			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got:\n%s", tc.want, got)
			}
		})
	}
}

// sigs.k8s.io/yaml turns every mapping key into a JSON string, so a policy
// holding both "7" and 7 has one claim to the check and another, by map
// order, to Octo STS. Such a key fails whatever the order, in a policy, in a
// mapping a merge key brings in, and in the allowlist.
func TestRefusesNonStringKeys(t *testing.T) {
	approved := strings.Replace(listed, `      subject: "1"`, "      subject: \"1\"\n      claim_pattern:\n        \"7\": approved", 1)
	pinned := writer + "claim_pattern:\n  \"7\": approved\n"
	for _, tc := range []struct {
		name, policy, allow, want string
	}{
		{"an integer key beside its string", writer + "claim_pattern: {\"7\": approved, 7: \".*\"}\n", approved, "the key 7, which YAML reads as int"},
		{"a YAML 1.1 boolean key", writer + "claim_pattern: {\"true\": approved, on: \".*\"}\n", approved, "which YAML reads as bool"},
		{"a key a merge brings in", writer + "claim_pattern:\n  <<: {7: \".*\"}\n  \"7\": approved\n", approved, "the key 7, which YAML reads as int"},
		{"an integer key in the allowlist", pinned, strings.Replace(approved, `"7": approved`, "7: approved", 1), "decoding the allowlist"},
		{"string keys", pinned, approved, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs, _ := check(snap(map[string]string{"bot": tc.policy}, tc.allow), nil, today)
			got := messages(errs)
			if tc.want == "" && got != "" {
				t.Errorf("want no errors, got:\n%s", got)
			}
			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got:\n%s", tc.want, got)
			}
		})
	}
}

// The pull request's own checker must be built and tested before merge, in a
// job that runs only on pull requests, holds nothing but a read-only token
// the checkout doesn't keep, and is separate from the job that decides, which
// must still build main's checker.
func TestWorkflowTestsCandidateCheckerInIsolation(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "workflows", "mono-write-scopes.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			If          string            `json:"if"`
			Permissions map[string]string `json:"permissions"`
			Env         map[string]string `json:"env"`
			Steps       []struct {
				Name string            `json:"name"`
				Uses string            `json:"uses"`
				With map[string]any    `json:"with"`
				Env  map[string]string `json:"env"`
				Run  string            `json:"run"`
			} `json:"steps"`
		} `json:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	// writesFrom returns the Git directory a job's checker is written from.
	writesFrom := func(job string) string {
		for _, step := range wf.Jobs[job].Steps {
			if step.Name == "Write the checker from Git objects" {
				return step.Env["OBJECTS"]
			}
		}
		return ""
	}
	job, ok := wf.Jobs["candidate-checker"]
	if !ok {
		t.Fatal("no candidate-checker job")
	}
	if !strings.Contains(job.If, "github.event_name == 'pull_request'") {
		t.Errorf("candidate-checker if: got = %q, want it limited to pull requests", job.If)
	}
	if !maps.Equal(job.Permissions, map[string]string{"contents": "read"}) {
		t.Errorf("candidate-checker permissions: got = %v, want = map[contents:read]", job.Permissions)
	}
	if got := job.Env["GOWORK"]; got != "off" {
		t.Errorf("candidate-checker env GOWORK: got = %q, want = %q", got, "off")
	}
	if got := writesFrom("candidate-checker"); got != "candidate" {
		t.Errorf("candidate-checker writes its checker from %q, want the pull request's checkout", got)
	}
	var tested bool
	for _, step := range job.Steps {
		if strings.HasPrefix(step.Uses, "actions/checkout@") && step.With["persist-credentials"] != false {
			t.Errorf("candidate checkout persist-credentials: got = %v, want = false", step.With["persist-credentials"])
		}
		if strings.Contains(step.Run, `go -C "${CHECKER}" test ./...`) {
			tested = true
		}
		if strings.Contains(step.Run, "secrets.") || strings.Contains(step.Run, "-base") {
			t.Errorf("candidate-checker step must neither read secrets nor decide policy: %q", step.Run)
		}
	}
	if !tested {
		t.Error("candidate-checker never tests the pull request's checker")
	}
	if got := writesFrom("mono-write-scopes"); got != "trusted" {
		t.Errorf("mono-write-scopes writes its checker from %q; the deciding job must build main's checker", got)
	}
}

// The deciding job fetches main with the job's read-only token, so the
// workflow also runs in a private copy. Only the fetch step may hold the
// token, and it must pass the header to that one git command rather than
// writing it to the repository's config, where a later step could read it.
func TestWorkflowFetchesMainWithTheTokenInOneStep(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "workflows", "mono-write-scopes.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			Env   map[string]string `json:"env"`
			Steps []struct {
				Name string            `json:"name"`
				Env  map[string]string `json:"env"`
				Run  string            `json:"run"`
			} `json:"steps"`
		} `json:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	job, ok := wf.Jobs["mono-write-scopes"]
	if !ok {
		t.Fatal("no mono-write-scopes job")
	}
	for k, v := range job.Env {
		if strings.Contains(v, "github.token") || strings.Contains(v, "secrets.") {
			t.Errorf("mono-write-scopes env %s: got = %q, want no token in the job's environment", k, v)
		}
	}
	var fetched bool
	for _, step := range job.Steps {
		var holds bool
		for _, v := range step.Env {
			if strings.Contains(v, "github.token") || strings.Contains(v, "secrets.") {
				holds = true
			}
		}
		if step.Name != "Fetch main" {
			if holds {
				t.Errorf("step %q holds a token; only Fetch main may", step.Name)
			}
			continue
		}
		fetched = true
		if step.Env["GITHUB_TOKEN"] != "${{ github.token }}" {
			t.Errorf("Fetch main GITHUB_TOKEN: got = %q, want = %q", step.Env["GITHUB_TOKEN"], "${{ github.token }}")
		}
		if !strings.Contains(step.Run, "GIT_CONFIG_KEY_0=http.extraheader") {
			t.Error("Fetch main must pass the auth header through GIT_CONFIG_* for the fetch alone")
		}
		if strings.Contains(step.Run, "git config") || strings.Contains(step.Run, "config --") {
			t.Error("Fetch main must not write the auth header to a git config file")
		}
	}
	if !fetched {
		t.Fatal("no Fetch main step in mono-write-scopes")
	}
}
