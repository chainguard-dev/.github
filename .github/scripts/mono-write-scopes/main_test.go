// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"io"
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

// setup writes each policy as NAME.sts.yaml and the allowlist into a fresh
// directory, and returns the directory and the allowlist's path.
func setup(t *testing.T, policies map[string]string, allow string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range policies {
		if err := os.WriteFile(filepath.Join(dir, name+".sts.yaml"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "mono-write-scopes.yaml")
	if err := os.WriteFile(path, []byte(allow), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir, path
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
		{"other repositories", writer + "repositories: [stereo]\n", false},
		{"other repository IDs", writer + "repository_ids: [1, 2]\n", false},
		{"read only", "issuer: x\nsubject: \"1\"\npermissions:\n  contents: read\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, allow := setup(t, map[string]string{"bot": tc.policy}, empty)
			errs, _ := check(dir, allow, today)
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
			dir, allow := setup(t, map[string]string{"bot": tc.policy}, empty)
			errs, _ := check(dir, allow, today)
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
			dir, allow := setup(t, map[string]string{"bot": tc.policy}, empty)
			errs, _ := check(dir, allow, today)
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
			dir, allow := setup(t, map[string]string{"bot": tc.policy}, listed)
			errs, _ := check(dir, allow, today)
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, allow := setup(t, map[string]string{"bot": writer}, head+tc.entry)
			errs, _ := check(dir, allow, today)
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
			dir, allow := setup(t, map[string]string{"bot": tc.policy}, expired)
			errs, warns := check(dir, allow, today)
			if len(errs) != 0 {
				t.Errorf("want no errors, got:\n%s", messages(errs))
			}
			if !strings.Contains(messages(warns), "bot no longer grants") {
				t.Errorf("want a stale-entry warning, got:\n%s", messages(warns))
			}
		})
	}
}

// Octo STS reads policies through the GitHub Contents API, which serves a
// symlink's target, so a linked policy could change without its path changing.
func TestRefusesSymlinks(t *testing.T) {
	t.Run("policy", func(t *testing.T) {
		dir, allow := setup(t, nil, empty)
		target := filepath.Join(t.TempDir(), "example.yaml")
		if err := os.WriteFile(target, []byte("issuer: x\nsubject: \"1\"\npermissions:\n  contents: read\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, "example.sts.yaml")); err != nil {
			t.Fatal(err)
		}
		errs, _ := check(dir, allow, today)
		if !strings.Contains(messages(errs), "not a regular file") {
			t.Errorf("want a symlink error, got:\n%s", messages(errs))
		}
	})
	t.Run("allowlist", func(t *testing.T) {
		dir, allow := setup(t, nil, empty)
		target := filepath.Join(t.TempDir(), "allow.yaml")
		if err := os.WriteFile(target, []byte(empty), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(allow); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, allow); err != nil {
			t.Fatal(err)
		}
		errs, _ := check(dir, allow, today)
		if !strings.Contains(messages(errs), "not a regular file") {
			t.Errorf("want a symlink error, got:\n%s", messages(errs))
		}
	})
	t.Run("directory", func(t *testing.T) {
		real, allow := setup(t, nil, empty)
		link := filepath.Join(t.TempDir(), "chainguard")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}
		errs, _ := check(link, allow, today)
		if !strings.Contains(messages(errs), "must be a directory") {
			t.Errorf("want a directory error, got:\n%s", messages(errs))
		}
	})
}

func TestRunEscapesAnnotations(t *testing.T) {
	dir, allow := setup(t, map[string]string{"50%": writer}, empty)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = w
	runErr := run([]string{dir, allow, "2027-01-15"})
	os.Stdout = stdout
	w.Close()
	var out bytes.Buffer
	if _, err := io.Copy(&out, r); err != nil {
		t.Fatal(err)
	}
	if runErr == nil {
		t.Error("run: got nil error, want one")
	}
	if !strings.Contains(out.String(), "::error file=") || !strings.Contains(out.String(), "50%25 can grant") {
		t.Errorf("want an escaped error annotation, got:\n%s", out.String())
	}
}

// The committed allowlist must pass against this repository's policies.
func TestRepository(t *testing.T) {
	dir := filepath.Join("..", "..", "chainguard")
	errs, _ := check(dir, filepath.Join(dir, "mono-write-scopes.yaml"), today)
	if len(errs) != 0 {
		t.Errorf("want no errors, got:\n%s", messages(errs))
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
	dir, allow := setup(t, map[string]string{"bot": writer}, empty)

	goRun := func(gowork string) (string, error) {
		cmd := exec.CommandContext(t.Context(), gobin, "run", ".", dir, allow, "2027-01-15")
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
