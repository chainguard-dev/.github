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

	"sigs.k8s.io/yaml"
)

// file is one tree entry of a fixture commit. For mode 160000, body is the
// submodule's commit ID; for 120000, the symlink's target.
type file struct {
	mode, path, body string
}

func policyFiles(policies map[string]string, allow string) []file {
	out := []file{{"100644", allowPath, allow}}
	for name, text := range policies {
		out = append(out, file{"100644", policyDir + "/" + name + ".sts.yaml", text})
	}
	return out
}

// gitFixture runs git in repo with no user or system configuration and fixed
// identities and dates, and returns its trimmed output.
func gitFixture(t *testing.T, repo, stdin string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_AUTHOR_DATE=2027-01-01T00:00:00Z",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com", "GIT_COMMITTER_DATE=2027-01-01T00:00:00Z",
	)
	cmd.Env = append(cmd.Env, env...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func newRepo(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not on PATH")
	}
	repo := t.TempDir()
	gitFixture(t, repo, "", nil, "init", "-q")
	return repo
}

// commit writes a commit holding exactly files, built from objects rather
// than a checkout, and returns its ID.
func commit(t *testing.T, repo string, files ...file) string {
	t.Helper()
	index := []string{"GIT_INDEX_FILE=" + filepath.Join(t.TempDir(), "index")}
	for _, f := range files {
		oid := f.body
		if f.mode != "160000" {
			oid = gitFixture(t, repo, f.body, nil, "hash-object", "-w", "--stdin")
		}
		gitFixture(t, repo, "", index, "update-index", "--add", "--cacheinfo", f.mode+","+oid+","+f.path)
	}
	tree := gitFixture(t, repo, "", index, "write-tree")
	return gitFixture(t, repo, "", nil, "commit-tree", tree, "-m", "fixture")
}

func loadOK(t *testing.T, repo, rev string) (*snapshot, []finding) {
	t.Helper()
	s, findings, err := load(t.Context(), repo, rev)
	if err != nil {
		t.Fatal(err)
	}
	return s, findings
}

// Octo STS reads policies through the GitHub Contents API, which serves a
// symlink's target, so a linked policy could change without its path
// changing. A submodule has no content the check could read.
func TestLoadRefusesModes(t *testing.T) {
	readOnly := "issuer: x\nsubject: \"1\"\npermissions:\n  contents: read\n"
	for _, tc := range []struct {
		name  string
		files []file
		want  string
	}{
		{"symlinked policy", []file{{"100644", allowPath, empty}, {"120000", policyDir + "/example.sts.yaml", "../example.yaml"}, {"100644", ".github/example.yaml", readOnly}}, "example.sts.yaml is not a regular file (mode 120000)"},
		{"submodule policy", []file{{"100644", allowPath, empty}, {"160000", policyDir + "/example.sts.yaml", "0123456789abcdef0123456789abcdef01234567"}}, "example.sts.yaml is not a regular file (mode 160000)"},
		{"symlinked allowlist", []file{{"120000", allowPath, "../allow.yaml"}, {"100644", ".github/allow.yaml", empty}}, "mono-write-scopes.yaml is not a regular file (mode 120000)"},
		{"symlinked directory", []file{{"120000", policyDir, "elsewhere"}, {"100644", ".github/elsewhere/mono-write-scopes.yaml", empty}}, "must be a directory"},
		{"symlinked parent", []file{{"120000", ".github", "elsewhere"}, {"100644", "elsewhere/chainguard/mono-write-scopes.yaml", empty}}, "must be a directory"},
		{"no directory", []file{{"100644", "README.md", "x"}}, "must be a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newRepo(t)
			s, findings := loadOK(t, repo, commit(t, repo, tc.files...))
			errs, _ := check(s, nil, today)
			if got := messages(append(findings, errs...)); !strings.Contains(got, tc.want) {
				t.Errorf("want %q, got:\n%s", tc.want, got)
			}
		})
	}
}

// .gitattributes can make the checked-out bytes differ from the blob Octo
// STS reads. Here the blob's subject is "cafÃ©", but checking it out as
// ISO-8859-1 writes the UTF-8 bytes of the approved "café". The check reads
// the blob, so it sees the caller Octo STS would match.
func TestReadsBlobsNotCheckout(t *testing.T) {
	repo := newRepo(t)
	policy := "issuer: https://accounts.google.com\nsubject: cafÃ©\npermissions:\n  contents: write\n"
	approved := strings.Replace(listed, `subject: "1"`, "subject: café", 1)
	rev := commit(t, repo,
		file{"100644", ".gitattributes", "*.sts.yaml working-tree-encoding=ISO-8859-1\n"},
		file{"100644", allowPath, approved},
		file{"100644", policyDir + "/bot.sts.yaml", policy},
	)
	gitFixture(t, repo, "", nil, "checkout", "-q", "-f", rev)
	checkedOut, err := os.ReadFile(filepath.Join(repo, policyDir, "bot.sts.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Replace(policy, "cafÃ©", "café", 1); string(checkedOut) != want {
		t.Fatalf("the fixture needs a checkout that differs from the blob; checked out:\n%s", checkedOut)
	}

	s, findings := loadOK(t, repo, rev)
	if got := string(s.policies["bot"]); got != policy {
		t.Errorf("policy bytes: got = %q, want = %q", got, policy)
	}
	errs, _ := check(s, nil, today)
	if got := messages(append(findings, errs...)); !strings.Contains(got, "different caller") {
		t.Errorf("want the blob's caller to fail the approval, got:\n%s", got)
	}
}

// An entry left behind when a grant was taken away must not approve the
// grant's return: the pull request that restores it has to change the entry,
// which puts it in front of the allowlist's code owners.
func TestReturningGrantNeedsFreshApproval(t *testing.T) {
	revoked := writer + "repositories: [stereo]\n"
	refreshed := strings.Replace(listed, "Pushes the bot's branch.", "Pushes the bot's branch again.", 1)
	for _, tc := range []struct {
		name           string
		base, cand     string
		baseList, list string
		want           string
	}{
		{"removal passes", writer, revoked, listed, listed, ""},
		{"kept grant passes", writer, writer, listed, listed, ""},
		{"return under the old entry fails", revoked, writer, listed, listed, "under the entry left from before"},
		{"return with a changed entry passes", revoked, writer, listed, refreshed, ""},
		{"new grant with a new entry passes", revoked, writer, empty, listed, ""},
		{"return when the base policy is unreadable fails", "issuer: [\n", writer, listed, listed, "under the entry left from before"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			errs, _ := check(snap(map[string]string{"bot": tc.cand}, tc.list), snap(map[string]string{"bot": tc.base}, tc.baseList), today)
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

// A pull request that revokes must pass even when main itself would fail
// today, as with an approval that has expired since main last passed.
func TestRevocationPassesWhenBaseFails(t *testing.T) {
	expired := strings.Replace(listed, "    reason: Pushes the bot's branch.\n", "    grandfathered: x\n    until: \"2027-01-14\"\n", 1)
	base := snap(map[string]string{"bot": writer}, expired)
	if errs, _ := check(base, nil, today); !strings.Contains(messages(errs), "expired on 2027-01-14") {
		t.Fatalf("the fixture needs a base that fails, got:\n%s", messages(errs))
	}
	cand := snap(map[string]string{"bot": strings.Replace(writer, "contents: write", "contents: read", 1)}, expired)
	if errs, _ := check(cand, base, today); len(errs) != 0 {
		t.Errorf("want no errors, got:\n%s", messages(errs))
	}
}

// run reads the candidate and, with -base, the base from the same
// repository, and prints escaped annotations.
func TestRun(t *testing.T) {
	repo := newRepo(t)
	base := commit(t, repo, policyFiles(map[string]string{"bot": writer + "repositories: [stereo]\n"}, listed)...)
	restored := commit(t, repo, policyFiles(map[string]string{"bot": writer}, listed)...)
	unlisted := commit(t, repo, policyFiles(map[string]string{"50%": writer}, empty)...)
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"escapes annotations", []string{repo, unlisted, "2027-01-15"}, "50%25 can grant"},
		{"compares with the base", []string{"-base", base, repo, restored, "2027-01-15"}, "under the entry left from before"},
		{"passes without a base", []string{repo, restored, "2027-01-15"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			stdout := os.Stdout
			os.Stdout = w
			runErr := run(t.Context(), tc.args)
			os.Stdout = stdout
			w.Close()
			var out bytes.Buffer
			if _, err := io.Copy(&out, r); err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if runErr != nil {
					t.Errorf("run: got %v, want nil; output:\n%s", runErr, out.String())
				}
				return
			}
			if runErr == nil {
				t.Error("run: got nil error, want one")
			}
			if !strings.Contains(out.String(), "::error file=") || !strings.Contains(out.String(), tc.want) {
				t.Errorf("want an error annotation with %q, got:\n%s", tc.want, out.String())
			}
		})
	}
}

// The candidate clone must hold the merge commit and its first parent, the
// base, and the check must compare the two.
func TestWorkflowComparesWithBase(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "workflows", "mono-write-scopes.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				With map[string]any `json:"with"`
				Run  string         `json:"run"`
			} `json:"steps"`
		} `json:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	var sawCandidate, sawBase bool
	for _, step := range wf.Jobs["mono-write-scopes"].Steps {
		if step.With["path"] == "candidate" {
			sawCandidate = true
			if got := step.With["fetch-depth"]; got != float64(2) {
				t.Errorf("candidate fetch-depth: got = %v, want = 2", got)
			}
		}
		if strings.Contains(step.Run, "-base HEAD^1") {
			sawBase = true
		}
	}
	if !sawCandidate || !sawBase {
		t.Errorf("want a candidate checkout and a run with -base HEAD^1; candidate %v, base %v", sawCandidate, sawBase)
	}
}
