// Copyright 2026 Chainguard, Inc.
// SPDX-License-Identifier: Apache-2.0

// mono-write-scopes fails an org trust policy in .github/chainguard that can
// get a write token on chainguard-dev/mono unless mono-write-scopes.yaml
// approves that exact grant for that exact caller. mono reviews the policies
// in its own .github/chainguard/, but nothing in mono reviews these (IE-2763).
//
// Policies are decoded the way Octo STS decodes them, with
// sigs.k8s.io/yaml.UnmarshalStrict into octosts.OrgTrustPolicy and Compile,
// so key case, aliases and merge keys mean here what they mean to the service.
//
// Usage: mono-write-scopes POLICY_DIR ALLOWLIST [TODAY]
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/octo-sts/app/pkg/octosts"
	"sigs.k8s.io/yaml"
)

const (
	monoName = "mono"
	// chainguard-dev/mono's repository ID, for policies that scope by
	// repository_ids.
	monoID int64 = 411469677
	// Octo STS sends `permissions: {}` for a policy with no permissions, and
	// GitHub documents an omitted permission set as every permission of the
	// installation, so an empty set counts as a grant of its own.
	installationDefault = "installation default"
	dateLayout          = "2006-01-02"
)

// caller holds the fields of a policy that decide who gets its token. An
// approval names them, so changing any of them needs a fresh approval.
type caller struct {
	Issuer           string            `json:"issuer,omitempty"`
	IssuerPattern    string            `json:"issuer_pattern,omitempty"`
	Subject          string            `json:"subject,omitempty"`
	SubjectPattern   string            `json:"subject_pattern,omitempty"`
	Audience         string            `json:"audience,omitempty"`
	AudiencePattern  string            `json:"audience_pattern,omitempty"`
	ClaimPattern     map[string]string `json:"claim_pattern,omitempty"`
	App              string            `json:"app,omitempty"`
	AppPattern       string            `json:"app_pattern,omitempty"`
	CallerRepository bool              `json:"caller_repository,omitempty"`
}

type entry struct {
	Caller        caller   `json:"caller"`
	Grants        []string `json:"grants"`
	Reason        string   `json:"reason,omitempty"`
	Grandfathered string   `json:"grandfathered,omitempty"`
	Until         string   `json:"until,omitempty"`
}

type allowlist struct {
	Write map[string]entry `json:"write"`
}

type finding struct {
	file, message string
}

func callerOf(p *octosts.OrgTrustPolicy) caller {
	c := caller{
		Issuer: p.Issuer, IssuerPattern: p.IssuerPattern,
		Subject: p.Subject, SubjectPattern: p.SubjectPattern,
		Audience: p.Audience, AudiencePattern: p.AudiencePattern,
		App: p.App, AppPattern: p.AppPattern,
		CallerRepository: p.CallerRepository,
	}
	if len(p.ClaimPattern) > 0 {
		c.ClaimPattern = p.ClaimPattern
	}
	return c
}

// reachesMono reports whether the policy can issue a token for mono. With
// neither repositories nor repository_ids, Octo STS scopes the token to every
// repository the app is installed on; caller_repository scopes it to the
// calling repository, which can be mono.
func reachesMono(p *octosts.OrgTrustPolicy) bool {
	switch {
	case p.CallerRepository:
		return true
	case len(p.RepositoryIDs) > 0:
		return slices.Contains(p.RepositoryIDs, monoID)
	case len(p.Repositories) > 0:
		return slices.ContainsFunc(p.Repositories, func(r string) bool { return strings.EqualFold(r, monoName) })
	default:
		return true
	}
}

// grants lists every permission above read, as "name: level". A level GitHub
// doesn't document still counts, so a typo can't hide a grant.
func grants(p *octosts.OrgTrustPolicy) ([]string, error) {
	raw, err := json.Marshal(p.Permissions)
	if err != nil {
		return nil, err
	}
	var perms map[string]string
	if err := json.Unmarshal(raw, &perms); err != nil {
		return nil, err
	}
	if len(perms) == 0 {
		return []string{installationDefault}, nil
	}
	var out []string
	for name, level := range perms {
		if level != "read" {
			out = append(out, name+": "+level)
		}
	}
	slices.Sort(out)
	return out, nil
}

// readRegular reads a file only if it is a regular file, not a symlink: the
// GitHub Contents API, which Octo STS reads policies through, follows a
// symlink to its target, so a linked policy could change through an edit to
// a file this check never looks at.
func readRegular(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file (%s)", path, info.Mode().Type())
	}
	return os.ReadFile(path)
}

func check(dir, allowPath string, today time.Time) (errs, warns []finding) {
	fail := func(file, format string, args ...any) {
		errs = append(errs, finding{file, fmt.Sprintf(format, args...)})
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		fail(dir, "the policy directory must be a directory, not a symlink: %v", errOrMode(err, info))
		return errs, warns
	}
	var list allowlist
	if raw, err := readRegular(allowPath); err != nil {
		fail(allowPath, "reading the allowlist: %v", err)
		return errs, warns
	} else if err := yaml.UnmarshalStrict(raw, &list); err != nil {
		fail(allowPath, "decoding the allowlist: %v", err)
		return errs, warns
	} else if err := textFields(raw); err != nil {
		fail(allowPath, "decoding the allowlist: %v", err)
		return errs, warns
	}

	dirents, err := os.ReadDir(dir)
	if err != nil {
		fail(dir, "listing policies: %v", err)
		return errs, warns
	}
	active := map[string]bool{}
	for _, d := range dirents {
		name, ok := strings.CutSuffix(d.Name(), ".sts.yaml")
		if !ok {
			continue
		}
		path := filepath.Join(dir, d.Name())
		raw, err := readRegular(path)
		if err != nil {
			fail(path, "%v", err)
			continue
		}
		var p octosts.OrgTrustPolicy
		if err := yaml.UnmarshalStrict(raw, &p); err != nil {
			fail(path, "Octo STS can't decode %s: %v", name, err)
			continue
		}
		if err := p.Compile(); err != nil {
			fail(path, "Octo STS can't compile %s: %v", name, err)
			continue
		}
		written, err := grants(&p)
		if err != nil {
			fail(path, "reading %s's permissions: %v", name, err)
			continue
		}
		if len(written) == 0 || !reachesMono(&p) {
			continue
		}
		active[name] = true
		e, ok := list.Write[name]
		if !ok {
			fail(path, "%s can grant %s on mono; approve it in %s", name, strings.Join(written, ", "), allowPath)
			continue
		}
		if !slices.Equal(e.Grants, written) {
			fail(allowPath, "%s approves %v but its policy grants %v on mono", name, e.Grants, written)
		}
		if got := callerOf(&p); !reflect.DeepEqual(e.Caller, got) {
			want, _ := json.Marshal(got)
			fail(allowPath, "%s approves a different caller than its policy names; the policy's caller is %s", name, want)
		}
		if until := strings.TrimSpace(e.Until); until != "" {
			last, err := time.Parse(dateLayout, until)
			switch {
			case err != nil:
				fail(allowPath, "%s has until %q, not YYYY-MM-DD", name, e.Until)
			case today.After(last):
				fail(allowPath, "%s expired on %s: give it a reason or a later date, or take the write off its policy", name, until)
			}
		}
	}

	for name, e := range list.Write {
		reason, holder := strings.TrimSpace(e.Reason), strings.TrimSpace(e.Grandfathered)
		switch {
		case reason != "" && holder != "":
			fail(allowPath, "%s has both reason and grandfathered", name)
		case reason == "" && holder == "":
			fail(allowPath, "%s needs a reason, or grandfathered and until", name)
		case holder != "" && strings.TrimSpace(e.Until) == "":
			fail(allowPath, "%s is grandfathered with no until date", name)
		}
		if !active[name] {
			warns = append(warns, finding{allowPath, name + " no longer grants a write permission on mono; remove its entry"})
		}
	}
	slices.SortFunc(errs, func(a, b finding) int { return strings.Compare(a.file+a.message, b.file+b.message) })
	slices.SortFunc(warns, func(a, b finding) int { return strings.Compare(a.message, b.message) })
	return errs, warns
}

// textFields checks that each entry's reason, grandfathered and until are
// YAML strings. Decoding into a typed struct would turn `reason: true` into
// the string "true", which says nothing about why the grant is needed.
func textFields(raw []byte) error {
	var generic struct {
		Write map[string]map[string]any `json:"write"`
	}
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return err
	}
	for name, fields := range generic.Write {
		for _, key := range []string{"reason", "grandfathered", "until"} {
			if v, ok := fields[key]; ok {
				if _, isString := v.(string); !isString {
					return fmt.Errorf("%s's %s must be a string, got %v", name, key, v)
				}
			}
		}
	}
	return nil
}

func errOrMode(err error, info fs.FileInfo) any {
	if err != nil {
		return err
	}
	return info.Mode().Type()
}

// escape escapes a workflow command's data, so a file name can't end it early.
func escape(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

func run(args []string) error {
	if len(args) != 2 && len(args) != 3 {
		return errors.New("usage: mono-write-scopes POLICY_DIR ALLOWLIST [TODAY]")
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	if len(args) == 3 {
		t, err := time.Parse(dateLayout, args[2])
		if err != nil {
			return fmt.Errorf("TODAY: %w", err)
		}
		today = t
	}
	errs, warns := check(args[0], args[1], today)
	for _, w := range warns {
		fmt.Printf("::warning file=%s::%s\n", escape(w.file), escape(w.message))
	}
	for _, e := range errs {
		fmt.Printf("::error file=%s::%s\n", escape(e.file), escape(e.message))
	}
	if len(errs) > 0 {
		return fmt.Errorf("%d error(s)", len(errs))
	}
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
