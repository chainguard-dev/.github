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
// A mapping key that YAML reads as anything but a string fails first: the
// conversion to JSON stringifies keys, so 7 and "7" would become one key whose
// value depends on map order, and the check and the service could each see a
// different one.
//
// It reads the policies and the allowlist from a commit's Git objects, the
// bytes Octo STS reads, never from a checkout. Given -base, a grant that the
// base commit doesn't hold needs an allowlist entry the pull request adds or
// changes, so an entry left behind when a grant was removed can't approve
// its return.
//
// Usage: mono-write-scopes [-base REV] REPO REV [TODAY]
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"os/signal"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/octo-sts/app/pkg/octosts"
	yamlv2 "go.yaml.in/yaml/v2"
	"sigs.k8s.io/yaml"
)

const (
	monoName = "mono"
	// chainguard-dev/mono's repository ID, for policies that scope by
	// repository_ids.
	monoID int64 = 411469677
	// Octo STS sends `permissions: {}` for a policy with no permissions.
	// GitHub documents an omitted permission set as every permission of the
	// installation, and an explicit empty one isn't documented, so as a
	// precaution an empty set counts as that grant until its behavior is
	// verified.
	installationDefault = "installation default"
	dateLayout          = "2006-01-02"

	// Octo STS reads policyDir/NAME.sts.yaml on the default branch.
	policyDir = ".github/chainguard"
	allowPath = policyDir + "/mono-write-scopes.yaml"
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
// calling repository's verified repository_id claim, which can be mono's
// unless the policy pins that claim to another repository's ID.
func reachesMono(p *octosts.OrgTrustPolicy) bool {
	switch {
	case p.CallerRepository:
		return !pinsOtherRepository(p.ClaimPattern["repository_id"])
	case len(p.RepositoryIDs) > 0:
		return slices.Contains(p.RepositoryIDs, monoID)
	case len(p.Repositories) > 0:
		return slices.ContainsFunc(p.Repositories, func(r string) bool { return strings.EqualFold(r, monoName) })
	default:
		return true
	}
}

// pinsOtherRepository reports whether a repository_id claim pattern matches
// exactly one ID, not mono's. Octo STS anchors claim patterns, so a pattern
// of digits alone matches only that string. Any other pattern might match
// mono's ID and counts as reaching it.
func pinsOtherRepository(pattern string) bool {
	if pattern == "" || strings.Trim(pattern, "0123456789") != "" {
		return false
	}
	return pattern != strconv.FormatInt(monoID, 10)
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

// snapshot is the policy directory of one commit, read from Git's objects.
// It never comes from a checkout: .gitattributes can make checked-out bytes
// differ from the committed blob (working-tree-encoding, for one), and Octo
// STS reads the blob.
type snapshot struct {
	// policies holds each NAME.sts.yaml blob, keyed by NAME.
	policies map[string][]byte
	// allow is the allowlist's blob, or nil if the commit has no regular one.
	allow []byte
}

type treeEntry struct {
	mode, kind, oid, name string
}

// git runs git in repo. Lazy fetches are off, so an object missing from a
// partial clone is an error rather than a network read.
func git(ctx context.Context, repo string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// lsTree parses `git ls-tree -z` output.
func lsTree(raw []byte) ([]treeEntry, error) {
	var out []treeEntry
	for rec := range strings.SplitSeq(strings.TrimSuffix(string(raw), "\x00"), "\x00") {
		if rec == "" {
			continue
		}
		meta, name, ok := strings.Cut(rec, "\t")
		fields := strings.Fields(meta)
		if !ok || len(fields) != 3 {
			return nil, fmt.Errorf("unexpected ls-tree record %q", rec)
		}
		out = append(out, treeEntry{mode: fields[0], kind: fields[1], oid: fields[2], name: name})
	}
	return out, nil
}

// load reads rev's policy directory from repo's objects. A Git failure is an
// error. A policy directory, policy or allowlist that isn't a plain
// directory or regular file is a finding: the GitHub Contents API, which
// Octo STS reads policies through, serves a symlink's target, so a linked
// policy could change through an edit to a file this check never reads.
func load(ctx context.Context, repo, rev string) (*snapshot, []finding, error) {
	var errs []finding
	raw, err := git(ctx, repo, "rev-parse", "--verify", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return nil, nil, err
	}
	commit := strings.TrimSpace(string(raw))
	raw, err = git(ctx, repo, "ls-tree", "-z", commit, "--", policyDir)
	if err != nil {
		return nil, nil, err
	}
	dir, err := lsTree(raw)
	if err != nil {
		return nil, nil, err
	}
	s := &snapshot{policies: map[string][]byte{}}
	if len(dir) != 1 || dir[0].mode != "040000" {
		errs = append(errs, finding{policyDir, fmt.Sprintf("%s must be a directory in %s, not missing, a symlink or a submodule: %v", policyDir, rev, dir)})
		return s, errs, nil
	}
	raw, err = git(ctx, repo, "ls-tree", "-z", dir[0].oid)
	if err != nil {
		return nil, nil, err
	}
	entries, err := lsTree(raw)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		path := policyDir + "/" + e.name
		name, isPolicy := strings.CutSuffix(e.name, ".sts.yaml")
		if !isPolicy && path != allowPath {
			continue
		}
		if e.mode != "100644" && e.mode != "100755" {
			errs = append(errs, finding{path, fmt.Sprintf("%s is not a regular file (mode %s)", path, e.mode)})
			continue
		}
		blob, err := git(ctx, repo, "cat-file", "blob", commit+":"+path)
		if err != nil {
			return nil, nil, err
		}
		if isPolicy {
			s.policies[name] = blob
		} else {
			s.allow = blob
		}
	}
	return s, errs, nil
}

// stringKeys fails YAML holding a mapping key that isn't a string as
// sigs.k8s.io/yaml's YAML 1.1 parser reads it: 7, true, on or null. It
// converts every key to a JSON string, so such a key can collide with a
// string key and either value can win, by map order. Merged and aliased
// mappings are checked as the parser expands them.
func stringKeys(raw []byte) error {
	var v any
	if err := yamlv2.Unmarshal(raw, &v); err != nil {
		return err
	}
	return walkKeys("the document", v)
}

func walkKeys(at string, v any) error {
	switch v := v.(type) {
	case map[any]any:
		keys := slices.SortedFunc(maps.Keys(v), func(a, b any) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
		for _, k := range keys {
			s, ok := k.(string)
			if !ok {
				return fmt.Errorf("%s has the key %v, which YAML reads as %T: quote it so it's a string", at, k, k)
			}
			if err := walkKeys(strconv.Quote(s), v[k]); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			if err := walkKeys(at, item); err != nil {
				return err
			}
		}
	}
	return nil
}

// decodePolicy decodes a policy as Octo STS does and lists its grants.
func decodePolicy(name string, raw []byte) (*octosts.OrgTrustPolicy, []string, error) {
	var p octosts.OrgTrustPolicy
	if err := yaml.UnmarshalStrict(raw, &p); err != nil {
		return nil, nil, fmt.Errorf("Octo STS can't decode %s: %w", name, err)
	}
	if err := stringKeys(raw); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", name, err)
	}
	if err := p.Compile(); err != nil {
		return nil, nil, fmt.Errorf("Octo STS can't compile %s: %w", name, err)
	}
	written, err := grants(&p)
	if err != nil {
		return nil, nil, fmt.Errorf("reading %s's permissions: %w", name, err)
	}
	return &p, written, nil
}

// writesMono lists the policies that can get a write token on mono. A policy
// that doesn't decode isn't listed.
func writesMono(s *snapshot) map[string]bool {
	out := map[string]bool{}
	for name, raw := range s.policies {
		if p, written, err := decodePolicy(name, raw); err == nil && len(written) > 0 && reachesMono(p) {
			out[name] = true
		}
	}
	return out
}

// check checks cand, the policies main would hold after the pull request
// merges. base, main's policies before it, may be nil, as on a push to main.
// base only decides which grants are new: its own problems, an expired entry
// for one, never fail cand, so a pull request can always revoke.
func check(cand, base *snapshot, today time.Time) (errs, warns []finding) {
	fail := func(file, format string, args ...any) {
		errs = append(errs, finding{file, fmt.Sprintf(format, args...)})
	}
	var list allowlist
	if cand.allow == nil {
		fail(allowPath, "reading the allowlist: %s is missing or not a regular file", allowPath)
		return errs, warns
	} else if err := stringKeys(cand.allow); err != nil {
		fail(allowPath, "decoding the allowlist: %v", err)
		return errs, warns
	} else if err := yaml.UnmarshalStrict(cand.allow, &list); err != nil {
		fail(allowPath, "decoding the allowlist: %v", err)
		return errs, warns
	} else if err := textFields(cand.allow); err != nil {
		fail(allowPath, "decoding the allowlist: %v", err)
		return errs, warns
	}
	var baseWrites map[string]bool
	var baseList allowlist
	if base != nil {
		baseWrites = writesMono(base)
		// An allowlist main can't decode approves nothing here.
		if base.allow != nil && stringKeys(base.allow) == nil {
			_ = yaml.UnmarshalStrict(base.allow, &baseList)
		}
	}

	active := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(cand.policies)) {
		path := policyDir + "/" + name + ".sts.yaml"
		p, written, err := decodePolicy(name, cand.policies[name])
		if err != nil {
			fail(path, "%v", err)
			continue
		}
		if len(written) == 0 || !reachesMono(p) {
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
		if got := callerOf(p); !reflect.DeepEqual(e.Caller, got) {
			want, _ := json.Marshal(got)
			fail(allowPath, "%s approves a different caller than its policy names; the policy's caller is %s", name, want)
		}
		// A grant that comes back would otherwise pass on the entry left
		// from before it was taken away, which this pull request's
		// reviewers of the allowlist never see. Changing the entry puts it
		// in the diff, where the allowlist's code owners must approve it.
		if prev, kept := baseList.Write[name]; base != nil && !baseWrites[name] && kept && reflect.DeepEqual(prev, e) {
			fail(allowPath, "%s can write on mono again under the entry left from before; approve it afresh by updating its entry in this pull request", name)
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

// textFields checks the allowlist's keys and text fields before the typed
// decode is trusted. The typed decode matches keys case-insensitively and
// coerces scalars, so `Reason: true` would decode as the reason "true". So
// every key must be spelled exactly as its field's JSON name, and an entry's
// reason, grandfathered and until must be YAML strings.
func textFields(raw []byte) error {
	var generic map[string]any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return err
	}
	if err := canonicalKeys("the allowlist", generic, reflect.TypeFor[allowlist]()); err != nil {
		return err
	}
	write, _ := generic["write"].(map[string]any)
	for name, v := range write {
		fields, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s must be a mapping, got %v", name, v)
		}
		if err := canonicalKeys(name, fields, reflect.TypeFor[entry]()); err != nil {
			return err
		}
		if c, ok := fields["caller"].(map[string]any); ok {
			if err := canonicalKeys(name+"'s caller", c, reflect.TypeFor[caller]()); err != nil {
				return err
			}
		}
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

// canonicalKeys fails a key of m that isn't exactly the JSON name of one of
// t's fields.
func canonicalKeys(what string, m map[string]any, t reflect.Type) error {
	names := make(map[string]struct{}, t.NumField())
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		names[name] = struct{}{}
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		if _, ok := names[k]; !ok {
			return fmt.Errorf("%s has key %q, which is not one of its field names", what, k)
		}
	}
	return nil
}

// escape escapes a workflow command's message, so it can't end the command.
func escape(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A").Replace(s)
}

// escapeProperty escapes a workflow command's property value, such as a file
// name, which a "," would end and a ":" could end along with the properties.
func escapeProperty(s string) string {
	return strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ",", "%2C", ":", "%3A").Replace(s)
}

func run(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("mono-write-scopes", flag.ContinueOnError)
	baseRev := flags.String("base", "", "the commit the pull request merges into; grants it lacks need a new or changed entry")
	if err := flags.Parse(args); err != nil {
		return err
	}
	args = flags.Args()
	if len(args) != 2 && len(args) != 3 {
		return errors.New("usage: mono-write-scopes [-base REV] REPO REV [TODAY]")
	}
	today := time.Now().UTC().Truncate(24 * time.Hour)
	if len(args) == 3 {
		t, err := time.Parse(dateLayout, args[2])
		if err != nil {
			return fmt.Errorf("TODAY: %w", err)
		}
		today = t
	}
	cand, errs, err := load(ctx, args[0], args[1])
	if err != nil {
		return fmt.Errorf("reading %s: %w", args[1], err)
	}
	var base *snapshot
	if *baseRev != "" {
		// The base's findings are main's problems, not this change's.
		if base, _, err = load(ctx, args[0], *baseRev); err != nil {
			return fmt.Errorf("reading the base %s: %w", *baseRev, err)
		}
	}
	checked, warns := check(cand, base, today)
	errs = append(errs, checked...)
	for _, w := range warns {
		fmt.Printf("::warning file=%s::%s\n", escapeProperty(w.file), escape(w.message))
	}
	for _, e := range errs {
		fmt.Printf("::error file=%s::%s\n", escapeProperty(e.file), escape(e.message))
	}
	if len(errs) > 0 {
		return fmt.Errorf("%d error(s)", len(errs))
	}
	return nil
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, os.Args[1:])
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
