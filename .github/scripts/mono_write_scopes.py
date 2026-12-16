#!/usr/bin/env python3
# Copyright 2026 Chainguard, Inc.
# SPDX-License-Identifier: Apache-2.0

"""Fails an org trust policy that can grant a write permission on
chainguard-dev/mono unless .github/chainguard/mono-write-scopes.yaml lists it
with the same grants and a reason or a grandfathered date.

mono reviews the policies in its own .github/chainguard/, but an org policy
here can name mono, or reach it by naming no repositories, without any review
from mono (IE-2763).

Usage: mono_write_scopes.py POLICY_DIR ALLOWLIST [TODAY]
TODAY (YYYY-MM-DD) defaults to the current UTC date.
"""

import datetime
import json
from pathlib import Path
import subprocess
import sys

MONO = "mono"
# chainguard-dev/mono's repository ID, for policies that scope by
# repository_ids.
MONO_ID = 411469677
WRITE = ("write", "admin")


def load(path):
    """Parses a YAML file with yq, which GitHub's Ubuntu runners ship."""
    out = subprocess.run(["yq", "-o=json", ".", str(path)], check=True, capture_output=True, text=True).stdout
    return json.loads(out or "null") or {}


def reaches_mono(policy):
    """Reports whether an org policy can issue a token for mono. With no
    repositories and no repository_ids, Octo STS scopes the token to every
    repository the app is installed on. caller_repository scopes it to the
    calling repository, which can be mono."""
    if policy.get("caller_repository"):
        return True
    ids = policy.get("repository_ids") or []
    repos = policy.get("repositories") or []
    if ids:
        return MONO_ID in ids
    if repos:
        return MONO in (r.lower() for r in repos)
    return True


def grants(policy):
    return sorted(f"{k}: {v}" for k, v in (policy.get("permissions") or {}).items() if v in WRITE)


def check(policy_dir, allowlist, today):
    """Returns (errors, warnings), each a list of (file, message)."""
    entries = (load(allowlist).get("write") or {})
    errors, warnings, seen = [], [], set()
    allow = str(allowlist)
    for path in sorted(Path(policy_dir).glob("*.sts.yaml")):
        name = path.name[: -len(".sts.yaml")]
        policy = load(path)
        written = grants(policy)
        if not written or not reaches_mono(policy):
            continue
        seen.add(name)
        entry = entries.get(name)
        if entry is None:
            errors.append((str(path), f"{name} can grant {', '.join(written)} on mono; list it in {allow} with a reason"))
            continue
        listed = sorted(entry.get("grants") or [])
        if listed != written:
            errors.append((allow, f"{name} lists {listed} but its policy grants {written} on mono"))
    for name, entry in entries.items():
        if name not in seen:
            warnings.append((allow, f"{name} no longer grants a write permission on mono; remove its entry"))
        if entry.get("reason"):
            if entry.get("grandfathered"):
                errors.append((allow, f"{name} has both reason and grandfathered"))
        elif not entry.get("grandfathered"):
            errors.append((allow, f"{name} needs a reason, or grandfathered and until"))
        until = entry.get("until")
        if entry.get("grandfathered") and not until:
            errors.append((allow, f"{name} is grandfathered with no until date"))
        if until:
            try:
                last = datetime.date.fromisoformat(str(until))
            except ValueError:
                errors.append((allow, f"{name} has until {until!r}, not YYYY-MM-DD"))
                continue
            if today > last:
                errors.append((allow, f"{name} expired on {last}: give it a reason or a later date, or remove the write from its policy"))
    return errors, warnings


def escape(text):
    """Escapes a workflow command's data, so a file name can't end it early."""
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main(argv):
    if len(argv) not in (3, 4):
        print(__doc__, file=sys.stderr)
        return 2
    today = datetime.date.fromisoformat(argv[3]) if len(argv) == 4 else datetime.datetime.now(datetime.timezone.utc).date()
    errors, warnings = check(argv[1], argv[2], today)
    for path, message in warnings:
        print(f"::warning file={escape(path)}::{escape(message)}")
    for path, message in errors:
        print(f"::error file={escape(path)}::{escape(message)}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
