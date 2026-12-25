#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fail when a change silently undoes work that recent commits added.

Commit e521bf5 published files taken from an older tree and so removed the changes of
47b9366; main stopped building and nothing reported why. This check looks for that shape:

  * a file goes back byte for byte to what it was before a recent commit,
  * lines a recent commit added disappear while the lines it removed come back, or
  * most of what a recent commit added to a file disappears.

It also rejects leftover merge conflict markers. An intentional revert is declared in a
commit message of the change being checked, one line per path or commit:

    Reverts-Intentionally: shizukudos/kernel64/fs.c
    Reverts-Intentionally: 47b9366
"""
import argparse
import collections
import fnmatch
import re
import subprocess
import sys

MIN_LINE = 8            # shorter stripped lines (braces, "else") say nothing about origin
MIN_LOST, MIN_RESTORED = 5, 3
MIN_DROPPED, DROPPED_SHARE = 20, 0.8
TRAILER = r"^Reverts-Intentionally:\s*(\S+)"
MARKER = re.compile(rb"^(<{7} |>{7} |\|{7} )", re.M)


def git(*args, repo=None, check=True):
    proc = subprocess.run(["git", *(["-C", repo] if repo else []), *args], capture_output=True)
    if check and proc.returncode:
        raise RuntimeError(f"git {' '.join(args)}: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout if proc.returncode == 0 else None


def blob_ids(rev, paths, repo):
    """path -> blob id at rev (missing paths are absent)."""
    out = {}
    for i in range(0, len(paths), 500):
        for rec in git("ls-tree", "-z", rev, "--", *paths[i:i + 500], repo=repo).split(b"\0"):
            if rec:
                meta, path = rec.split(b"\t", 1)
                out[path.decode("utf-8", "surrogateescape")] = meta.split()[2].decode()
    return out


def lines(blob, repo, cache={}):
    """Multiset of meaningful lines of a blob; None for binary content."""
    if blob is None:
        return collections.Counter()
    if blob not in cache:
        data = git("cat-file", "blob", blob, repo=repo)
        cache[blob] = None if b"\0" in data[:8000] else collections.Counter(
            s for s in (ln.strip() for ln in data.split(b"\n")) if len(s) >= MIN_LINE)
    return cache[blob]


def changed_paths(a, b, repo):
    out = git("diff", "--no-renames", "--name-only", "-z", a, b, repo=repo)
    return [p.decode("utf-8", "surrogateescape") for p in out.split(b"\0") if p]


def allowances(base, head, repo):
    log = git("log", "--format=%B", f"{base}..{head}", repo=repo).decode(errors="replace")
    return re.findall(TRAILER, log, re.M)


def judge(before, after, old, new, repo):
    """Why old -> new undoes the commit that turned `before` into `after`, or None.

    Arguments are blob ids (None = no file).
    """
    if new == before and old != before and old is not None:
        return "file is back to its state before this commit"
    sets = [lines(x, repo) for x in (before, after, old, new)]
    if any(s is None for s in sets):
        return None
    b, a, o, n = sets
    added = (a - b) & o                 # what the commit added and the base still has
    lost = sum((added - n).values())
    restored = sum((((b - a) - o) & n).values())
    total = sum(added.values())
    if lost >= MIN_LOST and restored >= MIN_RESTORED:
        return f"{lost} added lines removed and {restored} replaced lines restored"
    if lost >= MIN_DROPPED and lost >= DROPPED_SHARE * total:
        return f"{lost} of {total} lines added by this commit removed"
    return None


def history(rev, depth, repo):
    revs = git("rev-list", "--no-merges", f"--max-count={depth}", rev, repo=repo).decode().split()
    return [c for c in revs if git("rev-parse", "--verify", "-q", c + "^", repo=repo, check=False) is not None]


def repairs(commit, path, old, new, depth, repo):
    """True if `commit` had itself silently overwritten earlier work in `path` and old -> new
    puts some of that work back. Undoing such a commit is the fix, not a new overwrite."""
    before = blob_ids(commit + "^", [path], repo).get(path)
    after = blob_ids(commit, [path], repo).get(path)
    if new != before:
        sets = [lines(x, repo) for x in (before, after, old, new)]
        if any(s is None for s in sets):
            return False
        b, a, o, n = sets
        if sum((((b - a) - o) & n).values()) < MIN_RESTORED:
            return False
    declared = re.findall(TRAILER, git("log", "-1", "--format=%B", commit, repo=repo).decode(errors="replace"), re.M)
    if declared:                        # a deliberate revert is protected like any other work
        return False
    for earlier in history(commit + "^", depth, repo):
        if path in changed_paths(earlier + "^", earlier, repo) and judge(
                blob_ids(earlier + "^", [path], repo).get(path),
                blob_ids(earlier, [path], repo).get(path), before, after, repo):
            return True
    return False


def scan(base, head, depth=40, repo=None):
    """Findings for the change base..head against the last `depth` commits before it."""
    merge_base = git("merge-base", base, head, repo=repo).decode().strip()
    touched = changed_paths(merge_base, head, repo)
    if not touched:
        return []
    allowed = allowances(merge_base, head, repo)
    base_ids, head_ids = blob_ids(merge_base, touched, repo), blob_ids(head, touched, repo)
    findings, seen = [], set()
    for commit in history(merge_base, depth, repo):     # newest first; one finding per file
        theirs = sorted(set(changed_paths(commit + "^", commit, repo)) & set(touched) - seen)
        if not theirs or any(commit.startswith(a) for a in allowed):
            continue
        before_ids, after_ids = blob_ids(commit + "^", theirs, repo), blob_ids(commit, theirs, repo)
        for path in theirs:
            if any(fnmatch.fnmatch(path, a) for a in allowed):
                continue
            old, new = base_ids.get(path), head_ids.get(path)
            why = judge(before_ids.get(path), after_ids.get(path), old, new, repo)
            if why and not repairs(commit, path, old, new, depth, repo):
                seen.add(path)
                findings.append((path, commit, why))
    return findings


def conflict_markers(base, head, repo=None):
    merge_base = git("merge-base", base, head, repo=repo).decode().strip()
    touched = changed_paths(merge_base, head, repo)
    ids = blob_ids(head, touched, repo) if touched else {}
    bad = []
    for path, blob in ids.items():
        if git("cat-file", "-t", blob, repo=repo).strip() != b"blob":
            continue
        data = git("cat-file", "blob", blob, repo=repo)
        if b"\0" not in data[:8000] and MARKER.search(data) and not path.endswith((".patch", ".diff", ".md")):
            bad.append(path)
    return bad


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="origin/main", help="what the change will be merged into")
    ap.add_argument("--head", default="HEAD")
    ap.add_argument("--depth", type=int, default=40, help="how many earlier commits to protect")
    ap.add_argument("--repo")
    args = ap.parse_args(argv)
    markers = conflict_markers(args.base, args.head, args.repo)
    findings = scan(args.base, args.head, args.depth, args.repo)
    for path in markers:
        print(f"CONFLICT-MARKER {path}")
    for path, commit, why in findings:
        subject = git("log", "-1", "--format=%h %an: %s", commit, repo=args.repo).decode(errors="replace").strip()
        print(f"OVERWRITE {path}\n    undoes {subject}\n    {why}")
    if markers or findings:
        print(f"FAIL: {len(findings)} overwritten file(s), {len(markers)} file(s) with conflict markers.\n"
              "Merge the current main and keep both changes. If a revert is intended, add\n"
              "'Reverts-Intentionally: <path or commit>' to a commit message of this change.")
        return 1
    print("PASS: no recent work is undone and no conflict markers")
    return 0


if __name__ == "__main__":
    sys.exit(main())
