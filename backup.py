#!/usr/bin/env python3
"""Build a scrubbed copy of some folders in a git "mirror", commit it, and push only when it is clean.

Steps of a normal run:
  1. walk the sources from the config; leave out secret files, skipped paths, dependency folders,
     data and media files, big files and files that list many email addresses;
  2. redact secrets in every text file (see scrub.py);
  3. check every scrubbed file again; if anything secret-like is left, stop before writing anything;
  4. write the mirror, delete files that are gone from the sources, commit;
  5. scan the whole mirror once more, and push only when that scan is clean.

The original files are never changed. Secret values are never printed, only file and pattern names.

Usage:
  python3 backup.py --config config.json --dry-run    report what would be copied, left out, redacted
  python3 backup.py --config config.json --no-push    update the mirror and commit locally
  python3 backup.py --config config.json              update, commit, scan, push
  python3 backup.py --config config.json --scan       scan the mirror only (exit 3 on leftovers)
  python3 backup.py --config config.json --push-only  scan the mirror, then push if clean
"""
import argparse
import collections
import datetime
import json
import os
import pathlib
import re
import subprocess
import sys

import scrub

DEFAULTS = {
    'branch': 'main',
    'skip_dir_names': ['.git', 'node_modules', '__pycache__', '.venv', 'venv', '.cache', '.next'],
    'skip_paths': [],
    'skip_extensions': ['.csv', '.tsv', '.xlsx', '.xls', '.sqlite', '.db', '.zip', '.gz', '.mp4', '.mov', '.mp3'],
    'max_file_bytes': 10_000_000,
    'max_emails_per_file': 10,
    'allowed_email_domains': ['example.com'],
}
EMAIL = re.compile(r'(?<![\w.%+-])[\w.%+-]{1,64}+@((?:[A-Za-z0-9-]{1,63}+\.){1,8}+[A-Za-z]{2,24}+)(?![A-Za-z0-9-])')


def load_config(path):
    cfg = dict(DEFAULTS, **json.loads(pathlib.Path(path).expanduser().read_text()))
    cfg['mirror'] = pathlib.Path(cfg['mirror']).expanduser()
    cfg['sources'] = [(pathlib.Path(s['path']).expanduser(), s['as'].strip('/')) for s in cfg['sources']]
    cfg['skip_extensions'] = {e.lower() for e in cfg['skip_extensions']}
    return cfg


def under(rel, prefixes):
    return any(rel == p or rel.startswith(p.rstrip('/') + '/') for p in prefixes)


def walk_sources(cfg):
    """(source file, path inside the mirror) for every file below the sources, minus skipped folders."""
    for root, dest in cfg['sources']:
        if root.is_file():
            yield root, dest
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            rel_dir = pathlib.PurePosixPath(dest) / pathlib.Path(dirpath).relative_to(root).as_posix()
            dirnames[:] = [d for d in dirnames if d not in cfg['skip_dir_names']
                           and not under((rel_dir / d).as_posix(), cfg['skip_paths'])]
            for name in filenames:
                rel = (rel_dir / name).as_posix()
                if not under(rel, cfg['skip_paths']):
                    yield pathlib.Path(dirpath) / name, rel


def read_text(path):
    """The file's text, or None when it is binary."""
    data = path.read_bytes()
    if b'\0' in data[:8192]:
        return None
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        return None


def outside_emails(text, allowed):
    return {m.group(0).lower() for m in EMAIL.finditer(text)
            if not any(m.group(1).lower() == d or m.group(1).lower().endswith('.' + d) for d in allowed)}


def plan(cfg):
    """Decide what goes into the mirror. Returns a dict; nothing is written."""
    files, texts, skipped = {}, {}, collections.Counter()
    known, found = set(), collections.defaultdict(set)   # found: file -> secret names (never values)
    for src, rel in walk_sources(cfg):
        if src.name == '.DS_Store':
            continue
        if src.is_symlink() or not src.is_file():
            skipped['symlink or special file'] += 1
        elif scrub.SECRET_FILE.search(src.name):
            for name, value in scrub.harvest_secret_file(read_text(src) or ''):
                known.add(value)
                found[rel].add(name)
            skipped['secret file'] += 1
        elif src.suffix.lower() in cfg['skip_extensions']:
            skipped['data or media file'] += 1
        elif src.stat().st_size > cfg['max_file_bytes']:
            skipped['too big'] += 1
        else:
            text = read_text(src)
            if text is not None:
                if len(outside_emails(text, cfg['allowed_email_domains'])) >= cfg['max_emails_per_file']:
                    skipped['lists many email addresses'] += 1
                    continue
                for name, _ in scrub.assigned_secrets(text):
                    found[rel].add(name)
                texts[rel] = text
            files[rel] = src
    return {'files': files, 'texts': texts, 'skipped': skipped, 'known': known, 'found': found}


def binary_leftovers(data, known):
    text = data.decode('latin-1')
    hits = [name for name, (rx, _) in scrub.PATTERNS.items() if rx.search(text)]
    if known and known.search(text):
        hits.append('a known secret value')
    return hits


def report(p):
    print(f"{len(p['files'])} files to copy; {len(p['known'])} known secret values to redact")
    for reason, n in sorted(p['skipped'].items()):
        print(f'  left out {n:5}  {reason}')
    if p['found']:
        print('Secrets found (file: names, never values):')
        for rel in sorted(p['found']):
            print(f"  {rel}: {', '.join(sorted(p['found'][rel]))}")


def git(mirror, *args, check=True):
    return subprocess.run(['git', *args], cwd=mirror, capture_output=True, text=True, check=check)


def build_and_commit(cfg):
    """Steps 1 to 4. Returns 0, or 1 when a scrubbed file still holds something secret-like."""
    p = plan(cfg)
    known = scrub.values_pattern(p['known'])
    out, problems = {}, []
    for rel, src in p['files'].items():
        if rel in p['texts']:
            clean = scrub.scrub(p['texts'][rel], known)
            hits, data = scrub.leftovers(clean, known), clean.encode('utf-8')
        else:
            data = src.read_bytes()
            hits = binary_leftovers(data, known)
        if hits:
            problems.append((rel, hits))
        out[rel] = data
    if problems:
        print('STOPPED, nothing written or committed. Secret-like content is still in:')
        for rel, hits in problems:
            print(f"  {rel}: {', '.join(hits)}")
        return 1

    mirror = cfg['mirror']
    mirror.mkdir(parents=True, exist_ok=True)
    if not (mirror / '.git').exists():
        git(mirror, 'init', '-q', '-b', cfg['branch'])
    for rel, data in out.items():
        dst = mirror / rel
        if not dst.exists() or dst.read_bytes() != data:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
    for path in mirror_files(mirror):
        if path.relative_to(mirror).as_posix() not in out:
            path.unlink()

    git(mirror, 'add', '-A')
    status = git(mirror, 'status', '--porcelain').stdout.splitlines()
    if not status:
        print('No changes since the last backup.')
        return 0
    n = collections.Counter(line[0] for line in status)
    msg = f'Backup {datetime.datetime.now():%Y-%m-%d %H:%M}: {n["A"]} added, {n["M"]} changed, {n["D"]} removed'
    git(mirror, 'commit', '-q', '-m', msg)
    print(f"{msg} ({len(out)} files, {len(p['found'])} with secrets redacted)")
    return 0


def mirror_files(mirror):
    for dirpath, dirnames, filenames in os.walk(mirror):
        dirnames[:] = [d for d in dirnames if d != '.git']
        for name in filenames:
            yield pathlib.Path(dirpath) / name


def scan_mirror(cfg):
    """Step 5: read every file in the mirror again. Returns [(file, kinds of secret)]."""
    known = scrub.values_pattern(plan(cfg)['known'])
    hits = []
    for path in mirror_files(cfg['mirror']):
        data = path.read_bytes()
        try:
            found = scrub.leftovers(data.decode('utf-8'), known)
        except UnicodeDecodeError:
            found = binary_leftovers(data, known)
        if found:
            hits.append((path.relative_to(cfg['mirror']).as_posix(), found))
    return hits


def push_if_clean(cfg):
    """Returns 0 when pushed (or no remote), 3 when the scan found leftovers, 4 when the push failed."""
    hits = scan_mirror(cfg)
    if hits:
        print('Secret-like content in the mirror. NOT pushed:')
        for rel, found in hits:
            print(f"  {rel}: {', '.join(found)}")
        return 3
    print('Scan clean.')
    mirror = cfg['mirror']
    if not git(mirror, 'remote').stdout.strip():
        print('No remote: committed locally only.')
        return 0
    r = git(mirror, 'push', '-q', '-u', 'origin', cfg['branch'], check=False)
    print('Pushed.' if r.returncode == 0 else 'Push failed: ' + r.stderr.strip()[:300])
    return 0 if r.returncode == 0 else 4


def main(argv=None):
    ap = argparse.ArgumentParser(description='Scrubbed git backup of some folders.')
    ap.add_argument('--config', required=True, help='path to the JSON config (see config.example.json)')
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument('--dry-run', action='store_true', help='report only, write nothing')
    mode.add_argument('--no-push', action='store_true', help='commit locally, do not push')
    mode.add_argument('--scan', action='store_true', help='scan the mirror only')
    mode.add_argument('--push-only', action='store_true', help='scan the mirror, then push if clean')
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    if args.dry_run:
        report(plan(cfg))
        return 0
    if args.scan:
        hits = scan_mirror(cfg)
        for rel, found in hits:
            print(f"  {rel}: {', '.join(found)}")
        print('Scan clean.' if not hits else f'{len(hits)} file(s) with secret-like content.')
        return 3 if hits else 0
    if args.push_only:
        return push_if_clean(cfg)
    code = build_and_commit(cfg)
    if code or args.no_push:
        return code
    return push_if_clean(cfg)


if __name__ == '__main__':
    sys.exit(main())
