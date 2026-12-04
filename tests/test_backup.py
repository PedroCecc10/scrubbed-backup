"""End-to-end tests: plant fake secrets in a throwaway folder tree, run the backup into a throwaway
git mirror with a local bare repository as its remote, and check what arrives.

Everything happens in a temporary directory. Token-shaped strings are built at runtime.
"""
import contextlib
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import backup
import scrub

REPO = pathlib.Path(__file__).resolve().parent.parent


def fake(prefix, n=32, alphabet='a1B2c3D4e5F6g7H8'):
    return prefix + (alphabet * (n // len(alphabet) + 1))[:n]


STRIPE = fake('sk_' + 'live_', 24)
GITHUB = fake('gh' + 'p_', 36)
SLACK = fake('xo' + 'xb-', 24)
ASSIGNED = fake('', 24, 'Zy9Xw8Vu7Ts6Rq5P')
ENV_VALUE = fake('', 20, 'm4N5o6P7q8R9s0T1')
PLANTED = [STRIPE, GITHUB, SLACK, ASSIGNED, ENV_VALUE]


class BackupTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        empty = self.root / 'empty-gitconfig'
        empty.write_text('')
        env = mock.patch.dict(os.environ, {   # isolate git from the user's own config and hooks
            'GIT_CONFIG_GLOBAL': str(empty), 'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_AUTHOR_NAME': 'Sam Whitlock', 'GIT_AUTHOR_EMAIL': 'sam@example.com',
            'GIT_COMMITTER_NAME': 'Sam Whitlock', 'GIT_COMMITTER_EMAIL': 'sam@example.com'})
        env.start()
        self.addCleanup(env.stop)

        src = self.root / 'work'
        self.write(src / 'notes.md', f'# Notes\nStripe key for the demo: {STRIPE}\nCI token {GITHUB}\n')
        self.write(src / 'app' / 'settings.py', f'DEBUG = True\nAPI_TOKEN = "{ASSIGNED}"\nNAME = "demo"\n')
        self.write(src / 'app' / 'notify.sh', f'curl -H "Authorization: Bearer {SLACK}" https://chat.example.com\n')
        self.write(src / '.env', f'DB_PASSWORD={ENV_VALUE}\n')
        self.write(src / 'runbook.txt', f'If the db login fails, the password is {ENV_VALUE}.\n')
        self.write(src / '.env.example', 'DB_PASSWORD=change-me\n')
        self.write(src / 'exports' / 'customers.txt', 'Mira Okafor, Jonas Lindqvist\n')
        self.write(src / 'node_modules' / 'lib' / 'index.js', 'module.exports = {}\n')
        self.write(src / 'report.csv', 'a,b\n1,2\n')
        people = [f'contact{i}' for i in range(11)]
        self.write(src / 'contacts.md', '\n'.join(f'{p}@mail.test' for p in people))
        self.write(src / 'team.md', 'Ask mira@example.com or jonas@example.com.\n')
        self.write(src / 'logo.bin', b'\x00\x01\x02binary')

        self.remote = self.root / 'remote.git'
        subprocess.run(['git', 'init', '-q', '--bare', '-b', 'main', str(self.remote)], check=True)
        self.mirror = self.root / 'mirror'
        self.config = self.root / 'config.json'
        self.config.write_text(json.dumps({
            'sources': [{'path': str(src), 'as': 'work'}],
            'mirror': str(self.mirror),
            'skip_paths': ['work/exports'],
        }))

    @staticmethod
    def write(path, content):
        path.parent.mkdir(parents=True, exist_ok=True)
        (path.write_bytes if isinstance(content, bytes) else path.write_text)(content)

    def run_backup(self, *flags):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = backup.main(['--config', str(self.config), *flags])
        return code, out.getvalue()

    def add_remote(self):
        subprocess.run(['git', 'remote', 'add', 'origin', str(self.remote)], cwd=self.mirror, check=True)

    def remote_head(self):
        r = subprocess.run(['git', 'rev-parse', '--verify', '-q', 'refs/heads/main'],
                           cwd=self.remote, capture_output=True, text=True)
        return r.stdout.strip() or None

    def mirror_text(self):
        return '\n'.join(p.read_bytes().decode('latin-1') for p in backup.mirror_files(self.mirror))


class CleanRun(BackupTestCase):
    def test_secrets_are_redacted_and_skipped_files_left_out(self):
        code, out = self.run_backup('--no-push')
        self.assertEqual(code, 0, out)
        files = {p.relative_to(self.mirror).as_posix() for p in backup.mirror_files(self.mirror)}
        self.assertEqual(files, {'work/notes.md', 'work/app/settings.py', 'work/app/notify.sh', 'work/runbook.txt',
                                 'work/.env.example', 'work/team.md', 'work/logo.bin'})
        everything = self.mirror_text()
        for value in PLANTED:
            self.assertNotIn(value, everything)
        self.assertIn('API_TOKEN = "<redacted>"', (self.mirror / 'work/app/settings.py').read_text())
        self.assertIn('the password is <redacted>.', (self.mirror / 'work/runbook.txt').read_text())
        self.assertIn('Bearer <redacted>', (self.mirror / 'work/app/notify.sh').read_text())
        self.assertNotIn(ENV_VALUE, out)            # values are never printed
        log = subprocess.run(['git', 'log', '--oneline'], cwd=self.mirror, capture_output=True, text=True).stdout
        self.assertEqual(len(log.splitlines()), 1)

    def test_originals_are_not_touched(self):
        before = (self.root / 'work/notes.md').read_text()
        self.run_backup('--no-push')
        self.assertEqual((self.root / 'work/notes.md').read_text(), before)

    def test_clean_run_pushes_and_second_run_has_no_changes(self):
        self.run_backup('--no-push')
        self.add_remote()
        code, out = self.run_backup()
        self.assertEqual(code, 0, out)
        self.assertIn('No changes', out)
        self.assertIn('Pushed.', out)
        self.assertIsNotNone(self.remote_head())

    def test_deleted_source_file_is_removed_from_mirror(self):
        self.run_backup('--no-push')
        (self.root / 'work/team.md').unlink()
        self.run_backup('--no-push')
        self.assertFalse((self.mirror / 'work/team.md').exists())

    def test_dry_run_writes_nothing(self):
        code, out = self.run_backup('--dry-run')
        self.assertEqual(code, 0)
        self.assertFalse(self.mirror.exists())
        self.assertIn('secret file', out)
        self.assertIn('work/app/settings.py: API_TOKEN', out)
        for value in PLANTED:
            self.assertNotIn(value, out)


class LeftoversBlock(BackupTestCase):
    def test_leftover_after_scrub_stops_before_commit_and_push(self):
        self.run_backup('--no-push')
        self.add_remote()
        self.write(self.root / 'work/new.md', 'new file\n')
        with mock.patch.object(scrub, 'scrub', side_effect=lambda text, known=None: text):  # a scrubber that misses
            code, out = self.run_backup()
        self.assertEqual(code, 1)
        self.assertIn('STOPPED', out)
        self.assertFalse((self.mirror / 'work/new.md').exists())
        self.assertIsNone(self.remote_head())

    def test_leftover_in_mirror_blocks_the_push(self):
        self.run_backup('--no-push')
        self.add_remote()
        # Something gets into the mirror by another route, e.g. a hand edit.
        self.write(self.mirror / 'work/pasted.md', f'temporary: {GITHUB}\n')
        code, out = self.run_backup('--push-only')
        self.assertEqual(code, 3)
        self.assertIn('work/pasted.md: GitHub token', out)
        self.assertNotIn(GITHUB, out)
        self.assertIsNone(self.remote_head())

    def test_known_value_in_mirror_is_found_by_scan(self):
        self.run_backup('--no-push')
        self.write(self.mirror / 'work/copy.txt', f'{ENV_VALUE}\n')
        code, out = self.run_backup('--scan')
        self.assertEqual(code, 3)
        self.assertIn('a known secret value', out)


class DailyRunner(BackupTestCase):
    def run_daily(self):
        env = dict(os.environ, BACKUP_CONFIG=str(self.config), PYTHON=sys.executable, PYTHONDONTWRITEBYTECODE='1')
        return subprocess.run([str(REPO / 'run_daily.sh')], env=env, capture_output=True, text=True)

    def test_runner_commits_scans_and_pushes(self):
        self.run_backup('--no-push')
        self.add_remote()
        self.write(self.root / 'work/today.md', f'deploy key {STRIPE}\n')
        r = self.run_daily()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('Scan clean.', r.stdout)
        self.assertIn('Pushed.', r.stdout)
        shown = subprocess.run(['git', 'show', 'main:work/today.md'], cwd=self.remote,
                               capture_output=True, text=True).stdout
        self.assertEqual(shown, 'deploy key <redacted>\n')

    def test_runner_rebuild_drops_stray_mirror_files(self):
        self.run_backup('--no-push')
        self.add_remote()
        self.write(self.mirror / 'work/pasted.md', f'{SLACK}\n')
        r = self.run_daily()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse((self.mirror / 'work/pasted.md').exists())
        files = subprocess.run(['git', 'ls-tree', '-r', '--name-only', 'main'], cwd=self.remote,
                               capture_output=True, text=True).stdout.split()
        self.assertNotIn('work/pasted.md', files)

    def test_runner_stops_on_a_secret_it_cannot_scrub(self):
        self.run_backup('--no-push')
        self.add_remote()
        # Binary files are copied as they are, not scrubbed, so a token inside one must stop the run.
        self.write(self.root / 'work/cache.bin', b'\x00\x00' + SLACK.encode() + b'\x00')
        r = self.run_daily()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn('work/cache.bin: Slack token', r.stdout)
        self.assertNotIn(SLACK, r.stdout)
        self.assertIsNone(self.remote_head())


if __name__ == '__main__':
    unittest.main()
