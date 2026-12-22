"""csf_deny_dedupe moves only rows the large list already holds, and puts everything back when a step fails."""
import fcntl
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'csf_deny_dedupe.py'
MS = '{} # lfd: (mod_security) mod_security (id:999059) triggered by {} (US/United States/-): 5 in the last 3600 secs - Mon Dec 21 11:59:28 2026'
IPSET = '''#!/usr/bin/env python3.12
import os, sys
d = os.environ['FAKE_SETS']; a = sys.argv[1:]
def path(n): return f'{d}/{n}'
if a[0] == 'save':
    print(f'create {a[1]} hash:ip'); [print(f'add {a[1]} {l}') for l in open(path(a[1])).read().split()]
elif a[0] == 'restore':
    if os.path.exists(path('fail')): os.unlink(path('fail')); sys.exit(1)
    for l in sys.stdin.read().splitlines():
        op, n, ip = l.split(); s = open(path(n)).read().split()
        if op == 'del': s = [x for x in s if x != ip]
        elif ip not in s: s.append(ip)
        open(path(n), 'w').write('\\n'.join(s) + '\\n')
    if os.path.exists(path('lose')): open(path('high_volume_bans'), 'w').close()
else: sys.exit(2)
'''


class DedupeTest(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(prefix='dedupe-', dir=SCRIPT.parent.parent / 'tests'); self.d = Path(self.t.name); (self.d / 'sets').mkdir()
        (self.d / 'ipset').write_text(IPSET); (self.d / 'ipset').chmod(0o755)
        self.rows = ['# CSF header', '',
                     MS.format('198.51.100.1', '198.51.100.1'),                     # goes
                     MS.format('198.51.100.1', '198.51.100.1').replace('21 11', '20 11'),  # its older twin goes too
                     MS.format('198.51.100.2', '198.51.100.2'),                     # not live in the large list
                     MS.format('198.51.100.3', '198.51.100.3'),                     # live, no record
                     MS.format('198.51.100.4', '198.51.100.4') + ' do not delete',  # pinned
                     '198.51.100.5 # lfd: (sshd) Failed SSH login from 198.51.100.5',  # another reason
                     MS.format('198.51.100.6', '198.51.100.6'),                     # also has an sshd row: keep both
                     '198.51.100.6 # lfd: (sshd) Failed SSH login from 198.51.100.6',
                     '198.51.100.0/24 # manual range', MS.format('2001:db8::1', '2001:db8::1'),
                     MS.format('198.51.100.7', '198.51.100.7'),                     # on the watch list
                     MS.format('198.51.100.8', '198.51.100.8'),                     # recorded twice
                     MS.format('198.51.100.9', '198.51.100.9')]                     # goes
        self.write('csf.deny', '\n'.join(self.rows) + '\n')
        self.write('csf.tempip', '198.51.100.1|1|1|x\n198.51.100.2|1|1|x\n')
        self.write('watch', '198.51.100.7\n')
        live = [f'198.51.100.{n}' for n in (1, 3, 4, 5, 6, 7, 8, 9)]
        self.write('sets/high_volume_bans', '\n'.join(live) + '\n'); self.write('sets/chain_DENY', '\n'.join(f'198.51.100.{n}' for n in range(1, 10)) + '\n')
        self.write('tracker', '\n'.join(f'{ip} # [2026] x' for ip in live if not ip.endswith('.3')) + '\n198.51.100.8 # again\n')
        self.before = self.read('csf.deny')
    def tearDown(self): self.t.cleanup()
    def write(self, n, s): (self.d / n).write_text(s)
    def read(self, n): return (self.d / n).read_text()
    def run_(self, *a):
        env = dict(os.environ, FAKE_SETS=str(self.d / 'sets'))
        return subprocess.run([sys.executable, '-B', str(SCRIPT), '--root', str(self.d), '--ipset', str(self.d / 'ipset'), *a], capture_output=True, text=True, env=env, timeout=30)
    def test_dry_run_changes_nothing(self):
        r = self.run_(); self.assertEqual(r.returncode, 0, r.stderr); self.assertIn('2 addresses in 3 rows', r.stdout)
        self.assertEqual(self.read('csf.deny'), self.before); self.assertFalse((self.d / 'backups').exists())
    def test_moves_only_what_the_large_list_holds(self):
        inode = (self.d / 'csf.deny').stat().st_ino; r = self.run_('--apply'); self.assertEqual(r.returncode, 0, r.stderr)
        gone = [2, 3, 14]; self.assertEqual(self.read('csf.deny').splitlines(), [x for i, x in enumerate(self.rows) if i not in gone])
        self.assertEqual((self.d / 'csf.deny').stat().st_ino, inode); self.assertEqual(self.read('csf.tempip'), '198.51.100.2|1|1|x\n')
        self.assertEqual(self.read('sets/chain_DENY').split(), [f'198.51.100.{n}' for n in range(2, 9)]); self.assertIn('198.51.100.1\n', self.read('sets/high_volume_bans'))
        self.assertIn('0 addresses', self.run_().stdout)
    def test_limit(self):
        self.run_('--apply', '--limit', '1'); self.assertNotIn('198.51.100.1 ', self.read('csf.deny')); self.assertIn('198.51.100.9 ', self.read('csf.deny'))
    def test_failure_restores_everything(self):
        for trouble in ('fail', 'lose'):
            with self.subTest(trouble):
                self.setUp(); self.write('sets/' + trouble, ''); chain = set(self.read('sets/chain_DENY').split()); r = self.run_('--apply')
                self.assertEqual(r.returncode, 1); self.assertIn('put back', r.stderr); self.assertEqual(self.read('csf.deny'), self.before)
                self.assertEqual(self.read('csf.tempip').count('\n'), 2); self.assertEqual(set(self.read('sets/chain_DENY').split()), chain)
    def test_undo_brings_rows_back_beside_newer_ones(self):
        self.run_('--apply'); new = MS.format('203.0.113.5', '203.0.113.5')
        with (self.d / 'csf.deny').open('a') as f: f.write(new + '\n')
        folder = next((self.d / 'backups').iterdir()); r = self.run_('--undo', str(folder)); self.assertEqual(r.returncode, 0, r.stderr)
        self.assertCountEqual(self.read('csf.deny').splitlines(), self.rows + [new]); self.assertIn('198.51.100.1', self.read('sets/chain_DENY').split())
        self.run_('--undo', str(folder)); self.assertCountEqual(self.read('csf.deny').splitlines(), self.rows + [new])
    def test_waits_for_nobody_else(self):
        with (self.d / 'csf.deny').open('r+') as f:
            fcntl.flock(f, fcntl.LOCK_EX); r = self.run_('--apply', '--wait', '1')
        self.assertEqual(r.returncode, 1); self.assertIn('busy', r.stderr); self.assertEqual(self.read('csf.deny'), self.before)
    def test_empty_large_list_stops_the_run(self):
        self.write('sets/high_volume_bans', ''); r = self.run_('--apply'); self.assertEqual(r.returncode, 1); self.assertEqual(self.read('csf.deny'), self.before)


if __name__ == '__main__':
    unittest.main()
