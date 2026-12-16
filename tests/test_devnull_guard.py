#!/usr/bin/python3.12
"""devnull_guard tests. Root only. They use throwaway device nodes on a filesystem that allows
them, never the real /dev/null.  Run: python3.12 tests/test_devnull_guard.py"""
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scripts'))
import devnull_guard as g  # noqa: E402


def read(path):
    with open(path) as f:
        return f.read()


class Guard(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {'CLAUDEGRAM_USER_ID': '123', 'CLAUDEGRAM_WAKE_CHAT': '-42'})
        env.start()
        self.addCleanup(env.stop)
        self.dir = tempfile.mkdtemp(dir='/root/.cache')
        self.path = os.path.join(self.dir, 'null')
        self.log = os.path.join(self.dir, 'guard.log')
        self.keep = os.path.join(self.dir, 'kept')
        self.woke = os.path.join(self.dir, 'woke')
        fake = os.path.join(self.dir, 'fake-jobs.sh')
        with open(fake, 'w') as f:
            f.write(f'#!/bin/bash\necho "$*" > {self.woke}.args\ncat > {self.woke}\n')
        os.chmod(fake, 0o700)
        self.args = ['--path', self.path, '--log', self.log, '--keep-dir', self.keep,
                     '--disable-file', os.path.join(self.dir, 'off'), '--wake-cmd', fake, '--wake-chat', '-1']

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir)

    def node(self, mode=0o666, uid=0, gid=0, dev=(1, 3)):
        old = os.umask(0)
        os.mknod(self.path, stat.S_IFCHR | mode, os.makedev(*dev))
        os.umask(old)
        os.chown(self.path, uid, gid)

    def assertNull(self):
        st = os.lstat(self.path)
        self.assertTrue(stat.S_ISCHR(st.st_mode))
        self.assertEqual((os.major(st.st_rdev), os.minor(st.st_rdev)), (1, 3))
        self.assertEqual((st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)), (0, 0, 0o666))

    def test_correct_device_is_left_alone_silently(self):
        self.node()
        before = os.lstat(self.path).st_ctime_ns
        self.assertEqual(g.main(self.args), 0)
        self.assertEqual(os.lstat(self.path).st_ctime_ns, before)
        self.assertFalse(os.path.exists(self.log))
        self.assertFalse(os.path.exists(self.woke))

    def test_cp_a_damage_is_reset_logged_and_reported(self):
        self.node(mode=0o644, uid=1001, gid=1003)  # what cp -a onto /dev/null left behind
        self.assertEqual(g.main(self.args), 0)
        self.assertNull()
        self.assertIn('reset owner and mode (was character device 1:3 uid 1001 gid 1003 mode 644)', read(self.log))
        self.assertIn('Permission denied', read(self.woke))
        self.assertIn('brb 5s --chat -1 -- -', read(self.woke + '.args'))
        self.assertEqual(g.main(self.args), 0)  # second run: nothing more to do
        self.assertEqual(read(self.log).count('\n'), 1)

    def test_private_destination_and_actor_are_used_by_cron(self):
        self.node(mode=0o644)
        self.assertEqual(g.main(self.args[:-2]), 0)
        self.assertNull()
        self.assertIn('brb 5s --chat -42 -- -', read(self.woke + '.args'))

    def test_bad_alert_settings_cannot_skip_repair_or_contact_a_default_room(self):
        for name, value in [('CLAUDEGRAM_USER_ID', ''), ('CLAUDEGRAM_WAKE_CHAT', 'bad')]:
            with self.subTest(name=name), mock.patch.dict(os.environ, {name: value}):
                if not os.path.exists(self.path):
                    self.node()
                os.chmod(self.path, 0o644)
                self.assertEqual(g.main(self.args[:-2]), 1)
                self.assertNull()
                self.assertFalse(os.path.exists(self.woke))
                self.assertIn(name, read(self.log))

    def test_mv_damage_keeps_the_content_and_restores_the_device(self):
        with open(self.path, 'w') as f:
            f.write('moved file content')
        self.assertEqual(g.main(self.args), 0)
        self.assertNull()
        kept = [os.path.join(self.keep, n) for n in os.listdir(self.keep)]
        self.assertEqual(len(kept), 1)
        self.assertEqual(read(kept[0]), 'moved file content')
        self.assertEqual(stat.S_IMODE(os.stat(kept[0]).st_mode), 0o600)
        self.assertIn('replaced with a new device node (was regular file', read(self.log))

    def test_wrong_device_or_missing_node_is_replaced(self):
        self.node(dev=(1, 5))
        g.main(self.args)
        self.assertNull()
        os.unlink(self.path)
        g.main(self.args)
        self.assertNull()
        self.assertIn('(was missing)', read(self.log))

    def test_disable_file_pauses_the_guard(self):
        self.node(mode=0o600)
        open(os.path.join(self.dir, 'off'), 'w').close()
        g.main(self.args)
        self.assertEqual(stat.S_IMODE(os.lstat(self.path).st_mode), 0o600)

    def test_a_failed_wake_is_logged_not_fatal(self):
        self.node(mode=0o600)
        args = self.args[:]
        args[args.index('--wake-cmd') + 1] = '/bin/false'
        self.assertEqual(g.main(args), 0)
        self.assertNull()
        self.assertIn('wake to -1 failed', read(self.log))


if __name__ == '__main__':
    unittest.main(verbosity=2)
