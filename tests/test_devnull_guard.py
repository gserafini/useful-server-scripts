#!/usr/bin/python3.12
"""devnull_guard tests. Root only. They use throwaway device nodes on a filesystem that allows
them, never the real /dev/null, in a mount space of their own.
Run: unshare -m --propagation private python3.12 tests/test_devnull_guard.py"""
import os
import shutil
import stat
import subprocess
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
        self.shield = self.args[:]  # the shield tests; all others look at the repair alone
        self.args[0:0] = ['--no-shield']

    def tearDown(self):
        while subprocess.run(['umount', '-l', self.path], capture_output=True).returncode == 0:
            pass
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


    def run_on(self, *cmd):
        return subprocess.run(cmd, capture_output=True, text=True).returncode

    def test_shield_stops_every_way_of_replacing_or_changing_the_device(self):
        self.node()
        self.assertEqual(g.main(self.shield), 0)
        self.assertIn('shield', read(self.log))
        self.assertFalse(os.path.exists(self.woke), 'putting up the shield is no alarm')
        src = os.path.join(self.dir, 'file')
        for cmd in (['mv', src, self.path], ['cp', '-a', src, self.path], ['cp', '-p', src, self.path], ['install', '-m', '600', src, self.path],
                    ['rm', '-f', self.path], ['ln', '-sf', src, self.path], ['chmod', '600', self.path], ['chown', 'nobody', self.path]):
            with self.subTest(cmd=cmd[:2]):
                with open(src, 'w') as f:
                    f.write('content')
                os.chmod(src, 0o600)
                self.assertNotEqual(self.run_on(*cmd), 0)
                self.assertNull()
                self.assertEqual(read(src), 'content', 'the file must survive the refused command')

    def test_everyone_can_still_use_the_shielded_device(self):
        open_dir = tempfile.mkdtemp(prefix='.devnull-guard-test.', dir='/home')  # /root is closed to other accounts
        self.addCleanup(os.rmdir, open_dir)
        os.chmod(open_dir, 0o711)
        path = os.path.join(open_dir, 'null')
        os.mknod(path, stat.S_IFCHR | 0o600, os.makedev(1, 3))
        self.addCleanup(os.unlink, path)
        self.addCleanup(subprocess.run, ['umount', '-l', path], capture_output=True)
        g.main([path if a == self.path else a for a in self.shield])
        with open('/proc/self/mountinfo') as f:
            self.assertTrue(any(line.split()[4] == path for line in f))
        for who in ([], ['runuser', '-u', 'nobody', '--']):
            self.assertEqual(self.run_on(*who, 'sh', '-c', f'echo x > {path} && echo y >> {path} && test -z "$(cat {path})"'), 0, who)

    def test_shield_is_put_up_once(self):
        self.node()
        for _ in range(3):
            g.main(self.shield)
        with open('/proc/self/mountinfo') as f:
            self.assertEqual(sum(line.split()[4] == self.path for line in f), 1)
        self.assertEqual(read(self.log).count('shield'), 1)

    def test_a_wrong_device_under_the_shield_is_still_repaired(self):
        self.node(mode=0o600)
        subprocess.run(['mount', '--bind', self.path, self.path], check=True)
        subprocess.run(['mount', '-o', 'remount,bind,ro', self.path], check=True)
        self.assertEqual(g.main(self.shield), 0)
        self.assertNull()
        self.assertNotEqual(self.run_on('chmod', '600', self.path), 0)

    def test_a_shield_that_cannot_be_used_is_taken_down_and_reported_once(self):
        self.node()
        with mock.patch.object(g, 'usable', return_value=False):
            g.main(self.shield)
            g.main(self.shield)
        with open('/proc/self/mountinfo') as f:
            self.assertFalse(any(line.split()[4] == self.path for line in f))
        self.assertNull()
        self.assertEqual(read(self.log).count('SHIELD FAILED'), 1)
        self.assertIn('SHIELD FAILED', read(self.woke))

    def test_no_shield_option_leaves_the_device_unmounted(self):
        self.node()
        g.main(self.args)
        self.assertEqual(self.run_on('chmod', '666', self.path), 0)


if __name__ == '__main__':
    unittest.main(verbosity=2)
