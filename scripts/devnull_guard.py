#!/usr/bin/python3.12
"""Keep /dev/null a world-writable root character device (1:3), and report any repair.

Since December 22, 2026 it also puts up a shield: /dev/null is mounted onto itself read-only.
Reading and writing the device works as before, but nobody, root included, can move a file onto
it, delete it or change its owner or mode. Those commands fail with "Device or resource busy" or
"Read-only file system". The only side effect found: "touch /dev/null" fails too.

Preserving metadata when copying a file onto /dev/null can revoke write access
for service users, breaking cron tasks and monitors. Use test -r to check file
readability. Never copy, move or install a file onto /dev/null.

Each run, in order:
  - correct (character device 1:3, root:root, 0666): do nothing, print nothing
  - the right device with the wrong owner or mode: chown root:root, chmod 0666
  - anything else (a regular file, another device, missing): keep a 0600 copy of a regular
    file's content under --keep-dir, then put a new device node in place atomically
  - then make sure the shield is up (skip with --no-shield; take it down by hand with
    umount -l /dev/null after creating the --disable-file)
Every repair is logged with the state it replaced and wakes the configured room through
the ClaudeGram jobs CLI. Putting up the shield is only logged. Pause with the --disable-file.

Usage: devnull_guard.py [--path /dev/null] [--log /var/log/devnull-guard.log]
         [--keep-dir /var/lib/devnull-guard] [--disable-file /etc/devnull-guard.disable]
         [--wake-chat CHAT_ID] [--wake-cmd 'node .../jobs/cli.js'] [--no-wake] [--no-shield]

Run every minute from root cron. Set CLAUDEGRAM_USER_ID and CLAUDEGRAM_WAKE_CHAT
in the private host environment. An explicit --wake-chat overrides the destination.
Use --no-wake for repair and logging alone.
Tests (root; they use throwaway device nodes, never /dev/null):
unshare -m --propagation private python3.12 tests/test_devnull_guard.py
"""
import argparse
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time

NODE = '/opt/node/24/bin/node'
JOBS = '/root/.claude/scripts/jobs/cli.js'


def describe(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None, 'missing'
    kind = ('character device' if stat.S_ISCHR(st.st_mode) else 'regular file' if stat.S_ISREG(st.st_mode)
            else 'symlink' if stat.S_ISLNK(st.st_mode) else 'other')
    dev = f' {os.major(st.st_rdev)}:{os.minor(st.st_rdev)}' if stat.S_ISCHR(st.st_mode) else ''
    return st, f'{kind}{dev} uid {st.st_uid} gid {st.st_gid} mode {stat.S_IMODE(st.st_mode):o}'


def is_null_device(st):
    return st is not None and stat.S_ISCHR(st.st_mode) and (os.major(st.st_rdev), os.minor(st.st_rdev)) == (1, 3)


def mounts(path):
    """The options of every mount on exactly this path, oldest first."""
    with open('/proc/self/mountinfo') as f:
        return [row[5].split(',') for row in (line.split() for line in f) if row[4] == path]


def usable(path):
    try:
        with open(path, 'r+b', buffering=0) as f:
            return f.write(b'x') == 1 and f.read(1) == b''
    except OSError:
        return False


def unshield(path):
    # Lazy: programs that hold the device open keep it.
    while mounts(path) and subprocess.run(['umount', '-l', path], capture_output=True).returncode == 0:
        pass


def shield(path):
    """Mount the device onto itself read-only. Return what was done, or None if the shield was already up."""
    up = mounts(path)
    if len(up) == 1 and 'ro' in up[0]:
        return None
    unshield(path)
    for cmd in (['mount', '--bind', path, path], ['mount', '-o', 'remount,bind,ro', path]):
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if r.returncode:
            unshield(path)
            return f'SHIELD FAILED: {" ".join(r.stderr.split())[:160]}'
    if not usable(path):
        unshield(path)
        return 'SHIELD FAILED: the device could not be written through it, so it was taken down'
    return 'shield put up (mounted onto itself read-only)'


def repair(path, keep_dir):
    """Return a description of what was done, or None if nothing was needed."""
    st, before = describe(path)
    if is_null_device(st) and st.st_uid == 0 and st.st_gid == 0 and stat.S_IMODE(st.st_mode) == 0o666:
        return None
    unshield(path)  # nothing underneath can be changed while it is up
    if is_null_device(st):
        os.chown(path, 0, 0, follow_symlinks=False)
        os.chmod(path, 0o666)
        return f'reset owner and mode (was {before})'
    kept = ''
    if st is not None and stat.S_ISREG(st.st_mode):
        os.makedirs(keep_dir, mode=0o700, exist_ok=True)
        copy = os.path.join(keep_dir, f'devnull-{time.strftime("%Y%m%d-%H%M%S")}-{os.getpid()}')
        fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as out, open(path, 'rb') as src:
            shutil.copyfileobj(src, out)
        kept = f'; its content is kept in {copy}'
    temp = f'{path}.devnull-guard.{os.getpid()}'
    old = os.umask(0)
    try:
        os.mknod(temp, stat.S_IFCHR | 0o666, os.makedev(1, 3))
    finally:
        os.umask(old)
    os.chown(temp, 0, 0)
    os.rename(temp, path)
    return f'replaced with a new device node (was {before}){kept}'


def last_line(path):
    try:
        with open(path) as f:
            return (f.read().splitlines() or [''])[-1]
    except FileNotFoundError:
        return ''


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    p.add_argument('--path', default='/dev/null')
    p.add_argument('--log', default='/var/log/devnull-guard.log')
    p.add_argument('--keep-dir', default='/var/lib/devnull-guard')
    p.add_argument('--disable-file', default='/etc/devnull-guard.disable')
    p.add_argument('--wake-chat', default=os.environ.get('CLAUDEGRAM_WAKE_CHAT', ''),
                   help='Destination room ID (defaults to CLAUDEGRAM_WAKE_CHAT). Set CLAUDEGRAM_USER_ID in cron.')
    p.add_argument('--wake-cmd', default=f'{NODE} {JOBS}')
    p.add_argument('--no-wake', action='store_true')
    p.add_argument('--no-shield', action='store_true', help='repair only, do not mount the device onto itself')
    a = p.parse_args(argv)
    if os.path.exists(a.disable_file):
        return 0
    try:
        done = repair(a.path, a.keep_dir)
    except OSError as e:
        done = f'REPAIR FAILED: {e.strerror} ({describe(a.path)[1]})'
    when = time.strftime('%Y-%m-%d %H:%M:%S %Z')
    if not a.no_shield and not (done or '').startswith('REPAIR FAILED'):
        try:
            up = shield(a.path)
        except (OSError, subprocess.SubprocessError) as e:
            up = f'SHIELD FAILED: {type(e).__name__}'
        # A shield that cannot be put up is tried every minute but reported once.
        if up and not (up.startswith('SHIELD FAILED') and last_line(a.log).endswith(up)):
            with open(a.log, 'a') as log:
                log.write(f'{when} {a.path}: {up}\n')
            if up.startswith('SHIELD FAILED'):
                done = f'{done}; {up}' if done else up
    if not done:
        return 0
    if not done.startswith('SHIELD FAILED'):
        with open(a.log, 'a') as log:
            log.write(f'{when} {a.path}: {done}\n')
    if not a.no_wake:
        for name, value in [('CLAUDEGRAM_USER_ID', os.environ.get('CLAUDEGRAM_USER_ID', '')),
                            ('CLAUDEGRAM_WAKE_CHAT', a.wake_chat)]:
            pattern = r'[1-9][0-9]*' if name == 'CLAUDEGRAM_USER_ID' else r'-[1-9][0-9]*'
            if not re.fullmatch(pattern, value):
                with open(a.log, 'a') as log:
                    log.write(f'{when} wake skipped. Set {name} in the guard cron environment.\n')
                return 1
        text = (f'devnull-guard on {os.uname().nodename}, {when}: {a.path} {done}. Other accounts may have seen '
                f'"/dev/null: Permission denied" in scripts or cron jobs. Find the command that '
                f'changed it (usually cp -a, cp -p, mv or install onto /dev/null, run as root), check the '
                f'jobs that ran meanwhile, and stop the cause where it happens. Log: {a.log}.')
        try:
            r = subprocess.run([*shlex.split(a.wake_cmd), 'brb', '5s', '--chat', a.wake_chat, '--', '-'],
                               input=text, capture_output=True, text=True, timeout=60)
            failure = '' if r.returncode == 0 else f'CLI exit {r.returncode}'
            if 'Jobs API auth missing' in r.stderr:
                failure = 'check CLAUDEGRAM_USER_ID and the local jobs API setup'
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            failure = type(exc).__name__
        if failure:
            with open(a.log, 'a') as log:
                log.write(f'{when} wake to {a.wake_chat} failed ({failure})\n')
    return 1 if done.startswith('REPAIR FAILED') else 0


if __name__ == '__main__':
    sys.exit(main())
