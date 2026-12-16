#!/usr/bin/python3.12
"""Keep /dev/null a world-writable root character device (1:3), and report any repair.

Preserving metadata when copying a file onto /dev/null can revoke write access
for service users, breaking cron tasks and monitors. Use test -r to check file
readability. Never copy, move or install a file onto /dev/null.

Each run, in order:
  - correct (character device 1:3, root:root, 0666): do nothing, print nothing
  - the right device with the wrong owner or mode: chown root:root, chmod 0666
  - anything else (a regular file, another device, missing): keep a 0600 copy of a regular
    file's content under --keep-dir, then put a new device node in place atomically
Every repair is logged with the state it replaced and wakes the configured room through
the ClaudeGram jobs CLI. Pause with the --disable-file.

Usage: devnull_guard.py [--path /dev/null] [--log /var/log/devnull-guard.log]
         [--keep-dir /var/lib/devnull-guard] [--disable-file /etc/devnull-guard.disable]
         [--wake-chat CHAT_ID] [--wake-cmd 'node .../jobs/cli.js'] [--no-wake]

Run every minute from root cron. Set CLAUDEGRAM_USER_ID and CLAUDEGRAM_WAKE_CHAT
in the private host environment. An explicit --wake-chat overrides the destination.
Use --no-wake for repair and logging alone.
Tests (root; they use throwaway device nodes, never /dev/null): python3.12 tests/test_devnull_guard.py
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


def repair(path, keep_dir):
    """Return a description of what was done, or None if nothing was needed."""
    st, before = describe(path)
    if is_null_device(st):
        if st.st_uid == 0 and st.st_gid == 0 and stat.S_IMODE(st.st_mode) == 0o666:
            return None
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
    a = p.parse_args(argv)
    if os.path.exists(a.disable_file):
        return 0
    try:
        done = repair(a.path, a.keep_dir)
    except OSError as e:
        done = f'REPAIR FAILED: {e.strerror} ({describe(a.path)[1]})'
    if not done:
        return 0
    when = time.strftime('%Y-%m-%d %H:%M:%S %Z')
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
