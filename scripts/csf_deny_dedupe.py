#!/usr/bin/env python3.12
"""Take bans out of CSF's small list when the large list already holds them (dc3-1).

When LFD bans an address for firewall denials it writes a row to /etc/csf/csf.deny, which has a fixed limit. The same
address is also put in the high_volume_bans set, which has five times the room and a record that survives a reboot. The
row in the small list then only takes up space, and a full list drops its oldest bans.

  csf_deny_dedupe.py                 say what would move (changes nothing)
  csf_deny_dedupe.py --apply         move it
  csf_deny_dedupe.py --apply --limit 500   only the first 500 addresses
  csf_deny_dedupe.py --undo DIR      put the rows of one run back

An address moves only if all of its rows are LFD "(mod_security)" bans, none says "do not delete", it is live in the large
set, and it has exactly one record there. Addresses on the capacity watch list stay. The large set drops a visitor before any
web rule, so the ban never lapses. The large set and its record are only read, never written.

Each run keeps the old files and the removed rows in the backup folder for 30 days. If a step or the final check fails,
the old files and set members are put back. It takes the same locks as CSF, so a new ban waits a moment and is not lost.
"""
import argparse
import collections
import datetime
import fcntl
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

ROW = re.compile(r'^(\d{1,3}(?:\.\d{1,3}){3}) # lfd: \(mod_security\) ')
LARGE, SMALL = 'high_volume_bans', 'chain_DENY'
KEEP_DAYS = 30


class Stop(Exception):
    pass


def members(ipset, name):
    r = subprocess.run([ipset, 'save', name], capture_output=True, text=True, timeout=60)
    if r.returncode:
        raise Stop(f'cannot read the set {name}: {r.stderr.strip()[-160:]}')
    return {f[2] for f in map(str.split, r.stdout.splitlines()) if len(f) > 2 and f[0] == 'add'}


def change(ipset, op, addresses):
    lines = ''.join(f'{op} {SMALL} {a}\n' for a in addresses)
    r = subprocess.run([ipset, 'restore', '-exist'], input=lines, capture_output=True, text=True, timeout=300)
    if r.returncode:
        raise Stop(f'the set {SMALL} did not take the change: {r.stderr.strip()[-160:]}')


def choose(rows, live, records, watch, limit):
    """The addresses to move, oldest first."""
    ok, seen = {}, []
    for row in rows:
        first = row.split(None, 1)[0] if row.strip() else ''
        if not first or first.startswith('#'):
            continue
        address = first.split('/32')[0]
        m = ROW.match(row)
        good = bool(m) and 'do not delete' not in row.lower() and address in live and records[address] == 1 and address not in watch
        if address not in ok:
            seen.append(address)
        ok[address] = ok.get(address, True) and good
    return [a for a in seen if ok[a]][:limit or None]


def first(row):
    return row.split(None, 1)[0] if row.strip() else ''


def lock(handle, wait):
    end = time.monotonic() + wait
    while True:
        try:
            return fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() > end:
                raise Stop(f'{handle.name} is busy. Nothing was changed. Try again in a minute.')
            time.sleep(0.2)


def rewrite(handle, text):
    # In place: CSF and LFD keep locks on this very file.
    handle.seek(0); handle.write(text); handle.truncate(); handle.flush(); os.fsync(handle.fileno())


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--apply', action='store_true'); p.add_argument('--limit', type=int, default=0); p.add_argument('--undo', type=Path, metavar='DIR')
    p.add_argument('--wait', type=float, default=30, help='seconds to wait for each lock')
    p.add_argument('--root', type=Path, help=argparse.SUPPRESS); p.add_argument('--ipset', default='/usr/sbin/ipset', help=argparse.SUPPRESS)
    o = p.parse_args(argv)
    os.umask(0o077)
    at = (lambda real, name: o.root / name) if o.root else (lambda real, name: Path(real))
    deny, tempip = at('/etc/csf/csf.deny', 'csf.deny'), at('/var/lib/csf/csf.tempip', 'csf.tempip')
    tracker, watchfile = at('/etc/csf/ipset_tracking_high_volume_bans.log', 'tracker'), at('/var/lib/firewall-capacity/reviewed-v4', 'watch')
    backups, gate = at('/root/backups/csf-deny-dedupe', 'backups'), at('/var/lock/csf-cidr-promotion.lock', 'gate')
    with gate.open('a') as g, deny.open('r+') as d, tempip.open('r+') as t:
        if o.apply or o.undo:
            for handle in (g, d, t):
                lock(handle, o.wait)
        old, history = d.read(), t.read()
        rows = old.splitlines(keepends=True)
        if o.undo:
            back = (o.undo / 'removed.txt').read_text().splitlines(keepends=True)
            missing = list((collections.Counter(back) - collections.Counter(rows)).elements())
            rewrite(d, old + ('' if old.endswith('\n') or not old else '\n') + ''.join(missing))
            change(o.ipset, 'add', dict.fromkeys(first(r) for r in back))
            print(f'Put back {len(missing)} rows from {o.undo}.')
            return 0
        live = members(o.ipset, LARGE)
        records = collections.Counter(first(r) for r in tracker.read_text(errors='replace').splitlines())
        if not live or not records:
            raise Stop('the large list or its record is empty. Nothing was changed.')
        watch = set(watchfile.read_text().split()) if watchfile.exists() else set()
        move = choose(rows, live, records, watch, o.limit)
        chosen = set(move)
        removed = [r for r in rows if first(r) in chosen]
        used = sum(bool(first(r)) and not first(r).startswith(('#', 'Include')) for r in rows)
        print(f'{"Moving" if o.apply else "Would move"} {len(move)} addresses in {len(removed)} rows. The small list goes from {used} to {used - len(removed)} rows.')
        if not o.apply or not move:
            return 0
        folder = backups / datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
        folder.mkdir(parents=True, mode=0o700)
        (folder / 'csf.deny').write_text(old); (folder / 'csf.tempip').write_text(history); (folder / 'removed.txt').write_text(''.join(removed))
        in_small = members(o.ipset, SMALL) & chosen
        try:
            rewrite(d, ''.join(r for r in rows if first(r) not in chosen))
            rewrite(t, ''.join(l for l in history.splitlines(keepends=True) if l.split('|', 1)[0] not in chosen))
            change(o.ipset, 'del', move)
            lost, left = chosen - members(o.ipset, LARGE), chosen & members(o.ipset, SMALL)
            d.seek(0)
            if lost or left or any(first(r) in chosen for r in d.read().splitlines()):
                raise Stop(f'the check after the change failed (not live {len(lost)}, still in the small set {len(left)})')
        except (Stop, OSError, subprocess.SubprocessError) as error:
            rewrite(d, old); rewrite(t, history)
            change(o.ipset, 'add', sorted(in_small))
            raise Stop(f'{error}. The old list was put back. Copy: {folder}')
        print(f'Checked: all {len(move)} are live in the large list. Way back: {Path(__file__).name} --undo {folder}')
    for f in backups.iterdir():
        if re.fullmatch(r'\d{8}-\d{6}', f.name) and f.stat().st_mtime < time.time() - KEEP_DAYS * 86400:
            shutil.rmtree(f)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except Stop as stop:
        print(f'STOP: {stop}', file=sys.stderr)
        sys.exit(1)
