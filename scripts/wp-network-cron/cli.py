#!/usr/bin/python3.12
"""Runs the scheduled tasks of every site of a WordPress network that has DISABLE_WP_CRON on.

It reads what is due straight from the database, then runs one site at a time with WP-CLI, outside the website's PHP pool.
Run it as the account that owns the site, never as root, from /etc/cron.d every 10 minutes.

  cli.py --path DIR list                  what is due, per site (reads only)
  cli.py --path DIR run [--stop-mail]     run what is due; --stop-mail also blocks and logs every mail (for a first catch-up)
  cli.py --path DIR check                 exit 1 when a site's tasks are too late or keep failing, exit 2 when it cannot tell

Settings live in ~/.wp-network-cron/config.json and options on the command line win:
  {"hold": ["hook that must never run"], "only": ["site.example"], "min_gap": 45, "fast": {"main.example": 10}}
State and log are beside it: state.json, run.log. Tests: python3.12 -m unittest in this folder.
"""
import argparse
import fcntl
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.realpath(__file__))
DECODE = ('$o=[];while(($l=fgets(STDIN))!==false){[$b,$h]=explode("\\t",trim($l))+[1=>""];$c=@unserialize(hex2bin($h),["allowed_classes"=>false]);'
          'if(!is_array($c)){$o["b$b"]=null;continue;}$r=[];foreach($c as $t=>$hs)if(is_int($t)&&is_array($hs))foreach($hs as $n=>$es)'
          'foreach($es as $e)$r[]=[$t,(string)$n];$o["b$b"]=$r;}echo json_encode((object)$o);')


def due(events, now, hold):
    return sorted((t, h) for t, h in events if t <= now and h not in hold)


def pick(sites, state, now, cfg):
    """sites: {url: events}. Returns the sites to run now, longest waiting first."""
    out = []
    for url, ev in sites.items():
        if cfg['only'] and url not in cfg['only']:
            continue
        d = due(ev or [], now, cfg['hold'])
        gap = cfg['fast'].get(url, cfg['min_gap']) * 60
        if d and now - state.get(url, {}).get('ran', 0) >= gap - 30:
            out.append((state.get(url, {}).get('ran', 0), d[0][0], url))
    return [u for _, _, u in sorted(out)]


def parse(text):
    done = re.findall(r"Executed the cron event '([^']+)' in ([\d.]+)s", text)
    guard = [json.loads(l[6:]) for l in text.splitlines() if l.startswith('GUARD ')]
    return done, guard


def late(sites, state, now, cfg, max_late):
    out = []
    for url, ev in sites.items():
        if cfg['only'] and url not in cfg['only']:
            continue
        if ev is None:
            out.append(f'{url}: its task list cannot be read')
            continue
        d = due(ev, now, cfg['hold'])
        if d and now - d[0][0] > max_late * 60:
            out.append(f'{url}: {d[0][1]} is {int((now - d[0][0]) / 60)} minutes late')
        if state.get(url, {}).get('fails', 0) >= 3:
            out.append(f"{url}: failed {state[url]['fails']} times in a row ({state[url].get('error', '')[:120]})")
    return out


class Site:
    def __init__(self, a, home):
        self.a, self.home = a, home
        m = re.findall(r'ea-php\d\d', open(os.path.join(a.path, '.htaccess'), errors='replace').read())
        self.php = a.php or (f'/opt/cpanel/{m[-1]}/root/usr/bin/php' if m else '/usr/local/bin/php')

    def wp(self, args, extra=(), timeout=60):
        cmd = [self.php, '-d', 'display_errors=stderr', '-d', f'error_log={self.home}/php-errors.log', *extra, self.a.wp, f'--path={self.a.path}', '--no-color', *args]
        # The tool's own files are private (umask 077 in main), but the web server must be able to read what plugins write.
        return subprocess.run(cmd, capture_output=True, text=True, errors='replace', stdin=subprocess.DEVNULL, timeout=timeout, cwd=self.a.path, umask=0o022)

    def query(self, sql):
        r = self.wp(['db', 'query', sql, '--skip-column-names', '--batch', '--raw'])
        if r.returncode:
            raise RuntimeError('database: ' + (r.stderr or r.stdout).strip()[-200:])
        return [l.split('\t') for l in r.stdout.splitlines() if l]

    def sites(self):
        prefix = re.search(r"^\s*\$table_prefix\s*=\s*['\"](\w+)['\"]", open(os.path.join(self.a.path, 'wp-config.php'), errors='replace').read(), re.M)[1]
        blogs = self.query(f"select blog_id, trim(trailing '/' from concat(domain, path)) from {prefix}blogs where archived='0' and deleted=0 and spam=0 order by blog_id")
        name = lambda b: f'{prefix}options' if b == '1' else f'{prefix}{b}_options'
        rows = self.query(' union all '.join(f"select {b}, hex(option_value) from {name(b)} where option_name='cron'" for b, _ in blogs))
        out = subprocess.run([self.php, '-n', '-r', DECODE], input='\n'.join('\t'.join(r) for r in rows) + '\n', capture_output=True, text=True, check=True).stdout
        got = json.loads(out)
        return {url: got.get('b' + b) for b, url in blogs}


def run(s, cfg, a, state, save, log):
    start, sites, bad = time.time(), s.sites(), 0
    for url in pick(sites, state, start, cfg):
        if time.time() - start > a.budget:
            break
        if os.getloadavg()[0] > a.max_load:
            log(f'stopped: load {os.getloadavg()[0]:.0f}')
            break
        t = time.time()
        extra = ['-d', 'sendmail_path=/bin/false'] if a.stop_mail else []
        os.environ['WP_NETWORK_CRON_STOP_MAIL'] = '1' if a.stop_mail else ''
        args = [f'--url={url}', f'--require={HERE}/guard.php', 'cron', 'event', 'run', '--due-now'] + ([f"--exclude={','.join(cfg['hold'])}"] if cfg['hold'] else [])
        try:
            r = s.wp(args, extra, timeout=a.site_timeout)
            text, code = r.stdout + '\n' + r.stderr, r.returncode
        except subprocess.TimeoutExpired as e:
            text, code = ''.join(x.decode(errors='replace') if isinstance(x, bytes) else x or '' for x in (e.stdout, e.stderr)), 'timeout'
        done, guard = parse(text)
        st = state.setdefault(url, {})
        st['ran'] = int(time.time())
        ok = code == 0
        st['fails'] = 0 if ok else st.get('fails', 0) + 1
        st['error'] = '' if ok else f'exit {code}: ' + ' '.join(text.split())[-200:]
        bad += not ok
        slow = max(done, key=lambda x: float(x[1]), default=('-', '0'))
        log(f"{url} {'ok' if ok else 'FAILED ' + str(code)} tasks {len(done)} in {time.time() - t:.1f}s, slowest {slow[0]} {slow[1]}s" + (f' {json.dumps(guard)}' if guard else ''))
        save()
    return bad


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('command', choices=['list', 'run', 'check'])
    p.add_argument('--path', required=True, help='WordPress folder')
    p.add_argument('--stop-mail', action='store_true')
    p.add_argument('--only', help='comma-separated sites, for a staged start')
    p.add_argument('--now', action='store_true', help='ignore the minimum gap between two runs of a site')
    p.add_argument('--budget', type=int, default=480, help='start no new site after this many seconds')
    p.add_argument('--site-timeout', type=int, default=240)
    p.add_argument('--max-load', type=float, default=30)
    p.add_argument('--max-late', type=int, default=90, help='minutes, for check')
    p.add_argument('--php')
    p.add_argument('--wp', default='/usr/local/bin/wp')
    a = p.parse_args()
    if os.geteuid() == 0:
        sys.exit('Run this as the account that owns the site: runuser -u ACCOUNT -- ' + ' '.join(sys.argv))
    a.path = a.path.rstrip('/')
    import pwd
    home = os.path.join(pwd.getpwuid(os.geteuid()).pw_dir, '.wp-network-cron')
    os.environ['HOME'] = os.path.dirname(home)
    os.umask(0o077)
    os.makedirs(home, exist_ok=True)
    cfg = {'hold': [], 'only': [], 'min_gap': 45, 'fast': {}}
    f = os.path.join(home, 'config.json')
    if os.path.exists(f):
        cfg.update(json.load(open(f)))
    if a.only:
        cfg['only'] = a.only.split(',')
    if a.now:
        cfg['min_gap'], cfg['fast'] = 0, {}
    sf = os.path.join(home, 'state.json')
    state = json.load(open(sf)) if os.path.exists(sf) else {}
    s = Site(a, home)

    def save():
        with open(sf + '.new', 'w') as h:
            json.dump(state, h, indent=1)
        os.replace(sf + '.new', sf)

    def log(line):
        line = time.strftime('%Y-%m-%d %H:%M:%S ') + line
        lf = os.path.join(home, 'run.log')
        if os.path.exists(lf) and os.path.getsize(lf) > 5_000_000:
            os.replace(lf, lf + '.1')
        with open(lf, 'a') as h:
            h.write(line + '\n')
        if sys.stdout.isatty() or a.only or a.now:
            print(line)

    if a.command == 'list':
        now = time.time()
        for url, ev in s.sites().items():
            d = due(ev or [], now, cfg['hold'])
            print(f"{url:48} due {len(d):3}" + (f', oldest {d[0][1]} {int((now - d[0][0]) / 60)} min' if d else '') + ('' if ev is not None else ' UNREADABLE'))
        return 0
    if a.command == 'check':
        bad = late(s.sites(), state, time.time(), cfg, a.max_late)
        print('Scheduled tasks need a look:\n- ' + '\n- '.join(bad[:15]) if bad else f"Scheduled tasks run on time on {len(cfg['only']) or 'all'} sites.")
        return bool(bad)
    with open(os.path.join(home, 'lock'), 'w') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        return 1 if run(s, cfg, a, state, save, log) else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (RuntimeError, OSError, ValueError, TypeError, subprocess.SubprocessError) as e:
        print(f'Could not finish: {type(e).__name__}: {str(e)[:300]}', file=sys.stderr)
        sys.exit(2)
