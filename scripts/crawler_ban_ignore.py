#!/usr/bin/env python3.12
"""Keep real search and AI crawlers out of the automatic bans of lfd and csf_ban_wp_login_attackers.

Google, Bing, OpenAI, Apple, DuckDuckGo and Perplexity publish the addresses of their crawlers. A crawler that follows a bad link can look like an
attacker for one request, and a ban then hides our sites from that search engine. This tool writes the published
ranges to /etc/csf/crawler-networks.conf, which /etc/csf/csf.ignore includes. csf.ignore is not an allow list: the web
application firewall still refuses every bad request. It only stops the automatic bans.

  crawler_ban_ignore.py                       show what would change (changes nothing)
  crawler_ban_ignore.py --apply               write the file when the ranges changed
  crawler_ban_ignore.py --apply --restart-lfd  also restart lfd now, for the first setup
  crawler_ban_ignore.py --apply --also root@host:22022    the same list on a second server, over SSH

The ban tool reads the file at every run, lfd when it starts. CSF restarts lfd every night, so a daily run needs no
restart: each one makes lfd report every file in /tmp again, and more than ten at once switch its folder watch off.

Nothing is written when a list cannot be fetched, holds a range that is not public or is too wide, or when more than
a third of today's ranges would vanish (--force accepts that after you have read the lists).
Left out on purpose: lists of fetchers that any user can drive (ChatGPT-User, Perplexity-User, Google's
user-triggered-fetchers).
Meta publishes no crawler list, so its own networks are listed here by hand. Facebook and Instagram fetch the picture
of every post we publish from them. While they were banned, posts failed with "Only photo or video can be accepted".
Exit codes: 0 fine, 1 stopped with nothing changed, 2 wrong usage or csf.ignore does not include the file.
"""
import argparse, ipaddress, json, os, subprocess, sys, tempfile, urllib.request

LIST, IGNORE = '/etc/csf/crawler-networks.conf', '/etc/csf/csf.ignore'
G = 'https://developers.google.com/static/crawling/ipranges/'
FEEDS = {
    'Googlebot and Google\'s other common crawlers': G + 'common-crawlers.json',
    'Google\'s special crawlers': G + 'special-crawlers.json',
    'Google\'s own fetchers, such as the Gmail image proxy': G + 'user-triggered-fetchers-google.json',
    'Bingbot': 'https://www.bing.com/toolbox/bingbot.json',
    'GPTBot': 'https://openai.com/gptbot.json',
    'OAI-SearchBot': 'https://openai.com/searchbot.json',
    'Applebot': 'https://search.developer.apple.com/applebot.json',
    'DuckDuckBot': 'https://duckduckgo.com/duckduckbot.json',
    'PerplexityBot': 'https://www.perplexity.ai/perplexitybot.json',
}
WIDEST = {4: 20, 6: 40}
# Meta's own networks (AS32934), registered to Meta Platforms, Inc. or Meta Platforms Ireland Limited at ARIN and RIPE,
# checked 2026-12-28. Meta does not rent addresses to others. To check again: whois ADDRESS, and
# whois -h whois.radb.net -- '-i origin AS32934'
FIXED = {
    'Meta: link previews and the pictures of Facebook and Instagram posts': [
        '31.13.24.0/21', '31.13.64.0/18', '57.141.0.0/19', '57.141.32.0/22', '66.220.144.0/20', '69.63.176.0/20',
        '69.171.224.0/19', '173.252.64.0/18', '2a03:2880::/32'],
}


class Stop(Exception):
    pass


def fetch(url):
    request = urllib.request.Request(url, headers={'User-Agent': 'curl/8'})
    with urllib.request.urlopen(request, timeout=30) as r:
        return r.read(5_000_000)


def networks(name, raw):
    """The checked, merged ranges of one published list."""
    try:
        rows = json.loads(raw)['prefixes']
        nets = [ipaddress.ip_network(r.get('ipv4Prefix') or r.get('ipv6Prefix')) for r in rows]
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise Stop(f'{name}: not a list of address ranges ({type(e).__name__}: {e})')
    if not nets:
        raise Stop(f'{name}: the list is empty')
    for n in nets:
        if n.prefixlen < WIDEST[n.version]:
            raise Stop(f'{name}: {n} is wider than /{WIDEST[n.version]}')
        if not n.is_global:
            raise Stop(f'{name}: {n} is not a public range')
    return [n for v in (4, 6) for n in ipaddress.collapse_addresses(x for x in nets if x.version == v)]


def collect(get):
    """Every published list, checked, and the fixed ones."""
    lists = {name: networks(name, get(url)) for name, url in FEEDS.items()}
    return lists | {name: [ipaddress.ip_network(n) for n in nets] for name, nets in FIXED.items()}


def render(lists):
    out = ['# Written by crawler_ban_ignore.py; edits are overwritten. Included by csf.ignore: no automatic bans for these',
           '# published crawler ranges. Not an allow list. Bad requests are still refused.']
    for name, nets in lists.items():
        out += ['', f'# {name}', *map(str, nets)]
    return '\n'.join(out) + '\n'


def ranges(text):
    return {line for line in text.splitlines() if line and not line.startswith('#')}


def check_change(old, new, force):
    gone = ranges(old) - ranges(new)
    if len(gone) * 3 > len(ranges(old)) and not force:
        raise Stop(f'{len(gone)} of {len(ranges(old))} ranges would vanish; read the lists, then use --force')


def included(text):
    return any(line.split() == ['Include', LIST] for line in text.splitlines())


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        return ''


def write(path, text):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.crawler-networks.')
    with os.fdopen(fd, 'w') as f:
        f.write(text)
        os.fchmod(f.fileno(), 0o644)
    os.replace(tmp, path)


REMOTE = f'''set -e; f={LIST}; t=$(mktemp /etc/csf/.crawler-networks.XXXXXX); cat > $t; chmod 644 $t
grep -qE "^Include +$f *$" {IGNORE} || {{ rm -f $t; echo "{IGNORE} does not include $f"; exit 2; }}
if cmp -s $t $f; then rm -f $t; echo unchanged; else mv -f $t $f; echo written; fi'''


def main(argv=None):
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument('--apply', action='store_true')
    a.add_argument('--force', action='store_true')
    a.add_argument('--restart-lfd', action='store_true')
    a.add_argument('--also', action='append', default=[], metavar='USER@HOST[:PORT]')
    o = a.parse_args(argv)
    try:
        text = render(collect(fetch))
        old = read(LIST)
        check_change(old, text, o.force)
    except (Stop, OSError) as e:
        print(f'STOP, nothing changed: {e}', file=sys.stderr)
        return 1
    new, had = ranges(text), ranges(old)
    print(f'{len(new)} ranges from {len(FEEDS)} published lists and Meta: {len(new - had)} new, {len(had - new)} gone')
    if not o.apply:
        return 0
    if not included(read(IGNORE)):
        print(f'{IGNORE} does not include the list. Set it up once, in this order, then run again:\n  touch {LIST}\n  echo "Include {LIST}" >> {IGNORE}', file=sys.stderr)
        return 2
    if text != old:
        write(LIST, text)
        print(f'{LIST} written')
    if o.restart_lfd:
        subprocess.run(['/usr/sbin/csf', '--lfd', 'restart'], check=True, stdout=subprocess.DEVNULL)
        print('lfd restarted')
    failed = 0
    for target in o.also:
        host, _, port = target.partition(':')
        r = subprocess.run(['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', '-p', port or '22', host,
                            REMOTE + ('; /usr/sbin/csf --lfd restart > /dev/null 2>&1' if o.restart_lfd else '')],
                           input=text, text=True, capture_output=True)
        print(f'{host}: {(r.stdout.strip() or r.stderr.strip())[:200]}')
        failed |= r.returncode != 0
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
