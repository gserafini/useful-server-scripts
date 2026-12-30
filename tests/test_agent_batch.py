#!/usr/bin/python3
"""Check the CPU policy and both actual browser entry points without launching Chrome."""
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
BATCH = SCRIPTS / 'agent-batch'
BROWSER = SCRIPTS / 'chrome-agentbrowser.sh'
MCP = SCRIPTS / 'playwright-mcp-agent.sh'
FFMPEG = SCRIPTS / 'ffmpeg-agent.sh'
REPORT = 'import os,json,sys;print(json.dumps([sorted(os.sched_getaffinity(0)),sys.argv[1:]]))'
ALLOWED = os.sched_getaffinity(0)


def capped():
    """True when this test runs in a control group with its own CPU limit."""
    try:
        with open('/proc/self/cgroup') as groups:
            for line in groups:
                _, names, path = line.rstrip('\n').split(':', 2)
                if 'cpu' in names.split(','):
                    with open('/sys/fs/cgroup/{}{}/cpu.cfs_quota_us'.format(names, path)) as quota:
                        return int(quota.read()) > 0
    except (OSError, ValueError):
        pass
    return False


def lanes(cpus):
    """The CPU sets agent-batch may give a caller that is allowed these CPUs."""
    cpus = sorted(cpus)
    if len(cpus) <= 8:
        return [cpus]
    if capped():
        return [cpus[i * 8:i * 8 + 8] for i in range(len(cpus) // 8)]
    return [[c for c in cpus if c < 8] or cpus[:8]]


class BatchTests(unittest.TestCase):
    def check_wrapper(self, argv, initial, wanted):
        # Restrict the disposable test child only.
        before = os.sched_getaffinity(0)
        probe = [sys.executable, '-IS', '-c', REPORT, 'two words', '*', '--', '']
        cli = ['/usr/bin/taskset', '-c', ','.join(map(str, sorted(initial)))] + argv + probe
        result = subprocess.run(cli, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        cpus, args = json.loads(result.stdout)
        self.assertIn(cpus, wanted)
        self.assertEqual(args, probe[4:])
        self.assertEqual(os.sched_getaffinity(0), before)

    def test_shared_lane_and_inheritance(self):
        self.check_wrapper([str(BATCH), str(BATCH)], ALLOWED, lanes(ALLOWED))
        for lane in lanes(ALLOWED):
            self.check_wrapper([str(BATCH)], lane, [lane])

    def test_respect_restricted_parent(self):
        narrow = set(sorted(ALLOWED)[-2:])
        self.check_wrapper([str(BATCH)], narrow, [sorted(narrow)])
        disjoint = ALLOWED.difference(range(8))
        if disjoint:
            self.check_wrapper([str(BATCH)], disjoint, lanes(disjoint))

    def test_partial_overlap(self):
        partial = ALLOWED.difference(range(4))
        if len(partial) > 8 and partial.intersection(range(8)):
            self.check_wrapper([str(BATCH)], partial, lanes(partial))

    @unittest.skipUnless(os.getuid() == 0 and Path('/run/systemd/system').exists() and len(ALLOWED) >= 24, 'large systemd host')
    def test_spreads_jobs_only_under_a_cpu_limit(self):
        loop = 'for i in $(seq 24); do "$0" /usr/bin/python3 -IS -c "$1"; done'
        def seen(*limit):
            out = subprocess.check_output(['systemd-run', '-q', '--wait', '--pipe', '--collect', *limit,
                                           '/bin/sh', '-c', loop, str(BATCH), REPORT])
            return [json.loads(line)[0] for line in out.splitlines()]
        self.assertEqual(seen(), [list(range(8))] * 24)
        spread = seen('--property', 'CPUQuota=1200%')
        self.assertEqual({len(cpus) for cpus in spread}, {8})
        self.assertGreater(len({cpus[0] for cpus in spread}), 2)

    def test_cli(self):
        self.assertIn(b'Usage:', subprocess.check_output([str(BATCH), '--help']))
        self.assertEqual(subprocess.run([str(BATCH)], stderr=subprocess.PIPE).returncode, 64)
        self.assertEqual(subprocess.run([str(BATCH), '/bin/sh', '-c', 'exit 17']).returncode, 17)

    def test_launchers(self):
        for name in (MCP, BROWSER):
            src = name.read_text()
            self.assertIn('/agent-batch', src)
            self.assertEqual(src.count('"$batch"'), 2)

    def ffmpeg_cpus(self, prefix=()):
        """CPUs and arguments a stand-in ffmpeg sees behind the wrapper."""
        cmd = [*prefix, '/usr/bin/env', 'FFMPEG_AGENT_EXEC=/usr/bin/python3', str(FFMPEG)]
        out = subprocess.check_output([*cmd, '-IS', '-c', REPORT, 'two words', '*', ''], stderr=subprocess.PIPE)
        cpus, args = json.loads(out)
        self.assertEqual(args, ['two words', '*', ''])
        return cpus

    @unittest.skipUnless(os.getuid() == 0, 'root host')
    def test_ffmpeg_from_root_shares_the_lane(self):
        self.assertIn(self.ffmpeg_cpus(), lanes(ALLOWED))
        narrow = sorted(ALLOWED)[-2:]
        self.assertEqual(self.ffmpeg_cpus(['/usr/bin/taskset', '-c', ','.join(map(str, narrow))]), narrow)

    @unittest.skipUnless(os.getuid() == 0, 'root host')
    def test_ffmpeg_from_a_site_account_keeps_every_cpu(self):
        account = ['/usr/bin/setpriv', '--reuid=nobody', '--regid=nobody', '--clear-groups']
        self.assertEqual(self.ffmpeg_cpus(account), sorted(ALLOWED))

    def test_ffmpeg_keeps_input_output_and_status(self):
        env = {**os.environ, 'FFMPEG_AGENT_EXEC': '/bin/sh'}
        done = subprocess.run([str(FFMPEG), '-c', 'cat; echo bad >&2; exit 17'], input=b'\0frames',
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        self.assertEqual((done.stdout, done.stderr, done.returncode), (b'\0frames', b'bad\n', 17))

    def test_ffmpeg_missing_binary_says_how_to_fix_it(self):
        done = subprocess.run([str(FFMPEG), '-version'], stderr=subprocess.PIPE,
                              env={**os.environ, 'FFMPEG_AGENT_EXEC': '/nonexistent/ffmpeg'})
        self.assertEqual(done.returncode, 127)
        self.assertIn(b'/nonexistent/ffmpeg', done.stderr)

    @unittest.skipUnless(os.getuid() == 0 and Path('/var/lib/agentbrowser/tmp').exists(), 'root host')
    def test_sandboxed_inheritance(self):
        child = ['python3', '-IS', '-c', REPORT]
        cmd = [str(BROWSER), *child[1:]]
        out = subprocess.check_output(cmd, env={**os.environ, 'CHROME_AGENTBROWSER_EXEC': '/usr/bin/python3'})
        actual, args = json.loads(out)
        self.assertIn(actual, lanes(ALLOWED))
        self.assertEqual(args, [])


if __name__ == '__main__':
    unittest.main()
