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
REPORT = 'import os,json,sys;print(json.dumps([sorted(os.sched_getaffinity(0)),sys.argv[1:]]))'
ALLOWED = os.sched_getaffinity(0)


class BatchTests(unittest.TestCase):
    def check_wrapper(self, argv, initial, wanted):
        # Restrict the disposable test child only.
        before = os.sched_getaffinity(0)
        probe = [sys.executable, '-IS', '-c', REPORT, 'two words', '*', '--', '']
        cli = ['/usr/bin/taskset', '-c', ','.join(map(str, sorted(initial)))] + argv + probe
        result = subprocess.run(cli, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        cpus, args = json.loads(result.stdout)
        self.assertEqual(cpus, sorted(wanted))
        self.assertEqual(args, probe[4:])
        self.assertEqual(os.sched_getaffinity(0), before)

    def test_shared_lane_and_inheritance(self):
        target = ALLOWED if len(ALLOWED) <= 8 else ALLOWED.intersection(range(8)) or set(sorted(ALLOWED)[:8])
        self.check_wrapper([str(BATCH), str(BATCH)], ALLOWED, target)
        self.check_wrapper([str(BATCH)], target, target)

    def test_respect_restricted_parent(self):
        narrow = set(sorted(ALLOWED)[-2:])
        self.check_wrapper([str(BATCH)], narrow, narrow)
        disjoint = ALLOWED.difference(range(8))
        if disjoint:
            self.check_wrapper([str(BATCH)], disjoint, sorted(disjoint)[:8])

    def test_partial_overlap(self):
        partial = ALLOWED.difference(range(4))
        if len(partial) > 8 and partial.intersection(range(8)):
            self.check_wrapper([str(BATCH)], partial, partial.intersection(range(8)))

    def test_cli(self):
        self.assertIn(b'Usage:', subprocess.check_output([str(BATCH), '--help']))
        self.assertEqual(subprocess.run([str(BATCH)], stderr=subprocess.PIPE).returncode, 64)
        self.assertEqual(subprocess.run([str(BATCH), '/bin/sh', '-c', 'exit 17']).returncode, 17)

    def test_launchers(self):
        for name in (MCP, BROWSER):
            src = name.read_text()
            self.assertIn('/agent-batch', src)
            self.assertEqual(src.count('"$batch"'), 2)

    @unittest.skipUnless(os.getuid() == 0 and Path('/var/lib/agentbrowser/tmp').exists(), 'root host')
    def test_sandboxed_inheritance(self):
        child = ['python3', '-IS', '-c', REPORT]
        cmd = [str(BROWSER), *child[1:]]
        out = subprocess.check_output(cmd, env={**os.environ, 'CHROME_AGENTBROWSER_EXEC': '/usr/bin/python3'})
        actual, args = json.loads(out)
        wanted = ALLOWED if len(ALLOWED) <= 8 else ALLOWED.intersection(range(8)) or set(sorted(ALLOWED)[:8])
        self.assertEqual(actual, sorted(wanted))
        self.assertEqual(args, [])


if __name__ == '__main__':
    unittest.main()
