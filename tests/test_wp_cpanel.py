"""The launcher preserves explicit PHP, argv and the real updater target."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts' / 'wp-cpanel'

class LauncherTest(unittest.TestCase):
    def test_native_cwd_selection_and_explicit_php(self):
        with tempfile.TemporaryDirectory(prefix='wp-launcher-', dir=SCRIPT.parent.parent / 'tests') as directory:
            # cPanel securetmp is noexec; keep the executable fixture in this repo.
            root = Path(directory)
            phar = root / 'fixture.php'
            phar.write_text('<?php echo json_encode([PHP_VERSION_ID, $_SERVER["argv"]]);')
            launcher = root / 'wp'
            launcher.write_text(SCRIPT.read_text().replace('/usr/local/lib/wp-cli/wp-cli.phar', str(phar)))
            launcher.chmod(0o755)
            args = ['--path=/tmp/a b', '--url=example.test', 'quoted\'value']
            for cmd, version in [([str(launcher)], 805), (['/opt/cpanel/ea-php82/root/usr/bin/php', str(launcher)], 802)]:
                result = subprocess.run(cmd + args, cwd='/home/share/public_html', check=True, text=True, capture_output=True)
                php, argv = json.loads(result.stdout)
                self.assertEqual(php // 100, version)
                self.assertEqual(argv, [str(phar)] + args)

    def run_failing(self, *php_options):
        with tempfile.TemporaryDirectory(prefix='wp-launcher-', dir=SCRIPT.parent.parent / 'tests') as directory:
            root = Path(directory)
            site, home = root / 'site', root / 'home'
            site.mkdir()
            home.mkdir()
            phar = root / 'fixture.php'
            phar.write_text('<?php echo json_encode(array_keys(get_defined_vars())), "\\n"; test_calls_a_missing_function();')
            launcher = root / 'wp'
            launcher.write_text(SCRIPT.read_text().replace('/usr/local/lib/wp-cli/wp-cli.phar', str(phar))
                                .replace("posix_getpwuid(posix_geteuid())['dir']", repr(str(home))))
            given = root / 'given.log'
            options = [o.replace('GIVEN', str(given)) for o in php_options]
            result = subprocess.run(['/opt/cpanel/ea-php85/root/usr/bin/php', *options, str(launcher)], cwd=site, text=True, capture_output=True)
            private = home / '.wp-cli' / 'php-errors.log'
            read = lambda f: f.read_text() if f.exists() else ''
            return {'exit': result.returncode, 'site': sorted(p.name for p in site.iterdir()), 'private': read(private), 'given': read(given),
                    'mode': private.stat().st_mode & 0o777 if private.exists() else None, 'vars': result.stdout.splitlines()[0], 'stderr': result.stderr}

    def test_a_failed_command_leaves_the_site_log_alone(self):
        r = self.run_failing()
        self.assertEqual(r['exit'], 255)
        self.assertEqual(r['site'], [], 'nothing may be written in the site folder')
        self.assertIn('test_calls_a_missing_function', r['private'])
        self.assertEqual(r['mode'], 0o600)
        for name in ('wpErrorLog', 'wpErrorDir'):
            self.assertNotIn(name, r['vars'])

    def test_a_log_chosen_by_the_caller_is_kept(self):
        r = self.run_failing('-d', 'error_log=GIVEN')
        self.assertIn('test_calls_a_missing_function', r['given'])
        self.assertEqual((r['private'], r['site']), ('', []))
        r = self.run_failing('-d', 'error_log=')
        self.assertIn('test_calls_a_missing_function', r['stderr'])
        self.assertEqual((r['private'], r['site']), ('', []))


if __name__ == '__main__':
    unittest.main()
