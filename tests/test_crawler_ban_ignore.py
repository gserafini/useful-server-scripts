import json, os, re, subprocess, sys, tempfile, unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'scripts'))
import crawler_ban_ignore as c


def feed(*nets):
    return json.dumps({'prefixes': [{'ipv6Prefix' if ':' in n else 'ipv4Prefix': n} for n in nets]}).encode()


class Lists(unittest.TestCase):
    def test_merges_neighbours_and_keeps_both_versions(self):
        got = c.networks('x', feed('66.249.64.0/27', '66.249.64.32/27', '2001:4860:4801:10::/64'))
        self.assertEqual(list(map(str, got)), ['66.249.64.0/26', '2001:4860:4801:10::/64'])

    def test_refuses_wide_private_empty_and_broken_lists(self):
        for bad in (feed('66.0.0.0/8'), feed('10.0.0.0/24'), feed('2001:4860::/32'), feed(), b'<html>', b'{"prefixes": [{}]}', b'[]'):
            with self.assertRaises(c.Stop, msg=bad):
                c.networks('x', bad)

    def test_a_shrunken_list_needs_force(self):
        old = c.render({'x': c.networks('x', feed('66.249.64.0/27', '66.249.66.0/27'))})
        new = c.render({'x': c.networks('x', feed('66.249.64.0/27'))})
        with self.assertRaises(c.Stop):
            c.check_change(old, new, False)
        c.check_change(old, new, True)
        c.check_change('', new, False)


    def test_meta_is_always_listed_and_its_picture_fetchers_are_covered(self):
        import ipaddress
        text = c.render(c.collect(lambda url: feed('66.249.64.0/27')))
        nets = [ipaddress.ip_network(r) for r in c.ranges(text)]
        for fetcher in ('173.252.70.50', '57.141.18.48', '69.63.184.23', '69.171.230.1', '31.13.103.5', '66.220.149.1'):
            self.assertTrue(any(ipaddress.ip_address(fetcher) in n for n in nets), fetcher)
        self.assertFalse(any(ipaddress.ip_address('173.252.63.255') in n for n in nets))
        self.assertTrue(all(n.is_global for n in nets))


class Apply(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.list, self.ignore = self.dir.name + '/crawler-networks.conf', self.dir.name + '/csf.ignore'
        for name, value in (('LIST', self.list), ('IGNORE', self.ignore), ('fetch', lambda url: feed('66.249.64.0/27')), ('print', lambda *a, **k: None)):
            p = mock.patch.object(c, name, value, create=True); p.start(); self.addCleanup(p.stop)
        p = mock.patch.object(c.subprocess, 'run'); self.run_ = p.start(); self.addCleanup(p.stop)

    def include(self):
        open(self.ignore, 'w').write(f'192.0.2.1\nInclude {self.list}\n')

    def test_writes_the_file_and_restarts_lfd_only_when_asked(self):
        self.include()
        self.assertEqual(c.main([]), 0); self.assertFalse(os.path.exists(self.list))
        self.assertEqual(c.main(['--apply']), 0); self.run_.assert_not_called()
        self.assertEqual(os.stat(self.list).st_mode & 0o777, 0o644)
        self.assertEqual(c.main(['--apply', '--restart-lfd']), 0); self.assertEqual(self.run_.call_count, 1)

    def test_changes_nothing_without_the_include_or_when_a_list_fails(self):
        open(self.ignore, 'w').write('192.0.2.1\n')
        self.assertEqual(c.main(['--apply']), 2)
        self.include()
        with mock.patch.object(c, 'fetch', side_effect=OSError('down')):
            self.assertEqual(c.main(['--apply']), 1)
        self.assertFalse(os.path.exists(self.list)); self.run_.assert_not_called()


class BanTool(unittest.TestCase):
    """The ban tool reads csf.ignore with its includes, so a listed crawler is protected and its neighbour is not."""
    def test_a_listed_crawler_is_protected(self):
        tool = open(os.path.join(ROOT, 'scripts', 'csf_ban_wp_login_attackers')).read()
        def fn(name): return re.search(rf'^{name}\(\) \{{.*?^\}}', tool, re.S | re.M)[0]
        with tempfile.TemporaryDirectory() as d:
            open(d + '/list', 'w').write(c.render({'x': c.networks('x', feed('66.249.64.0/27', '2001:4860:4801:10::/64'))}))
            open(d + '/allow', 'w').close(); open(d + '/ignore', 'w').write(f'Include {d}/list\n')
            open(d + '/rows', 'w').write('66.249.64.9 # a\n66.249.65.9 # b\n')
            code = '\n'.join(map(fn, ('build_protected_ipv4_file', 'filter_ipv4_records_against_policy'))) + f'''
CSF_ALLOW_FILE={d}/allow CSF_IGNORE_FILE={d}/ignore
build_protected_ipv4_file {d}/policy && filter_ipv4_records_against_policy {d}/policy {d}/rows {d}/ban {d}/protected'''
            subprocess.run(['bash', '-c', code], check=True)
            self.assertEqual(open(d + '/protected').read(), '66.249.64.9 # a\n')
            self.assertEqual(open(d + '/ban').read(), '66.249.65.9 # b\n')


if __name__ == '__main__':
    unittest.main()
