import unittest
import cli as c

CFG = {'hold': ['mail_summary'], 'only': [], 'min_gap': 45, 'fast': {'main': 10}}
NOW = 1_000_000


class T(unittest.TestCase):
    def test_due_skips_held_and_future(self):
        self.assertEqual(c.due([[NOW - 5, 'a'], [NOW + 5, 'b'], [NOW - 9, 'mail_summary']], NOW, CFG['hold']), [(NOW - 5, 'a')])

    def test_pick_waits_for_the_gap_and_starts_with_the_longest_waiting(self):
        s = {'main': [[NOW - 1, 'a']], 'x': [[NOW - 1, 'a']], 'y': [[NOW - 99, 'a']], 'held': [[NOW - 99, 'mail_summary']], 'none': []}
        st = {'main': {'ran': NOW - 11 * 60}, 'x': {'ran': NOW - 20 * 60}}
        self.assertEqual(c.pick(s, st, NOW, CFG), ['y', 'main'])
        self.assertEqual(c.pick(s, {}, NOW, {**CFG, 'only': ['x']}), ['x'])

    def test_unreadable_list_is_never_quiet(self):
        self.assertEqual(c.pick({'x': None}, {}, NOW, CFG), [])
        self.assertEqual(len(c.late({'x': None}, {}, NOW, CFG, 90)), 1)

    def test_late_and_failing(self):
        s = {'x': [[NOW - 91 * 60, 'a']], 'y': [[NOW - 60, 'a']], 'z': [[NOW - 9999999, 'mail_summary']]}
        self.assertEqual([l.split(':')[0] for l in c.late(s, {'y': {'fails': 3}}, NOW, CFG, 90)], ['x', 'y'])
        self.assertEqual(c.late(s, {'y': {'fails': 2}}, NOW, {**CFG, 'only': ['y', 'z']}, 90), [])

    def test_parse(self):
        done, guard = c.parse("Executed the cron event 'a_b' in 0.12s.\nGUARD {\"what\": \"mail stopped\"}\nSuccess: Executed a total of 1 cron event.")
        self.assertEqual((done, guard), ([('a_b', '0.12')], [{'what': 'mail stopped'}]))


if __name__ == '__main__':
    unittest.main()
