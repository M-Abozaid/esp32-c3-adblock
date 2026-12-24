import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import build_blocklist
from build_blocklist import HASH_BYTES, fnv


class BuildBlocklistTests(unittest.TestCase):
    def test_cosmetic_rules_do_not_leak_domains(self):
        # 'domain##selector' cosmetic rules must be skipped entirely — the old
        # split('#') comment heuristic ate '##' and added the bare domain
        # (baidu.com, qq.com, github.com ...) to the blocklist.
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'easylist.txt'
            output = root / 'blocklist.bin'
            source.write_text('||ads.example.com^\n'
                              'baidu.com##div.ad\n'
                              'example.org#@#.ad\n'
                              'tmall.com#?#.popup\n'
                              '# plain hosts comment\n', encoding='utf-8')

            subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                            str(output), str(source)], check=True, capture_output=True, text=True)

            data = output.read_bytes()
            hashes = {int.from_bytes(data[i:i + HASH_BYTES], 'little')
                      for i in range(0, len(data), HASH_BYTES)}
            self.assertEqual(hashes, {fnv(domain.encode()) for domain in ('ads.example.com',)})

    def test_hosts_line_includes_every_domain(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'hosts'
            output = root / 'blocklist.bin'
            source.write_text('0.0.0.0 ads.example.com tracker.example.com # comment\n'
                              '127.0.0.1 metrics.example.com\n', encoding='utf-8')

            subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                            str(output), str(source)], check=True, capture_output=True, text=True)

            data = output.read_bytes()
            hashes = {int.from_bytes(data[i:i + HASH_BYTES], 'little')
                      for i in range(0, len(data), HASH_BYTES)}
            expected = {fnv(domain.encode()) for domain in
                        ('ads.example.com', 'tracker.example.com', 'metrics.example.com')}
            self.assertEqual(hashes, expected)

    def test_subdomains_of_a_listed_domain_are_dropped(self):
        listed = {'example.com', 'ads.example.com', 'a.b.example.com', 'notexample.com',
                  'x.example.org', 'y.x.example.org'}
        self.assertEqual(build_blocklist.drop_covered(listed),
                         {'example.com', 'notexample.com', 'x.example.org'})

    def test_allow_rule_for_a_parent_keeps_its_listed_subdomains(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'rules.txt'
            output = root / 'blocklist.bin'
            source.write_text('||example.com^\n||ads.example.com^\n@@||example.com^\n', encoding='utf-8')

            subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                            str(output), str(source)], check=True, capture_output=True, text=True)

            self.assertEqual(output.read_bytes(), fnv(b'ads.example.com').to_bytes(HASH_BYTES, 'little'))

    def test_malware_flag_adds_its_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            ads, malware, output = root / 'ads.txt', root / 'malware.txt', root / 'blocklist.bin'
            ads.write_text('ads.example.com\n', encoding='utf-8')
            malware.write_text('phish.example.net\n', encoding='utf-8')

            for flags, expected in (([], {'ads.example.com'}),
                                    (['--malware'], {'ads.example.com', 'phish.example.net'})):
                argv = ['build_blocklist.py', *flags, str(output), str(ads)]
                with mock.patch.object(build_blocklist, 'MALWARE_SOURCES', [str(malware)]), \
                        mock.patch.object(sys, 'argv', argv):
                    build_blocklist.main()
                data = output.read_bytes()
                self.assertEqual({int.from_bytes(data[i:i + HASH_BYTES], 'little')
                                  for i in range(0, len(data), HASH_BYTES)},
                                 {fnv(domain.encode()) for domain in expected})


if __name__ == '__main__':
    unittest.main()
