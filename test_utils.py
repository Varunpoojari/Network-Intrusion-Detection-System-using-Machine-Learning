# test_utils.py
"""Unit tests for utils.py (no trained model or network access required)"""

import json
import logging
import os
import tempfile
import unittest

from utils import AlertManager, PacketAnalyzer, save_alert, setup_logging


class TestSetupLogging(unittest.TestCase):
    def setUp(self):
        self.logger = logging.getLogger('NIDS')
        self._saved = list(self.logger.handlers)
        self.logger.handlers = []

    def tearDown(self):
        for handler in self.logger.handlers:
            handler.close()
        self.logger.handlers = self._saved

    def test_repeated_calls_do_not_stack_handlers(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = {
                'log_file': os.path.join(tmp, 'nids.log'),
                'log_format': '%(message)s',
            }
            setup_logging(config)
            count = len(self.logger.handlers)
            setup_logging(config)
            self.assertEqual(len(self.logger.handlers), count)


class TestSaveAlert(unittest.TestCase):
    def test_appends_and_does_not_mutate_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'alerts.json')
            alert = {'type': 'x'}
            save_alert(alert, path)
            save_alert({'type': 'y'}, path)
            self.assertNotIn('timestamp', alert)
            with open(path) as f:
                saved = json.load(f)
            self.assertEqual([a['type'] for a in saved], ['x', 'y'])
            self.assertFalse(os.path.exists(path + '.tmp'))

    def test_keeps_the_detection_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'alerts.json')
            save_alert({'type': 'x', 'timestamp': '2026-01-02T03:04:05+00:00'}, path)
            save_alert({'type': 'y'}, path)
            with open(path) as f:
                saved = json.load(f)
            self.assertEqual(saved[0]['timestamp'], '2026-01-02T03:04:05+00:00')
            self.assertTrue(saved[1]['timestamp'].endswith('+00:00'))

    def test_returned_alert_matches_the_saved_one(self):
        cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                alert = AlertManager(logging.getLogger('test')).generate_alert('scan', {})
                with open('alerts.json') as f:
                    self.assertEqual(json.load(f), [alert])
            finally:
                os.chdir(cwd)

    def test_recovers_from_non_list_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, 'alerts.json')
            with open(path, 'w') as f:
                json.dump({'unexpected': True}, f)
            save_alert({'type': 'x'}, path)
            with open(path) as f:
                self.assertEqual(len(json.load(f)), 1)


    def test_keeps_a_copy_of_an_unreadable_file(self):
        for damaged in (b'[{"type": "earlier"', b'\xff\xfe\x00', b'{"a": 1}'):
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, 'alerts.json')
                with open(path, 'wb') as f:
                    f.write(damaged)
                save_alert({'type': 'x'}, path)
                backups = [n for n in os.listdir(tmp) if '.corrupt-' in n]
                self.assertEqual(len(backups), 1)
                with open(os.path.join(tmp, backups[0]), 'rb') as f:
                    self.assertEqual(f.read(), damaged)


class TestAnalyzePayload(unittest.TestCase):
    def test_str_and_bytes(self):
        self.assertTrue(PacketAnalyzer.analyze_payload('1 UNION SELECT *'))
        self.assertTrue(PacketAnalyzer.analyze_payload(b'<script>alert(1)'))
        self.assertFalse(PacketAnalyzer.analyze_payload(b'GET / HTTP/1.1'))

    def test_sees_through_common_obfuscation(self):
        for payload in (
            'id=1%20UNION%20SELECT%20password',
            'id=1+union+all+select+1',
            'id=1 UNION/**/SELECT 2',
            'q=1;DROP\t\n  TABLE users',
            'x=%253Cscript%253Ealert(1)',
            '<script src=//evil.example/x.js>',
            'eval (atob(x))',
            '/*<script>*/',
        ):
            self.assertTrue(PacketAnalyzer.analyze_payload(payload), payload)

    def test_ignores_words_that_only_contain_a_pattern(self):
        for payload in ('retrieval(1)', 'the credit union selected a vendor', 'backdrop tables'):
            self.assertFalse(PacketAnalyzer.analyze_payload(payload), payload)


if __name__ == '__main__':
    unittest.main()
