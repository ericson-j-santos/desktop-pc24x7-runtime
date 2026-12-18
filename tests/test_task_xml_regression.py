"""Regression contract for Runtime #123: task settings are not trigger settings."""
import importlib.util
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('locator_inventory', BASE / 'scripts/reqsys_dev_locator_risk1_inventory.py')
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)
NS = 'http://schemas.microsoft.com/windows/2004/02/mit/task'


def fixture(trigger, settings):
    return (f'<Task xmlns="{NS}"><Triggers><CalendarTrigger>'
            f'<Enabled>{trigger}</Enabled><Repetition><Interval>PT6M</Interval></Repetition>'
            '</CalendarTrigger></Triggers><Principals><Principal><LogonType>InteractiveToken</LogonType>'
            f'</Principal></Principals><Settings>{settings}</Settings></Task>').encode()


class TaskEnabledRegression(unittest.TestCase):
    def test_task_and_trigger_are_independent(self):
        for trigger in ('true', 'false'):
            for task in ('true', 'false'):
                with self.subTest(trigger=trigger, task=task):
                    report = M.task_summary(fixture(trigger, f'<Enabled>{task}</Enabled>'))
                    self.assertIs(report['task_enabled'], task == 'true')
                    self.assertTrue(report['interval_is_six_minutes'])
                    self.assertTrue(report['interactive_logon_type'])

    def test_missing_invalid_or_duplicate_setting_never_approves(self):
        for settings in ('', '<Enabled>unknown</Enabled>',
                         '<Enabled>true</Enabled><Enabled>false</Enabled>',
                         '<Enabled>true</Enabled><Enabled>true</Enabled>'):
            with self.subTest(settings=settings):
                try:
                    result = M.task_summary(fixture('true', settings))
                except M.InventoryBlocked:
                    continue
                self.assertIsNot(result.get('task_enabled'), True)

    def test_replay_preserves_xml_hash_and_privacy(self):
        raw = fixture('true', '<Enabled>true</Enabled>').replace(b'</Task>', b'<Actions><Exec><Command>PRIVATE_PATH</Command></Exec></Actions></Task>')
        first = M.task_summary(raw)
        self.assertEqual(first, M.task_summary(raw))
        self.assertNotIn('PRIVATE_PATH', str(first))
        self.assertIs(first['task_enabled'], True)


if __name__ == '__main__':
    unittest.main()
