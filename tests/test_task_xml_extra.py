import hashlib
import unittest
from test_task_xml_regression import M, NS, fixture

class TaskXmlExtra(unittest.TestCase):
    def test_structure_and_value(self):
        valid = fixture('true', '<Enabled>true</Enabled>')
        cases = [
            valid.replace(b'<Task ', b'<Other ').replace(b'</Task>', b'</Other>'),
            valid.replace(NS.encode(), b'urn:other'),
            valid.replace(b'<Settings><Enabled>true</Enabled></Settings>', b''),
            valid.replace(b'</Settings>', b'</Settings><Settings><Enabled>true</Enabled></Settings>'),
            valid.replace(b'<Enabled>true</Enabled></Settings>', b'<Enabled xmlns="urn:other">true</Enabled></Settings>'),
            valid.replace(b'<Enabled>true</Enabled></Settings>', b'<Enabled>true<X/></Enabled></Settings>'),
            valid.replace(b'<Enabled>true</Enabled></Settings>', b'<Wrapper><Enabled>true</Enabled></Wrapper></Settings>'),
            valid.replace(b'<Enabled>true</Enabled></Settings>', b'<Enabled>1</Enabled></Settings>'),
            valid.replace(b'<Enabled>true</Enabled></Settings>', b'<Enabled>TRUE</Enabled></Settings>'),
            valid.replace(b'<Enabled>true</Enabled></Settings>', b'<Enabled/></Settings>'),
            b'<Task', b' ' * 65537,
        ]
        for i, raw in enumerate(cases):
            with self.subTest(case=i):
                with self.assertRaises(M.InventoryBlocked):
                    M.task_summary(raw)
    def test_unavailable(self):
        self.assertEqual(M.task_summary(None), {'query_status': 'unavailable_or_not_registered'})
    def test_namespaced_utf16_and_hash(self):
        raw = fixture('false', '<Enabled>true</Enabled>').decode().encode('utf-16')
        result = M.task_summary(raw)
        self.assertIs(result['task_enabled'], True)
        self.assertEqual(result['xml_sha256'], hashlib.sha256(raw).hexdigest())
    def test_original_fixture(self):
        raw = fixture('true', '<Enabled>true</Enabled>').replace(b'<Enabled>true</Enabled><Repetition>', b'<Repetition>')
        result = M.task_summary(raw)
        self.assertIs(result['task_enabled'], True)
        self.assertIs(result['interval_is_six_minutes'], True)
        self.assertIs(result['interactive_logon_type'], True)
