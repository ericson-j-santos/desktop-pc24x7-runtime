import unittest
from pathlib import Path
from unittest.mock import patch
import qualify_ollama_recovery_binding as q

SHA='a'*40
ENV={'GITHUB_ACTIONS':'true','GITHUB_REPOSITORY':q.REPO,'GITHUB_REF':q.REF,'GITHUB_RUN_ATTEMPT':'1','GITHUB_RUN_ID':'123','GITHUB_SHA':SHA}

class NativeQualificationTests(unittest.TestCase):
    def request(self,**kw):
        return q.request_for(kw.get('phase','bind'),kw.get('env',ENV),kw.get('host',q.HOST),kw.get('os_name','nt'),kw.get('head',SHA),q.verify_package())
    def test_scope_exact(self):
        self.assertEqual(self.request()['runtime_sha'],SHA)
        for k,v in [('GITHUB_RUN_ATTEMPT','2'),('GITHUB_REPOSITORY','other'),('GITHUB_REF','refs/heads/main'),('GITHUB_SHA','b'*40),('GITHUB_RUN_ID','abc')]:
            with self.subTest(key=k),self.assertRaises(q.QualificationBlocked):self.request(env=dict(ENV,**{k:v}))
    def test_host_and_phase_negative(self):
        for kw in [dict(phase='infer'),dict(os_name='posix'),dict(host='other'),dict(head='b'*40)]:
            with self.subTest(kw=kw),self.assertRaises(q.QualificationBlocked):self.request(**kw)
    def test_exact_package(self):
        self.assertEqual(len(q.verify_package()),64)
        with patch.dict(q.MODULE_HASHES,{'native_recovery_ports.py':'0'*64}):
            with self.assertRaises(q.QualificationBlocked):q.verify_package()
    def test_binding_does_not_touch_reserved_marker_or_model(self):
        seen=[]
        def forbidden(*a):seen.append(a);raise AssertionError('effect forbidden')
        ports=(lambda:((1,2),('acl',3)),forbidden,forbidden,forbidden,OSError,lambda:True)
        first=q.qualify(self.request(),'bind',ports);second=q.qualify(self.request(phase='readback'),'readback',ports)
        self.assertEqual(first['root_fingerprint'],second['root_fingerprint'])
        self.assertTrue(first['live_marker_present']);self.assertTrue(first['replay_verified'])
        self.assertEqual(seen,[]);self.assertFalse(first['resume_authorized']);self.assertFalse(first['operational_acceptance'])
    def test_scope_drift_blocks(self):
        count=[0]
        def snapshot():
            count[0]+=1
            return (1,2) if count[0]<5 else (1,3)
        def forbidden(*a):raise AssertionError('effect forbidden')
        with self.assertRaises(Exception):q.qualify(self.request(),'bind',(snapshot,forbidden,forbidden,forbidden,OSError,lambda:False))
    def test_non_native_cli_fails_without_native_import(self):
        with patch.object(q.os,'name','posix'),patch.object(q,'native_root_ports',side_effect=AssertionError):
            self.assertEqual(q.main(),2)

if __name__=='__main__':unittest.main()
