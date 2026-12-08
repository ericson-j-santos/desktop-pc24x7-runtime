import unittest
from types import SimpleNamespace
from reqsys_ollama_gateway.native_recovery_ports import NativeRecoveryPorts, NativeRecoveryBlocked
from reqsys_ollama_gateway.recovery_activation import RecoveryRequest, RecoveryBlocked
from reqsys_ollama_gateway.capacity_boundary import CapacityBlocked

SHA='a'*40
DIGEST='b'*64
RAW=dict(schema_version=1, action='ollama-capacity-bind-dev', host='DESKTOP-PDQK954', environment='DEV', runtime_sha=SHA, gateway_sha='c'*40, artifact_sha256='d'*64, model_digest=DIGEST, request_id='todo39-native-route-v1', correlation_id='todo39-native-123', idempotency_key='e'*64)

class PortsTests(unittest.TestCase):
    def setUp(self):
        self.current=(('root',1),('shared',2))
        self.calls={'reserve':0,'model':0,'observe':0,'snapshot':0}
        def snapshot():
            self.calls['snapshot']+=1
            return self.current
        def reservation():
            self.calls['reserve']+=1
            raise AssertionError('no live reservation during binding')
        def model():
            self.calls['model']+=1
            raise AssertionError('no model during binding')
        def observe(m):
            self.calls['observe']+=1
            raise AssertionError('no model observation during binding')
        self.req=RecoveryRequest.parse(RAW)
        self.ports=NativeRecoveryPorts(request=self.req,snapshot=snapshot,reservation=reservation,installed_model=model,observe=observe,reservation_error=OSError)
        self.app=SimpleNamespace(state=SimpleNamespace())
    def activate(self,raw=RAW): return self.ports.activate(self.app,raw)
    def test_cold_bind_and_replay_no_model_or_lock(self):
        one=self.activate(); provider=self.app.state.capacity_provider
        two=self.activate(); self.assertEqual(one['status'],'bound'); self.assertEqual(two['status'],'already_bound')
        self.assertIs(provider,self.app.state.capacity_provider)
        self.assertEqual([self.calls[k] for k in ('reserve','model','observe')],[0,0,0])
        self.assertFalse(one['resume_authorized']); self.assertFalse(one['operational_acceptance'])
    def test_wrong_request_rejected(self):
        with self.assertRaises(RecoveryBlocked): self.activate(dict(RAW,runtime_sha='f'*40))
        self.assertFalse(hasattr(self.app.state,'capacity_provider'))
    def test_changed_root_blocks_before_binding(self):
        self.current=(('other',1),('shared',2))
        with self.assertRaises(RecoveryBlocked): self.activate()
        self.assertFalse(hasattr(self.app.state,'capacity_provider'))
    def test_changed_shared_blocks_before_binding(self):
        self.current=(('root',1),('shared',3))
        with self.assertRaises(RecoveryBlocked): self.activate()
    def test_readback_drift_during_bind_rolls_back(self):
        original=self.ports._snapshot
        count=[0]
        def drift():
            count[0]+=1
            return original() if count[0]<4 else ('changed','changed')
        self.ports._snapshot=drift
        with self.assertRaises(RecoveryBlocked):self.activate()
        self.assertIsNone(getattr(self.app.state,'capacity_provider',None))
    def test_existing_binding_not_overwritten(self):
        old=object();self.app.state.capacity_provider=old
        with self.assertRaises(RecoveryBlocked):self.activate()
        self.assertIs(self.app.state.capacity_provider,old)
    def test_replay_root_changed_fails_closed_without_removing_binding(self):
        self.activate();p=self.app.state.capacity_provider;self.current=('drift','drift')
        with self.assertRaises(RecoveryBlocked):self.activate()
        self.assertIs(self.app.state.capacity_provider,p)
    def test_invalid_snapshot_no_ports(self):
        with self.assertRaises(NativeRecoveryBlocked):NativeRecoveryPorts(request=self.req,snapshot=lambda:None,reservation=lambda:None,installed_model=lambda:None,observe=lambda m:None,reservation_error=OSError)

if __name__=='__main__':unittest.main()
