"""Behavioral controls. All ticks, counters and native intervals in this file are synthetic."""
import copy
import unittest

from paired_timing import Busy, Window, collect_hot, states_digest, summarize
from windows_load import contenders


class Timing(unittest.TestCase):
    def test_lock_holder_only_exempts_its_launcher_chain(self):
        procs = {11: ('python.exe', 10), 10: ('xtask.exe', 9), 9: ('cargo.exe', 1),
                 21: ('cargo.exe', 9), 22: ('rustc.exe', 21), 1: ('system', 0)}
        self.assertEqual(contenders(procs, 11, 10), [(21, 'cargo.exe'), (22, 'rustc.exe')])
        with self.assertRaises(ValueError):
            contenders(procs, 11, 21)

    def test_admission_and_sampling(self):
        # 10 million CPU ticks/sec/core, four logical cores.
        def sample(ns, own=0, foreign=0, builders=()):
            total = ns * 4 // 100
            return dict(ns=ns, total=total, idle=total-own-foreign, own=own, builders=list(builders))
        def window(readings):
            return Window(iter(readings).__next__, lambda _: None)
        sec = 1_000_000_000
        admission = [sample(i*5*sec) for i in range(10)]
        with self.assertRaises(Busy):
            window([sample(0, builders=[(9, "rustc.exe")])]).admit()
        with self.assertRaises(Busy):
            window([sample(0), sample(5*sec, foreign=6_000_000)]).admit()
        for tail in (sample(46*sec, foreign=4_000_000), sample(46*sec, builders=[(8, 'cargo.exe')])):
            w = window(admission + [tail]); w.admit()
            with self.assertRaises(Busy):
                w.checkpoint()
        # Own work is not external load. An unobservable campaign must not pass.
        w = window(admission + [sample(46*sec, own=10_000_000)])
        w.admit(); w.checkpoint(final=True)
        self.assertEqual(len(w.observations), 11)
        w = window(admission + [sample(45*sec+10_000_000)])
        w.admit()
        with self.assertRaises(Busy):
            w.checkpoint(final=True)

    def test_schedule_state_noise_and_separate_passes(self):
        class Guard:
            def __init__(self): self.checks = []
            def admit(self): self.admitted = True
            def checkpoint(self, final=False): self.checks.append(final)
        g = Guard(); ticks = []
        def one(order, clock):
            self.assertTrue(g.admitted)
            ticks.append(clock)
            trial = dict(workload="criterion/Hot", order=list(order), starts_per_engine=2, states=[])
            if clock is not None:
                trial["intervals"] = [dict(remu=20, unicorn=60), dict(remu=50, unicorn=25)]
            return trial
        clock = object()
        rows = collect_hot(one, g, clock, [])
        self.assertEqual(ticks, [None]*2+[clock]*30)
        self.assertEqual(len(g.checks), 32); self.assertTrue(g.checks[-1])
        report = summarize(rows, states_digest([]))
        self.assertEqual(report["first"]["median_peer_over_remu"], 3)
        self.assertEqual(report["reused"]["median_peer_over_remu"], 0.5)
        for change in ('order','count','clock','repeat','warmup','state'):
            bad = copy.deepcopy(rows)
            if change=='order': bad[2]['order'].reverse()
            if change=='count': bad.pop()
            if change=='clock': bad[3]['intervals'][1]['remu']=True
            if change=='repeat': bad[2]['index']=1
            if change=='state': bad[-1]['states_sha256']='nope'
            if change=='warmup': bad[0]['intervals']=[{}]
            with self.assertRaises(ValueError): summarize(bad, states_digest([]))
        with self.assertRaises(ValueError):
            collect_hot(one, Guard(), clock, [{'unexpected': True}])
        class Reject(Guard):
            def checkpoint(self, final=False): raise Busy("load", [])
        with self.assertRaises(Busy) as before: collect_hot(one, Reject(), clock, [])
        self.assertEqual(before.exception.clocked_pairs, 0)
        class Late(Guard):
            def checkpoint(self, final=False):
                super().checkpoint(final)
                if len(self.checks) == 5: raise Busy("new competing build", [])
        with self.assertRaises(Busy) as after: collect_hot(one, Late(), clock, [])
        self.assertEqual(after.exception.clocked_pairs, 3)

class CLI(unittest.TestCase):
    def test_busy_host_prevents_both_preflight_and_clocked_work(self):
        import contextlib
        import io
        import json
        from unittest.mock import patch
        import paired_worker as worker
        for flag in ['--check-host', '--measure-hot']:
            with self.subTest(flag=flag):
                stdout = io.StringIO()
                sample = dict(ns=0,total=1,idle=1,own=0,builders=[(17,'rustc.exe')])
                with patch.object(worker, 'reader', return_value=lambda:sample, create=True), \
                     patch.object(worker.platform, 'machine', return_value='AMD64'), \
                     patch.object(worker.sys, 'platform', 'win32'), \
                     patch.object(worker.C, 'sizeof', return_value=8), \
                     patch.object(worker.sys, 'argv', ['paired_worker', flag]), \
                     patch.dict(worker.os.environ, {}, clear=True), \
                     patch.object(worker, 'build_bridge', side_effect=AssertionError("started a build")), \
                     patch('time.perf_counter_ns', side_effect=AssertionError("started timing")), \
                     contextlib.redirect_stdout(stdout):
                    self.assertEqual(worker.main(), 75)
                doc = json.loads(stdout.getvalue())
                self.assertEqual(doc['status'], 'not_measured')
                self.assertEqual(doc['speed_ratios'], {})
                self.assertEqual(doc['clocked_pairs'], 0)
                self.assertEqual(doc['load'][0]['builders'], [[17,'rustc.exe']])

    def test_recheck_does_not_trust_reported_rates_or_load(self):
        import paired_worker as w
        row = dict(profile='criterion',shape='Hot',count=100000,mapped_sha256='page',
                   initial={'rax':0},after=[{'rax':3},{'rax':6}])
        states = [dict(remu=dict(s,memory_sha256='page'),unicorn=dict(s,memory_sha256='page'))
                  for s in [row['initial'],*row['after']]]
        def one(order, tick):
            pair = dict(workload='criterion/Hot',order=list(order),starts_per_engine=2,states=states)
            if tick is not None: pair['intervals']=[dict(remu=17,unicorn=51),dict(remu=50,unicorn=25)]
            return pair
        observations = [dict(ns=i*1_000_000_000,total=i*40_000_000,idle=i*40_000_000,
                             own=0,builders=[]) for i in [*range(0,46,5),*range(46,78)]]
        window = Window(iter(observations).__next__, lambda _:None)
        rows = collect_hot(one,window,object(),states)
        clean = dict(schema='remu64.native-hot-timing.v1',timed=True,workload='criterion/Hot',
                     unit='ns',clock='perf_counter_ns',instruction_count=100000,
                     qualification=dict(schema='remu64.native-pair-qualification.v1',timed=False,
                         speed_ratios={},engine={'core_sha256':w.CORE},tracked_changes=False,
                         reference_sha256='ref',pairs=[one(o,None) for o in w.trial_orders(2)],
                         unclocked_campaign=[]),samples=rows,load=observations,
                     summary=summarize(rows,states_digest(states)))
        audit = lambda d:w.audit_hot(d,'ref',{'workloads':[row]})
        self.assertEqual(audit(clean)['reused']['median_peer_over_remu'],0.5)
        # A synthetic receipt can be replayed without opening a native library;
        # replay must not be mistaken for authentication or a new measurement.
        import contextlib
        import io
        import json
        from unittest.mock import patch
        stdout=io.StringIO()
        with patch.object(w.sys, 'argv', ['paired_worker','--verify-hot','fixture.json']), \
             patch.object(w, 'reference', return_value=('ref',{'workloads':[row]},{})), \
             patch.object(w, 'read_bounded', return_value=json.dumps(clean).encode()), \
             patch.object(w, 'qualify', side_effect=AssertionError("loaded native code")), \
             contextlib.redirect_stdout(stdout):
            self.assertEqual(w.main(), 0)
        doc=json.loads(stdout.getvalue())
        self.assertFalse(doc['origin_authenticated'])
        self.assertEqual(doc['verified_summary'],clean['summary'])
        for key in ['rate','load','workload','secondstate','partial','impossible_elapsed']:
            doc=copy.deepcopy(clean)
            if key=='rate': doc['summary']['first']['median_peer_over_remu']=99
            if key=='load': doc['load'][-1]['idle']-=5_000_000
            if key=='workload': doc['instruction_count']=0
            if key=='secondstate': doc['qualification']['pairs'][0]['states'][2]['remu']['rax']+=1
            if key=='partial': doc['load'].pop(1)
            if key=='impossible_elapsed':
                doc['samples'][2]['intervals'][0]['remu']=2_000_000_000
                doc['summary']=summarize(doc['samples'],states_digest(states))
            with self.assertRaises((ValueError,Busy)): audit(doc)
