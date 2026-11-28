"""Offline checks of the native trial recorder with a small synthetic transcript."""
import copy
import unittest

from paired_worker import CORE, audit_schedule, native_region, trial_orders


class Schedule(unittest.TestCase):
    def test_only_the_prebound_call_is_between_ticks(self):
        events = []
        def tick():
            events.append("tick")
            return len(events)
        def native(*args):
            events.append(("native", args))
            return 0
        self.assertEqual(native_region(native, (11, 22), tick), (0, 2))
        self.assertEqual(events, ["tick", ("native", (11, 22)), "tick"])
        events.clear()
        self.assertEqual(native_region(native, (11, 22)), (0, None))
        self.assertEqual(events, [("native", (11, 22))])
        with self.assertRaises(ValueError):
            native_region(native, (), lambda: 1)

    def test_non_balanced_trials_are_invalid(self):
        for n in (0, 1, 3):
            with self.assertRaises(ValueError):
                trial_orders(n)
        orders = trial_orders(30)
        self.assertEqual(orders.count(("remu", "unicorn")), 15)
        self.assertEqual(orders.count(("unicorn", "remu")), 15)

    def test_a_duplicate_order_or_wrong_second_state_is_rejected(self):
        row = dict(profile="criterion", shape="Hot", mapped_sha256="page", initial={"rax": 0},
                   after=[{"rax": 3}, {"rax": 6}])
        states = [dict(rax=n, memory_sha256="page") for n in (0, 3, 6)]
        pairs = [dict(workload="criterion/Hot", order=list(order), starts_per_engine=2,
                      states=[dict(remu=s.copy(), unicorn=s.copy()) for s in states]) for order in trial_orders(2)]
        base = dict(schema="remu64.native-pair-qualification.v1", engine={"core_sha256": CORE},
                    timed=False, speed_ratios={}, pairs=pairs, unclocked_campaign=[])
        contract = {"workloads": [row]}
        self.assertEqual(audit_schedule(base, contract, False)["native_starts"], 8)
        for kind in ("order", "state", "missing", "extra", "fake-speed", "campaign"):
            doc = copy.deepcopy(base)
            if kind == "order":
                doc["pairs"][1]["order"].reverse()
            elif kind == "state":
                doc["pairs"][1]["states"][2]["remu"]["rax"] ^= 1
            elif kind == "missing":
                doc["pairs"].pop()
            elif kind == "extra":
                doc["pairs"] *= 2
            elif kind == "fake-speed":
                doc["speed_ratios"] = {"criterion/Hot": 1}
            else:
                doc["unclocked_campaign"] = [1]
            with self.assertRaises(ValueError):
                audit_schedule(doc, contract, False)
