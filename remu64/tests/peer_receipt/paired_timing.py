"""Admission and reduction for one balanced criterion/Hot public-call campaign."""
import hashlib
import json
import statistics

ENGINES = ("remu", "unicorn")
SECOND = 1_000_000_000


class Busy(RuntimeError):
    def __init__(self, why, observations):
        super().__init__(why)
        self.observations = observations
        self.clocked_pairs = 0


class Window:
    """Nine quiet admission windows, then check competing work outside each pair."""
    def __init__(self, read, sleep):
        self.read = read
        self.sleep = sleep
        self.observations = []
        self.start = None

    def take(self):
        sample = self.read()
        self.observations.append(sample)
        if sample["builders"]:
            raise Busy("competing build process", self.observations)
        return sample

    def check_load(self, a, b, subtract_worker):
        total, idle, own = (b[k]-a[k] for k in ("total", "idle", "own"))
        if total <= 0 or not 0 <= idle <= total or not 0 <= own <= total:
            raise Busy("unusable CPU counters", self.observations)
        busy = max(0, total-idle-(own if subtract_worker else 0))
        if 100*busy > 2*total:
            raise Busy("CPU load above the 2% ceiling", self.observations)

    def admit(self):
        last = self.take()
        for _ in range(9):
            self.sleep(5)
            now = self.take()
            if not 5*SECOND <= now["ns"]-last["ns"] <= 7*SECOND:
                raise Busy("admission sample gap", self.observations)
            self.check_load(last, now, False)
            last = now
        self.start = len(self.observations)-1

    def checkpoint(self, final=False):
        prev = self.observations[-1]
        now = self.take()
        if self.start is None or not 0 < now["ns"]-prev["ns"] <= 2*SECOND:
            raise Busy("campaign observation gap", self.observations)
        if any(now[k] < prev[k] for k in ("total", "idle", "own")):
            raise Busy("CPU counters moved backwards", self.observations)
        # GetSystemTimes has coarse accounting: do not judge a single tiny
        # pair on one tick. Use overlapping windows and check every endpoint.
        for past in reversed(self.observations[self.start:-1]):
            if now["ns"]-past["ns"] >= SECOND//4:
                self.check_load(past, now, True)
                break
        else:
            if final:
                raise Busy("campaign too short to observe external load", self.observations)
        if final:
            self.check_load(self.observations[self.start], now, True)


def states_digest(states):
    return hashlib.sha256(json.dumps(states, sort_keys=True).encode()).hexdigest()


def collect_hot(one_pair, window, tick, expected_states):
    window.admit()
    expected_hash = states_digest(expected_states)
    trials = []
    for phase, count in (("warmup", 2), ("sample", 30)):
        for i in range(count):
            order = ENGINES if i%2 == 0 else ENGINES[::-1]
            trial = one_pair(order, None if phase == "warmup" else tick)
            if (trial["workload"] != "criterion/Hot" or states_digest(trial["states"]) != expected_hash
                    or trial["order"] != list(order) or trial["starts_per_engine"] != 2):
                raise ValueError("fixed Hot trial state or schedule differs")
            row = dict(phase=phase, index=i, order=list(order), states_sha256=expected_hash)
            if "intervals" in trial:
                row["intervals"] = trial["intervals"]
            trials.append(row)
            try:
                window.checkpoint(final=phase == "sample" and i == count-1)
            except Busy as exc:
                exc.clocked_pairs = i+1 if phase == "sample" else 0
                raise
    return trials


def summarize(trials, expected_digest):
    """One ratio per completed pair per start; no ratio of unpaired totals."""
    if len(trials) != 32:
        raise ValueError("incomplete paired campaign")
    for n, row in enumerate(trials):
        warm = n < 2
        i = n if warm else n-2
        order = list(ENGINES if i%2 == 0 else ENGINES[::-1])
        expected = dict(phase="warmup" if warm else "sample", index=i, order=order, states_sha256=expected_digest)
        if type(row.get("index")) is not int or {k:v for k,v in row.items() if k!="intervals"} != expected:
            raise ValueError("unexpected pair index or order")
        if warm:
            if "intervals" in row:
                raise ValueError("warmups must be unclocked")
            continue
        intervals = row.get("intervals")
        if not isinstance(intervals, list) or len(intervals) != 2:
            raise ValueError("expected first and reused native intervals")
        for pair in intervals:
            if (not isinstance(pair, dict) or set(pair) != set(ENGINES)
                    or any(type(v) is not int or not 0 < v <= 2*SECOND for v in pair.values())):
                raise ValueError("expected positive integer nanoseconds for each engine")
    out = {}
    for index, name in enumerate(("first", "reused")):
        ratios = [r["intervals"][index]["unicorn"]/r["intervals"][index]["remu"] for r in trials[2:]]
        out[name] = dict(pairs=len(ratios), median_peer_over_remu=statistics.median(ratios),
                         median_remu_ns=statistics.median(r["intervals"][index]["remu"] for r in trials[2:]),
                         median_unicorn_ns=statistics.median(r["intervals"][index]["unicorn"] for r in trials[2:]),
                         remu_first_median=statistics.median(ratios[::2]),
                         unicorn_first_median=statistics.median(ratios[1::2]))
    return out
