"""Week 3 - performance benchmark of the detection engine (synthetic, in memory).

    python tests/benchmark.py                 # sizes 10k, 50k, 200k, 500k events
    python tests/benchmark.py 20000 100000    # custom sizes

For each size: generate N events (normal activity + the 5 injected incidents),
time every rule (S01..S05) and the evidence step, check that the 5 incidents are still found.
"""
import json, os, random, sys, time
from datetime import datetime, timedelta

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "Python"))
import detect_suspicious as d

EXPECTED = {("S01", "RH_ADMIN"), ("S02", "INF_BENALI"), ("S03", "INF_BENALI"),
            ("S04", "DR_ALAMI"), ("S05", "RH_ADMIN")}
USERS = {"DR_ALAMI": ["PATIENTS", "DOSSIERS_MEDICAUX", "CONSULTATIONS", "MEDECINS"],
         "INF_BENALI": ["PATIENTS", "CONSULTATIONS"], "RH_ADMIN": ["MEDECINS"]}


def ev(ts, user, action, obj="", rc=0, fga=False, sql=""):
    return {"ts": ts, "user": user, "action": action, "obj": obj, "rc": rc,
            "schema": "HC" if obj else "", "fga": fga, "sql_text": sql}


def workday(i, base):
    """i-th working day (Mon-Fri) counted from base."""
    d, k = base, 0
    while True:
        if d.weekday() < 5:
            if k == i:
                return d
            k += 1
        d += timedelta(days=1)


SESSIONS_PER_DAY = 60          # constant activity rate: events/day does not grow with N


def generate(n, seed=42):
    rnd = random.Random(seed)
    base = datetime(2026, 12, 1)                             # Tuesday
    events, k = [], 0
    while len(events) < n:                                  # normal activity, working hours, Mon-Fri
        day = workday(k // SESSIONS_PER_DAY, base)
        k += 1
        t0 = day + timedelta(hours=rnd.randint(8, 16), minutes=rnd.randint(0, 59), seconds=rnd.randint(0, 59))
        u = rnd.choice(list(USERS))
        events.append(ev(t0, u, "LOGON"))
        t = t0
        for _ in range(rnd.randint(2, 6)):
            t += timedelta(seconds=rnd.randint(20, 300))
            events.append(ev(t, u, "SELECT", rnd.choice(USERS[u])))
        events.append(ev(t + timedelta(minutes=1), u, "LOGOFF"))
    # incidents (same as tests/make_synthetic_audit.py)
    t = base + timedelta(days=1, hours=14, minutes=5)
    events += [ev(t + timedelta(seconds=40 * k), "RH_ADMIN", "LOGON", rc=1017) for k in range(5)]
    events.append(ev(t + timedelta(minutes=4), "RH_ADMIN", "LOGON"))
    events.append(ev(base + timedelta(days=1, hours=2, minutes=17), "INF_BENALI", "LOGON"))
    t = base + timedelta(days=2, hours=10)
    events += [ev(t + timedelta(seconds=30 * k), "INF_BENALI", "SELECT", "DOSSIERS_MEDICAUX", rc=942) for k in range(2)]
    t = base + timedelta(days=2, hours=15)
    for k in range(60):
        events.append(ev(t + timedelta(seconds=5 * k), "DR_ALAMI", "SELECT", "PATIENTS"))
        events.append(ev(t + timedelta(seconds=5 * k), "DR_ALAMI", "SELECT", "PATIENTS", fga=True,
                         sql="SELECT cin, nom FROM hc.patients"))
    t = base + timedelta(days=2, hours=16)
    events.append(ev(t, "RH_ADMIN", "CREATE USER", sql="CREATE USER BACKDOOR IDENTIFIED BY ***"))
    events.append(ev(t + timedelta(seconds=20), "RH_ADMIN", "SYSTEM GRANT", sql="GRANT DBA TO BACKDOOR"))
    events.sort(key=lambda e: e["ts"])
    return events


def bench(n, cfg):
    events = generate(n)
    timings, findings = {}, []
    for rule in d.RULES:
        t = time.perf_counter()
        findings += rule(events, cfg)
        timings[rule.__name__[:3].upper()] = time.perf_counter() - t
    t = time.perf_counter()
    d.add_evidence(findings, events)
    timings["EVID"] = time.perf_counter() - t
    detected = {(f["rule"], f["user"]) for f in findings if f["severity"] != "LOW"}
    return len(events), timings, EXPECTED <= detected, len(detected - EXPECTED)


def attack_stress(cfg, n_events=200_000, bursts=(200, 1000, 3000)):
    """Worst case for S01: a long brute-force campaign = thousands of failed-logon bursts."""
    print(f"\nS01 stress ({n_events} normal events + brute-force bursts of 4 failures, 20 min apart)")
    base = datetime(2026, 12, 2, 3, 0, 0)
    for nb in bursts:
        events = generate(n_events)
        for k in range(nb):
            t = base + timedelta(minutes=20 * k)
            events += [ev(t + timedelta(seconds=10 * j), "RH_ADMIN", "LOGON", rc=1017) for j in range(4)]
        events.sort(key=lambda e: e["ts"])
        t = time.perf_counter()
        out = d.s01_failed_logons(events, cfg)
        print(f"  {nb:>5} bursts -> {len(out):>5} findings in {time.perf_counter() - t:7.3f}s")


if __name__ == "__main__":
    sizes = [int(a) for a in sys.argv[1:] if a.isdigit()] or [10_000, 50_000, 200_000, 500_000]
    cfg = json.load(open(d.DEFAULT_CONFIG, encoding="utf-8"))
    cols = ["S01", "S02", "S03", "S04", "S05", "EVID"]
    print(f"{'events':>9} | " + " | ".join(f"{c:>7}" for c in cols) + f" | {'TOTAL':>7} | {'ev/s':>9} | 5/5 | FP")
    for n in sizes:
        total_ev, tm, ok, fp = bench(n, cfg)
        tot = sum(tm.values())
        print(f"{total_ev:>9} | " + " | ".join(f"{tm[c]:>6.3f}s" for c in cols)
              + f" | {tot:>6.3f}s | {total_ev / tot:>9.0f} | {'OK ' if ok else 'NO '} | {fp}")
    attack_stress(cfg)
