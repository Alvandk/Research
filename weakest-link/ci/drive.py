"""Unattended driver: runs the next pending pipeline steps until a time budget runs out.

Each step leaves a marker in $WL_DATA/.state when it finishes. Long steps append their output as they go,
so a step cut off by the budget resumes on the next run. Steps after the frames wait until the OSF
registration (osf.io/8wx7b) is approved and public, so no posture value is collected before it.
Steps that need people (breach linkage review, domain check, notice coding) wait for the completed
files in $WL_DATA/review/. A step that fails three times is held, and later steps that need it wait.

Usage  python3 -m ci.drive --minutes 320
Env    WL_DATA, WL_PSEUDO_KEY
"""
import argparse
import csv
import datetime as dt
import os
import subprocess
import sys
import time

from common import DATA, session

PY = [sys.executable, "-m"]
FR, IN, ST, REV = DATA / "frames", DATA / "inputs", DATA / ".state", DATA / "review"
OSF_REG = "8wx7b"
WINDOW_DAYS = 14

# (name, command, steps it needs, environment it needs, gate)
STEPS = [
    ("usaspending",  PY + ["collect.frames_defense", "usaspending"], [], [], None),
    ("fetch_sam",    PY + ["ci.fetch_inputs", "sam"], [], [], None),
    ("sam_frames",   PY + ["collect.frames_defense", "sam", str(IN / "sam_public_monthly.zip")], ["usaspending", "fetch_sam"], [], None),
    ("fetch_nppes",  PY + ["ci.fetch_inputs", "nppes"], [], [], None),
    ("fetch_cms",    PY + ["ci.fetch_inputs", "cms"], [], [], None),
    ("health_frame", PY + ["collect.frames_health", str(IN / "nppes.zip"), str(IN / "dac.csv"), str(IN / "hospitals.csv")],
                     ["fetch_nppes", "fetch_cms"], [], None),
    ("fetch_mirta",  PY + ["ci.fetch_inputs", "mirta"], [], [], None),
    ("military",     PY + ["collect.military", str(IN / "mirta_boundaries.geojson")], ["health_frame", "fetch_mirta"], [], None),
    ("draw",         PY + ["collect.sample", "draw"], ["sam_frames", "military"], [], None),
    ("drop_inputs",  ["sh", "-c", f"rm -f {IN}/nppes.zip {IN}/sam_public_monthly.zip {IN}/dac.csv"], ["draw"], [], None),
    # Registered 14-day collection window
    ("domains",      PY + ["collect.domains", str(FR / "candidates.csv"), "--workers", "16"], ["draw"], [], "osf"),
    ("extend",       PY + ["collect.sample", "extend"], ["domains"], [], "osf"),
    ("domains_ext",  PY + ["collect.domains", str(FR / "candidates.csv"), "--workers", "16"], ["extend"], [], "osf"),
    ("finalize",     PY + ["collect.sample", "finalize"], ["domains_ext"], [], "osf"),
    ("dns",          PY + ["collect.posture_dns", str(FR / "sample.csv")], ["finalize"], [], "osf"),
    ("rdap",         PY + ["collect.rdap", str(FR / "sample.csv")], ["finalize"], [], "osf"),
    ("ct",           PY + ["collect.exposure", "ct", str(FR / "sample.csv")], ["finalize"], [], "osf"),
    ("resolve",      PY + ["collect.exposure", "resolve", str(FR / "sample.csv")], ["ct", "dns"], [], "osf"),
    ("kev",          PY + ["collect.exposure", "kev", str(FR / "sample.csv")], ["finalize"], [], "osf"),
    ("internetdb",   PY + ["collect.exposure", "internetdb", str(FR / "sample.csv")], ["resolve"], [], "osf"),
    ("score",        PY + ["collect.exposure", "score", str(FR / "sample.csv")], ["internetdb", "kev"], [], "osf"),
    ("dataset",      PY + ["analysis.build_dataset"], ["score", "rdap"], [], "osf"),
    ("t0",           ["sh", "-c", f"mkdir -p {DATA}/analysis && date -u +%F > {DATA}/analysis/T0_DATE"], ["dataset"], [], "osf"),
    # Breach lists (pulled after the window, as in run.sh)
    ("breaches_hhs", PY + ["collect.breaches", "hhs"], ["t0"], [], None),
    ("breaches_ca",  PY + ["collect.breaches", "ca", "--since", "2015-01-01"], ["t0"], [], None),
    # Human review hand-offs: sheets go out through publish/, completed files come back in review/
    ("link_sheet",   ["bash", "run.sh", "link"], ["breaches_hhs", "breaches_ca"], [], None),
    ("review_sheets", PY + ["ci.review", "sheets"], ["link_sheet"], [], None),
    ("precision",    PY + ["ci.review", "precision"], ["review_sheets", "file:domain_check_done.csv"], [], None),
    ("cases",        ["sh", "-c", f'cp {REV}/review_r1.csv {REV}/review_r2.csv {DATA}/link/ && '
                                  f'bash run.sh cases "$(cut -c1-10 {ST}/breaches_hhs.done)"'],
                     ["review_sheets", "file:review_r1.csv", "file:review_r2.csv"], [], None),
    ("analyze",      ["bash", "run.sh", "analyze"], ["cases"], [], None),
    ("coding_sheets", PY + ["ci.review", "coding"], ["analyze"], [], None),
    ("kappa",        PY + ["ci.review", "kappa"], ["coding_sheets", "file:coding_c1_done.csv", "file:coding_c2_done.csv"], [], None),
    ("paper",        ["bash", "run.sh", "paper"], ["analyze", "precision", "kappa"], [], None),
    ("results",      PY + ["ci.review", "results"], ["paper"], [], None),
]
WINDOW = {n for n, *_, g in STEPS if g == "osf"}


def done(name):
    if name.startswith("file:"):
        return (REV / name[5:]).exists()
    return (ST / f"{name}.done").exists()


def fails(name):
    p = ST / f"{name}.fails"
    return int(p.read_text()) if p.exists() else 0


def log(step, status, seconds):
    new = not (ST / "log.csv").exists()
    with (ST / "log.csv").open("a", newline="") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(["utc", "step", "status", "seconds", "code_commit"])
        w.writerow([dt.datetime.now(dt.UTC).isoformat(timespec="seconds"), step, status, round(seconds),
                    os.environ.get("WL_CODE_COMMIT", "")])


def osf_approved():
    try:
        r = session().get(f"https://api.osf.io/v2/registrations/{OSF_REG}/", timeout=30)
        a = r.json()["data"]["attributes"] if r.status_code == 200 else {}
        return bool(a.get("public")) and not a.get("pending_registration_approval") and not a.get("withdrawn")
    except Exception:
        return False


MAX_PARALLEL = 3   # independent steps run side by side; dependencies keep the order
# CPU- and memory-heavy steps run one at a time
HEAVY = {"sam_frames", "health_frame", "military", "draw", "score", "dataset", "analyze", "paper"}


def ready_steps(notes, held, state, running=()):
    out = []
    for name, cmd, needs, env, gate in STEPS:
        if done(name) or name in running:
            continue
        if fails(name) >= 3:
            held.add(name)
            continue
        if not all(done(n) for n in needs):
            files = [n[5:] for n in needs if n.startswith("file:") and not done(n)]
            if files and all(done(n) for n in needs if not n.startswith("file:")):
                notes.append(f"[wait] {name}: needs review/{', review/'.join(files)}")
            continue
        missing = [e for e in env if not os.environ.get(e)]
        if missing:
            notes.append(f"[skip] {name}: {', '.join(missing)} not set")
            continue
        if gate == "osf":
            if state.get("osf") is None:
                state["osf"] = osf_approved()
            if not state["osf"]:
                notes.append(f"[wait] {name}: OSF registration {OSF_REG} is not approved and public yet")
                continue
        out.append((name, cmd))
    return out


def finish(name, rc, seconds, held):
    if rc == 0:
        (ST / f"{name}.done").write_text(dt.datetime.now(dt.UTC).isoformat() + "\n")
        (ST / f"{name}.fails").unlink(missing_ok=True)
        log(name, "done", seconds)
        print(f"[done] {name}", flush=True)
        return True
    (ST / f"{name}.fails").write_text(str(fails(name) + 1))
    log(name, f"failed rc={rc}", seconds)
    print(f"[fail] {name} rc={rc} (attempt {fails(name)} of 3)", flush=True)
    if fails(name) >= 3:
        held.add(name)
    return False


# Downloads that a restore from the slim backup leaves out: fetch again if a later step still needs them
REFETCH = {"fetch_sam": (IN / "sam_public_monthly.zip", ["sam_frames"]),
           "fetch_nppes": (IN / "nppes.zip", ["health_frame"]),
           "fetch_cms": (IN / "dac.csv", ["health_frame"])}


def main():
    for step, (path, users) in REFETCH.items():
        if done(step) and not path.exists() and not all(done(u) for u in users):
            (ST / f"{step}.done").unlink()
    ap = argparse.ArgumentParser()
    ap.add_argument("--minutes", type=float, default=320)
    a = ap.parse_args()
    ST.mkdir(parents=True, exist_ok=True)
    end = time.monotonic() + a.minutes * 60
    state, held, running, tried = {}, set(), {}, set()
    notes = []
    while True:
        notes = []
        ready = [r for r in ready_steps(notes, held, state, running) if r[0] not in tried]
        heavy_busy = any(n in HEAVY for n in running)
        for name, cmd in ready:
            if len(running) >= MAX_PARALLEL:
                break
            if name in HEAVY and heavy_busy:
                continue
            left = end - time.monotonic()
            if left < 60:
                break
            if name in WINDOW and not (ST / "window_start").exists():
                (ST / "window_start").write_text(dt.date.today().isoformat() + "\n")
            print(f"[run ] {name} (budget left {left / 60:.0f} min)", flush=True)
            running[name] = (subprocess.Popen(cmd), time.monotonic())
            heavy_busy = heavy_busy or name in HEAVY
        if not running:
            break
        time.sleep(2)
        for name in list(running):
            proc, t = running[name]
            rc = proc.poll()
            if rc is not None:
                del running[name]
                if not finish(name, rc, time.monotonic() - t, held):
                    tried.add(name)      # retried on the next run
        if running and time.monotonic() > end:
            for name, (proc, t) in running.items():
                proc.kill()
                proc.wait()
                log(name, "budget", time.monotonic() - t)
                print(f"[stop] {name} paused by the time budget; it resumes next run")
            (ST / "status").write_text("work\n")
            return
    if notes:
        print("\n".join(notes))
    if (ST / "window_start").exists() and (ST / "t0.done").exists():
        start = dt.date.fromisoformat((ST / "window_start").read_text().strip())
        t0 = dt.date.fromisoformat((ST / "t0.done").read_text()[:10])
        print(f"collection window: {start} to {t0} ({(t0 - start).days} days; registered limit {WINDOW_DAYS})")
    # status tells the workflow whether to start the next run straight away
    if all(done(n) for n, *_ in STEPS):
        status = "complete"
    elif tried or ready_steps([], set(), state):
        status = "work"
    elif held:
        status = "held"
    else:
        status = "waiting"
    (ST / "status").write_text(status + "\n")
    if held:
        print(f"[held] {', '.join(sorted(held))} failed 3 times; see the run log. Rerun with retry=<step> once fixed.")
        sys.exit(1)
    if tried:
        print(f"[retry] {', '.join(sorted(tried))} failed this run; retried next run")
    if all(done(n) for n, *_ in STEPS):
        print("all steps complete: results are in publish/results")


if __name__ == "__main__":
    main()
