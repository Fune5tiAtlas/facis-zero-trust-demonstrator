#!/usr/bin/env python3
"""Cross-checks one Participant run of kind.sh from its producer to the browser.

  crosswalk.py EVID ENTRY_FILE RUN SERVED_ID REFUSED_ID

Reads EVID/producer.jsonl (container log lines), ENTRY_FILE (the central entry's zone-b.jsonl),
EVID/bridge-events.jsonl (/v2/events from 0 as the ORCE pod reads it) and EVID/browser-*.json (the
rows the page showed). Writes EVID/event-ID-crosswalk.tsv and EVID/producer-forwarder.jsonl, prints
PASS/FAIL lines and exits with the number of failures."""
import json, os, sys

evid, entry_file, run, served, refused = sys.argv[1:6]
def jsonl(path):
    try:
        return [json.loads(l) for l in open(path) if l.strip().startswith("{")]
    except OSError:
        return []

producer = [e for e in jsonl(os.path.join(evid, "producer.jsonl")) if e.get("run_id") == run]
bridge = {e["seq"]: e for e in jsonl(os.path.join(evid, "bridge-events.jsonl")) if e.get("run_id") == run}
entry = {}
for req in jsonl(entry_file):
    for rl in req.get("resourceLogs", []):
        attrs = {a["key"]: a["value"].get("stringValue") for a in rl["resource"].get("attributes", [])}
        for sl in rl.get("scopeLogs", []):
            for lr in sl.get("logRecords", []):
                body = lr.get("body", {}).get("stringValue", "")
                if body.startswith("{"):
                    try:
                        ev = json.loads(body)
                    except ValueError:
                        continue
                    if ev.get("run_id") == run:
                        entry[ev["seq"]] = (ev, attrs)
browser = {}
for role in ("operator", "observer"):
    try:
        rows = json.load(open(os.path.join(evid, f"browser-{role}.json")))["history"]
    except (OSError, ValueError, KeyError):
        rows = []
    browser[role] = {int(r[0]): r for r in rows if r and r[0].isdigit()}

fails = 0
def check(ok, text):
    global fails
    fails += not ok
    print(("PASS  " if ok else "FAIL  ") + text)

cols = ["seq", "producer_ts", "phase", "state", "reason_code", "correlation_id", "in_entry_file", "entry_stamp",
        "entry_zone", "entry_namespace", "in_bridge", "browser_operator", "browser_observer"]
with open(os.path.join(evid, "event-ID-crosswalk.tsv"), "w") as tsv, open(os.path.join(evid, "producer-forwarder.jsonl"), "w") as pf:
    tsv.write("\t".join(cols) + "\n")
    for e in producer:
        s, p = e["seq"], e["payload"]
        ev, attrs = entry.get(s, (None, {}))
        b = bridge.get(s)
        def shown(role):
            r = browser[role].get(s)
            return "yes" if r and r[4] == p["state"] and r[6] == e.get("correlation_id") and r[1] == e["ts"] else "no"
        row = [s, e["ts"], p.get("detail", ""), p["state"], p.get("reason_code", ""), e.get("correlation_id", ""),
               "yes" if ev == e else "no", attrs.get("ztd.source", ""), attrs.get("zone", ""), attrs.get("k8s.namespace.name", ""),
               "yes" if b == e else "no", shown("operator"), shown("observer")]
        tsv.write("\t".join(str(c) for c in row) + "\n")
        pf.write(json.dumps({"producer": e, "entry_resource": attrs or None, "bridge": b}, separators=(",", ":")) + "\n")

def stages(pred):
    """seqs of producer events matching pred that reached entry, bridge and both browsers unchanged."""
    out = []
    for e in producer:
        if pred(e):
            s = e["seq"]
            ok = entry.get(s, (None,))[0] == e and bridge.get(s) == e and all(
                browser[r].get(s) and browser[r][s][4] == e["payload"]["state"] and browser[r][s][6] == e.get("correlation_id") for r in browser)
            out.append((s, ok))
    return out

def phase(detail, state, corr):
    return lambda e: e["payload"].get("detail") == detail and e["payload"]["state"] == state and e.get("correlation_id") == corr

check(len(producer) > 0, f"the Participant wrote {len(producer)} IF-01 v2 events under run {run}")
check(all(a.get("ztd.source") == "collector" and a.get("zone") == "zone-b" and a.get("k8s.namespace.name") == "ztd-m3"
          for _, a in entry.values()) and len(entry) == len(producer),
      f"the entry's zone-b file holds {len(entry)} of them, each stamped ztd.source=collector, zone zone-b, namespace ztd-m3")
for name, pred in (("registration registered", phase("registration", "registered", run)),
                   ("status ready", phase("status", "ready", run)),
                   ("request success under " + served, phase("request", "success", served)),
                   ("request unavailable under " + refused, phase("request", "unavailable", refused))):
    got = stages(pred)
    check(len(got) == 1 and got[0][1], f"{name}: producer -> entry file -> bridge -> operator and observer browser (seq {[s for s, _ in got]})")
check(not any(e.get("correlation_id") == refused and e["payload"]["state"] == "success" for e in producer + list(bridge.values()))
      and not any(r[6] == refused and r[4] == "success" for b in browser.values() for r in b.values()),
      f"no success event under the refused request {refused} at the producer, the bridge or the browser")
want = [e["seq"] for e in producer][-50:]
for role in browser:
    check(sorted(browser[role]) == want, f"the {role}'s browser lists the run's last {len(want)} events, sequence {want[0] if want else '-'}..{want[-1] if want else '-'}")
sys.exit(fails)
