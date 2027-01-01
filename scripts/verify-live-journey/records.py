#!/usr/bin/env python3
"""What the services and gateways recorded of a live journey, checked against the run ORCE showed.

    records.py RAW EVIDENCE CLIENT CALLER LAST FROM TO [PARTICIPANT]

RAW holds the logs as `kubectl logs --timestamps` gave them, from just before the browser's first action:
store, guard, participant, resource, and on two zones b-gateway, b-channel, a-channel, a-entry. EVIDENCE
holds run.json, run-revoked.json and, on two zones, peer-reports.jsonl; the records checked are copied there.
CLIENT is the client of the run's route, CALLER the Participant, LAST a report sent after everything else,
between FROM and TO, which every log must hold: only then does a log that lacks something say that it did not happen. PARTICIPANT
is the Participant's address, given on two zones. Prints PASS or FAIL lines. Exit: 0 when all pass.
Test: python3 scripts/verify-live-journey/records_test.py
"""
import calendar, hashlib, json, re, sys, time
from pathlib import Path


UTC = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z")
MS = 999_999   # ORCE and Envoy cut their times to the millisecond: the true one is up to this much later


def ns(at):
    """An RFC 3339 time in UTC, as nanoseconds: the records differ in their number of digits."""
    m = UTC.fullmatch(at)
    if not m:
        raise ValueError(f"not a UTC time: {at!r}")
    return calendar.timegm(time.strptime(m[1], "%Y-%m-%dT%H:%M:%S")) * 10**9 + int((m[2] or "").ljust(9, "0"))


def records(path):
    """The JSON records of a log. ns is when it happened, by the producer where it says so; logged, by the node. A record cut short is an error."""
    found = []
    for line in Path(path).read_text().splitlines():
        at, _, text = line.partition(" ")
        if text.startswith("{"):
            r = json.loads(text)
            own = r.get("time", r.get("ts"))
            found.append({"at": at, **r, "ns": ns(own if isinstance(own, str) and UTC.fullmatch(own) else at), "logged": ns(at)})
    return found


def checks(raw, out, client, caller, last, last_from, last_to, participant=None):
    raw, out, two = Path(raw), Path(out), participant is not None
    log = {n: records(raw / n) for n in ["store", "guard", "participant", "resource"] + (["b-gateway", "b-channel", "a-channel", "a-entry"] if two else [])}
    run, refused = (json.loads((out / f).read_text())["run"] for f in ("run.json", "run-revoked.json"))
    report, again = run["runId"] + "-read-report", refused["runId"]

    def keep(name, found):
        (out / name).write_text("".join(json.dumps({k: v for k, v in r.items() if k not in ("ns", "logged")}) + "\n" for r in found))
        return found

    def within(name, start, end, test):
        return [r for r in log[name] if test(r) and (start <= r["ns"] <= end or start <= r["logged"] <= end)]
    def sole(found, start, end): return len(found) == 1 and start <= found[0]["ns"] <= end
    def says(text): return lambda r: r.get("msg") == text
    def names(r, id): return id in r.values()   # a field that is the ID, not one that contains it
    substituted, served, asked = says("upstream token substituted"), says("protected resource request completed"), says("participant demo request completed")
    def decided(r): return r.get("kind") == "decision"
    def opened(r): return r.get("decision") == "established"
    def post(r): return r.get("method") == "POST" and r.get("path") == "/demo"

    # The run's own time: from its token's activation to the answer it shows.
    token = [r for r in log["store"] if says("explicit acquisition activated")(r) and names(r, run["runId"] + "-acquire-route")]
    start, end = (token[0]["ns"], ns(run["steps"][6]["at"]) + MS) if len(token) == 1 and run["steps"][6].get("at") else (1, 0)
    sent = None
    if two:
        sent = [r for r in map(json.loads, (out / "peer-reports.jsonl").read_text().splitlines()) if r["id"] == report]
        left = [r for r in log["b-gateway"] if names(r, report)]
        keep("b-gateway.jsonl", left)
        once = len(sent) == 1 and sent[0]["status"] == 200
        yield "P1 zone B's caller sent the run's report once, through its zone gateway, and was answered 200", \
            once and len(left) == 1 and post(left[0]) and left[0].get("status") == 200 and ns(sent[0]["sent"]) < ns(left[0]["time"]) <= ns(sent[0]["answered"])
        start, end = (max(start, ns(sent[0]["sent"])), min(end, ns(sent[0]["answered"]))) if once else (1, 0)
        # The attested gateway of zone B was replaced just before, so no earlier channel can carry the report:
        # the first channel opened since then is opened by it, and nothing else was sent before its answer.
        a, b = (keep(n + ".jsonl", within(n, 0, end, opened)) for n in ("a-channel", "b-channel"))
        before = [r for r in log["b-gateway"] if str(r.get("role", "")).startswith("egress") and ns(r["time"]) <= end]
        yield "P2 the report opened the channel it went through: the only one, and the only request, since zone B's attested gateway was replaced; mutually attested, one binding in both zones' records", \
            sole(a, start, end) and sole(b, start, end) and a[0]["binding"] == b[0]["binding"] and len(a[0]["binding"]) == 64 \
            and a[0]["reason"] == b[0]["reason"] == "mutual_attestation" and a[0]["peer"] == "spiffe://zone-b/gateway" and b[0]["peer"] == "spiffe://zone-a/gateway" \
            and len(before) == 1 and before == left
        shown = keep("channel-event.json", [r for r in log["a-channel"] if r.get("kind") == "channel_state" and f"{r['run_id']}/{r['seq']}" == run["steps"][4].get("requestId")])
        yield "P3 the channel the run shows is that one: zone A's own event, with the digest of the same binding", \
            len(shown) == 1 and len(a) == 1 and shown[0]["payload"]["state"] == "attested" and shown[0]["payload"]["detail"] == \
            f"binding_sha256={hashlib.sha256(bytes.fromhex(a[0]['binding'])).hexdigest()} peer=spiffe://zone-b/gateway"
        # The entry names requests itself. Its own start of the request, in whole milliseconds, must be past the sending.
        entry = keep("a-entry.jsonl", [r for r in log["a-entry"] if post(r) and ns(r["time"]) <= end])
        yield "P4 zone A's entry took one report until the answer, after it was sent, for the Participant, and answered 200", \
            len(entry) == 1 and ns(entry[0]["time"]) > start and entry[0]["status"] == 200 and entry[0]["upstream"] == participant

    for name in ("participant", "resource"):
        yield f"5 the record of the {name} names the run's report call", any(names(r, report) for r in log[name])
    decision = keep("decision.json", within("guard", start, end, decided))
    yield "6 the decision shown is the guard's own event and its only one while the report was out: allowed, for the Participant", \
        sole(decision, start, end) and f"{decision[0]['run_id']}/{decision[0]['seq']}" == run["steps"][5].get("requestId") \
        and decision[0]["payload"]["state"] == "allowed" and decision[0]["payload"]["caller_spiffe_id"] == caller
    keep("token.jsonl", [{k: r.get(k) for k in ("at", "msg", "route", "token_id")} for r in log["store"] if "token_id" in r or "route" in r])
    used, resource = within("store", start, end, substituted), within("resource", start, end, served)
    keep("resource.jsonl", resource)
    # The store does not name the request. One substitution and one request at the resource in that time: this report's.
    yield "7 the token acquired in the run is the one put on the report's call: the store's only substitution while the report was out, and the resource's only request", \
        sole(used, start, end) and len(token) == 1 and bool(token[0]["token_id"]) and used[0]["token_id"] == token[0]["token_id"] and sole(resource, start, end) and names(resource[0], report)
    yield "7 the resource verified that route's token for the report: its client, not the Participant's own", \
        len(resource) == 1 and resource[0].get("client_id") == client

    lo, hi, after, until = ns(refused["startedAt"]), ns(refused["finishedAt"]) + MS, ns(last_from), ns(last_to)
    called = [n for n, test in (("store", substituted), ("guard", decided), ("participant", asked), ("resource", served)) if within(n, lo, hi, test)]
    called += [n for n in ("store", "participant", "resource") if any(again + s in json.dumps(r) for r in log[n] for s in ("-retire-fixture-token", "-acquire-route", "-read-report"))]
    reached = all(any(names(r, last) for r in log[n]) for n in ("participant", "resource")) \
        and sole(within("store", after, until, substituted), after, until) \
        and sole(within("guard", after, until, lambda r: decided(r) and r["payload"].get("caller_spiffe_id") == caller), after, until)
    yield "9 no token or report call of the refused run reached a service, and each log holds the report sent after it", lo < hi < after and not called and reached
    if two:
        channels = [r for n in ("a-channel", "b-channel") for r in within(n, lo, hi, lambda r: "decision" in r or r.get("kind") == "channel_state")]   # the event has the gateway's own time
        keep("channels-of-refused.jsonl", channels)
        requests = [r for n, role in (("b-gateway", "egress"), ("a-entry", "")) for r in log[n] if post(r) and str(r.get("role", "")).startswith(role) and lo <= ns(r["time"]) <= hi]   # any in those milliseconds
        reached = any(names(r, last) for r in log["b-gateway"]) and any(post(r) and after < ns(r["time"]) <= until and r["status"] == 200 and r["upstream"] == participant for r in log["a-entry"]) \
            and bool(set.intersection(*({r["binding"] for r in within(n, after, until, opened)} for n in ("a-channel", "b-channel"))))
        yield "P5 the refused run sent no report from zone B and opened no channel, and each gateway's log holds the report sent after it", \
            lo < hi < after and not channels and not requests and reached and again not in (out / "peer-reports.jsonl").read_text()


def main(args):
    failed = False
    try:
        for label, ok in checks(*args):
            failed |= not ok
            print("PASS " if ok else "FAIL ", label)
    except (OSError, ValueError, KeyError, TypeError, IndexError) as e:   # a record that cannot be read proves nothing
        print("FAIL ", f"the records could not be read: {type(e).__name__}: {e}")
        failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
