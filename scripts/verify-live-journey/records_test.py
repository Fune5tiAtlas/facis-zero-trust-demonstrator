#!/usr/bin/env python3
"""records.py on a good set of records, then on the same set with one thing wrong: each must fail its check."""
import contextlib, hashlib, io, json, tempfile, unittest
from pathlib import Path

import records

RUN, AGAIN, LAST, B1, B2 = "run-1", "run-2", "journey-last-1", "a5" * 32, "b6" * 32
REPORT, CALLER, AT = RUN + "-read-report", "spiffe://a/participant", "10.0.0.1:8085"


FROM, TO = '2027-01-01T10:03:00.1Z', '2027-01-01T10:03:00.9Z'


def t(s): return f"2027-01-01T10:{s}Z"
def line(at, **r): return f"{t(at)} {json.dumps(r)}"
def channel(at, binding, role, peer): return line(at, role=role, decision="established", reason="mutual_attestation", peer=peer, binding=binding)
def envoy(at, start, role, **r): return line(at, method="POST", path="/demo", status=200, role=role, time=t(start), **r)
def decision(at, seq): return line(at, kind="decision", run_id="g", seq=seq, payload={"state": "allowed", "caller_spiffe_id": CALLER})
def resource(at, id, client="reader"): return line(at, msg="protected resource request completed", requestId=id, client_id=client)
def used(at, token): return line(at, msg="upstream token substituted", token_id=token)


def good():
    digest = hashlib.sha256(bytes.fromhex(B1)).hexdigest()
    return {
        "store": ["%s plain text" % t("00:01"), line("00:24.98", msg="upstream token acquired", route="r", token_id="T1"),
                  line("00:24.981", msg="explicit acquisition activated", requestId=RUN + "-acquire-route", route="r", token_id="T1"), used("00:25.725", "T1"), used("03:00.5", "T2")],
        "guard": [decision("00:25.727", 1), decision("03:00.5", 2)],
        "participant": [line("00:25.75", msg="participant demo request completed", requestId=REPORT), line("03:00.6", msg="participant demo request completed", requestId=LAST)],
        "resource": [resource("00:25.748", REPORT), resource("03:00.55", LAST)],
        "b-gateway": [envoy("00:35", "00:25.524", "egress:zone-a", request_id=REPORT), envoy("03:10", "03:00.3", "egress:zone-a", request_id=LAST)],
        "a-entry": [envoy("00:27", "00:25.590", "ingress", request_id="x", upstream=AT), envoy("03:10", "03:00.4", "ingress", request_id="y", upstream=AT)],
        "b-channel": [channel("00:25.584", B1, "egress", "spiffe://zone-a/gateway"), channel("03:00.35", B2, "egress", "spiffe://zone-a/gateway")],
        "a-channel": [channel("00:25.585", B1, "ingress", "spiffe://zone-b/gateway"),
                      line("00:25.5849", kind="channel_state", run_id="gw", seq=1, payload={"state": "attested", "detail": f"binding_sha256={digest} peer=spiffe://zone-b/gateway"}),
                      channel("03:00.36", B2, "ingress", "spiffe://zone-b/gateway")],
        "run": {"runId": RUN, "steps": [{}, {}, {}, {}, {"requestId": "gw/1"}, {"requestId": "g/1"}, {"at": t("00:25.871")}]},
        "refused": {"runId": AGAIN, "startedAt": t("01:34.297"), "finishedAt": t("01:46.472")},
        "reports": [{"id": REPORT, "sent": t("00:25.202376595"), "answered": t("00:25.834815762"), "status": 200}, {"id": LAST, "sent": t("03:00.1"), "answered": t("03:00.9"), "status": 200}],
    }


def failures(s, two=True):
    with tempfile.TemporaryDirectory() as d:
        raw, out = Path(d, "raw"), Path(d, "out")
        raw.mkdir(), out.mkdir()
        for n in ("store", "guard", "participant", "resource") + (("b-gateway", "a-entry", "b-channel", "a-channel") if two else ()):
            (raw / n).write_text("\n".join(s[n]) + "\n")
        (out / "run.json").write_text(json.dumps({"run": s["run"]}))
        (out / "run-revoked.json").write_text(json.dumps({"run": s["refused"]}))
        (out / "peer-reports.jsonl").write_text("".join(json.dumps(r) + "\n" for r in s["reports"]))
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            code = records.main([raw, out, "reader", CALLER, LAST, FROM, TO] + ([AT] if two else []))
        found = [l.split()[1] for l in text.getvalue().splitlines() if l.startswith("FAIL")]
        assert bool(found) == bool(code)
        return found


class Records(unittest.TestCase):
    def test_good(self):
        self.assertEqual(failures(good()), [])
        self.assertEqual(failures(good(), two=False), [])

    def test_wrong(self):
        def put(name, i, *lines): return lambda s: s[name].__setitem__(slice(i, i + 1), lines)
        def add(name, *lines): return lambda s: s[name].extend(lines)
        def cut(name): return lambda s: s[name].pop()
        for label, check, change in [
            ("the token used only after the answer", "7", put("store", 3, used("00:26", "T1"))),
            ("the token used first by another call, its replacement by the report", "7", put("store", 3, used("00:25.3", "T1"), used("00:25.725", "T2"))),
            ("another token on the report", "7", put("store", 3, used("00:25.725", "T2"))),
            ("another request at the resource meanwhile", "7", add("resource", resource("00:25.6", "other"))),
            ("the Participant's own client", "7", put("resource", 0, resource("00:25.748", REPORT, "participant"))),
            ("another decision meanwhile", "6", add("guard", decision("00:25.6", 9))),
            ("a channel from before the report", "P2", add("b-channel", channel("00:10", B2, "egress", "spiffe://zone-a/gateway"))),
            ("the report on a kept channel, one opened by someone else", "P2", add("a-channel", channel("00:10", B2, "ingress", "spiffe://zone-b/gateway"))),
            ("another request through zone B's gateway before the answer", "P2", add("b-gateway", envoy("00:35", "00:25.3", "egress:zone-a", request_id="other"))),
            ("the event of another channel", "P3", lambda s: s["a-channel"].__setitem__(1, s["a-channel"][1].replace("binding_sha256=", "binding_sha256=0"))),
            ("the entry's request from just before the sending", "P4", put("a-entry", 0, envoy("00:27", "00:25.202", "ingress", upstream=AT))),
            ("an entry record without the request's start", "the", put("a-entry", 0, line("00:25.6", method="POST", path="/demo", status=200, upstream=AT))),
            ("the entry's request for another service", "P4", put("a-entry", 0, envoy("00:27", "00:25.59", "ingress", upstream="10.0.0.9:1"))),
            ("a channel half a millisecond into the refused run", "P5", add("a-channel", line("01:34.2975", decision="refused", reason="x"))),
            ("a report of the refused run", "9", add("participant", line("01:40", msg="participant demo request completed", requestId=AGAIN + "-read-report"))),
            ("a token used in the refused run", "9", add("store", used("01:40", "T1"))),
            ("a resource log that stops early", "9", cut("resource")), ("a store log that stops early", "9", cut("store")),
            ("a channel log that stops early", "P5", cut("b-channel")), ("an entry log that stops early", "P5", cut("a-entry")),
            ("a record cut short", "the", add("store", t("01:40") + ' {"msg": "upstream tok')),
            ("an empty log", "9", lambda s: s["guard"].clear()),
            ("an acquisition of another request whose ID begins the same", "7", lambda s: s["store"].__setitem__(2, s["store"][2].replace("-acquire-route", "-acquire-route-retry"))),
            ("a resource request whose ID begins the same", "7", put("resource", 0, resource("00:25.748", REPORT + "-retry"))),
            ("no token ID at all", "7", lambda s: s.update(store=[l.replace('"T1"', '""') for l in s["store"]])),
            ("zone B's gateway before the sending", "P1", put("b-gateway", 0, envoy("00:35", "00:20", "egress:zone-a", request_id=REPORT))),
            ("a denial in the refused run, logged after it", "9", add("guard", line("01:46.473", ts=t("01:46.4719"), kind="decision", payload={"state": "denied"}))),
            ("a channel in the refused run's last millisecond", "P5", add("a-channel", channel("01:46.4721", B2, "ingress", "spiffe://zone-b/gateway"))),
            ("a channel in the refused run that only its event dates there", "P5", add("a-channel", channel("01:46.474", B2, "ingress", "spiffe://zone-b/gateway"),
                line("01:46.474", ts=t("01:46.4719"), kind="channel_state", run_id="gw", seq=2, payload={"state": "attested"}))),
            ("another caller's decision in place of the last report's", "9", put("guard", 1, line("02:30", kind="decision", payload={"state": "denied", "caller_spiffe_id": "x"}))),
            ("the refused run's token step begun", "9", add("store", line("01:40", msg="route retired", request_id=AGAIN + "-retire-fixture-token"))),
            ("two channels for the last report, one seen at each end", "P5", put("b-channel", 1, channel("03:00.35", "c7" * 32, "egress", "spiffe://zone-a/gateway"))),
            ("the last report refused at the entry", "P5", put("a-entry", 1, line("03:10", method="POST", path="/demo", status=503, role="ingress", time=t("03:00.4"), upstream=AT))),
            ("no time for the answer", "7", lambda s: s["run"]["steps"][6].clear()),
        ]:
            with self.subTest(label):
                s = good()
                change(s)
                self.assertIn(check, failures(s))

    def test_answer_in_the_same_millisecond(self):
        s = good()
        s["resource"][0], s["run"]["steps"][6]["at"] = resource("00:25.7481", REPORT), t("00:25.748")
        self.assertEqual(failures(s, two=False), [])

    def test_later_channel_is_not_the_refused_runs(self):
        s = good()
        s["a-channel"].append(channel("02:30", B2, "ingress", "spiffe://zone-b/gateway"))
        self.assertEqual(failures(s), [])


if __name__ == "__main__":
    unittest.main()
