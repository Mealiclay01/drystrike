"""Rules that need no Proxmox host. Run: python3 -m unittest discover tests"""
import os, signal, sys, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import drystrike as d

T = {"began": 0, "cut": 30, "back": 60, "end": 90}


def visits(slow=(), dead=(), page=":80/"):
    out = []
    for n, t in enumerate(range(2, 90, 2)):
        hang = any(a <= t < b for a, b in dead)
        ms = 4000 if any(a <= t < b for a, b in slow) else 20
        out.append({"p": page, "n": n, "t": t, "ms": 10000 if hang else ms, "status": None if hang else 200,
                    "error": "no answer in time" if hang else ""})
    return out


def flight(probes=None, events=(), states=None, tasks=(), named=None, hits=0):
    states = states if states is not None else [{"t": t, "state": {"a.service": "running"}, "restarts": {"a.service": 0}} for t in range(3, 90, 3)]
    return {**T, "probes": visits() if probes is None else probes, "events": list(events), "states": states, "tasks": list(tasks),
            "named": named or {}, "hits": hits}


def web(host, times, method="POST", path="/x"):
    out = []
    for t in times:
        out += [{"kind": "syn", "host": host, "port": 443, "t": t},
                {"kind": "http", "host": host, "port": 443, "method": method, "path": path, "t": t, "sent_credentials": False}]
    return out


PROBES = [{"id": ":80/"}]


def judge(target, hit, control):
    return d.judge(target, hit, [control, control], PROBES)


class Pages(unittest.TestCase):
    def test_healthy(self):
        self.assertEqual(d.judge_page(flight(), ":80/")["result"], "")

    def test_down_and_back(self):
        r = d.judge_page(flight(visits(dead=[(30, 66)])), ":80/")
        self.assertEqual((r["result"], r["after_s"], r["back_s"]), ("down", 0, 6))

    def test_slow_without_return(self):
        r = d.judge_page(flight(visits(slow=[(40, 99)])), ":80/")
        self.assertEqual((r["result"], r["after_s"], r["back_s"]), ("slow", 10, None))

    def test_broken_before_the_cut_is_not_judged(self):
        self.assertIsNone(d.judge_page(flight(visits(dead=[(0, 99)])), ":80/"))

    def test_one_bad_visit_is_no_damage(self):
        self.assertEqual(d.judge_page(flight(visits(dead=[(40, 42)])), ":80/")["result"], "")

    def test_visit_still_open_at_the_end_is_unanswered(self):
        v = visits(dead=[(30, 80)]) + [{"p": ":80/", "n": 99, "t": 85}]
        self.assertIsNone(d.judge_page(flight(v), ":80/")["back_s"])

    def test_page_that_stumbles_without_a_cut_proves_nothing(self):
        bad = flight(visits(dead=[(40, 50)]), web("x.example", [40]), hits=3)
        self.assertEqual(judge("x.example", bad, bad)["pages"], [])


class Services(unittest.TestCase):
    def states(self, change):
        return [{"t": t, "state": {"a.service": change(t)}, "restarts": {"a.service": 0}} for t in range(3, 90, 3)]

    def test_failed_for_good(self):
        r, = d.judge_services(flight(states=self.states(lambda t: "failed" if t > 40 else "running")), [flight(), flight()])
        self.assertEqual((r["became"], r["after_s"], r["back_s"]), ("failed", 12, None))

    def test_same_without_a_cut_is_ignored(self):
        f = flight(states=self.states(lambda t: "failed" if t > 40 else "running"))
        self.assertEqual(d.judge_services(f, [flight(), f]), [])
        self.assertEqual(d.steady([flight(), f]), (set(), {"a.service"}))

    def test_crash_loop_is_restarts_unless_it_stays_down(self):
        states = [{"t": t, "state": {"a.service": "auto-restart" if 40 < t < 50 else "running"}, "restarts": {"a.service": 2 * (t > 40)}}
                  for t in range(3, 90, 3)]
        r = judge("x.example", flight(states=states, hits=2), flight())
        self.assertEqual((r["result"], r["services"][0]["restarts"]), ("RESTARTS", 2))
        for s in states:
            s["state"]["a.service"] = "auto-restart" if s["t"] > 40 else "running"
        self.assertEqual(judge("x.example", flight(states=states, hits=2), flight())["result"], "DOWN")

    def test_parse(self):
        text = ("a.service loaded active running A\nb.service loaded failed failed B\n==\nweb|running|Up 2 minutes (unhealthy)\n==\n"
                "Id=a.service\nNRestarts=2\n\nNRestarts=0\nId=b.service\n")
        self.assertEqual(d.parse_state(text), ({"a.service": "running", "b.service": "failed", "container web": "unhealthy"},
                                               {"a.service": 2, "b.service": 0}))
        self.assertEqual(d.parse_state("==\n==\n"), ({}, {}))


class Actions(unittest.TestCase):
    control = flight(events=web("mail.example", range(5, 90, 5)) + web("chat.example", range(6, 90, 5)))

    def test_side_effect_and_unsent(self):
        early, late = range(5, 30, 5), range(65, 90, 5)
        hit = flight(events=web("mail.example", [*early, *late]) + web("chat.example", [*early, *late]), hits=9)
        r = judge("mail.example", hit, self.control)
        self.assertEqual(r["result"], "SIDE EFFECT")
        self.assertEqual([(s["host"], s["during"], s["back_s"]) for s in r["side"]], [("chat.example", 0, 5)])
        self.assertEqual([u["host"] for u in r["unsent"]], ["mail.example"])
        self.assertFalse(r["said_so"])
        self.assertEqual(r["score"]["R2"], 5)

    def test_small_differences_in_big_numbers_are_noise(self):
        many = [t / 2 for t in range(60, 170)]
        r = judge("mail.example", flight(events=web("mail.example", many[4:]), hits=1), flight(events=web("mail.example", many)))
        self.assertEqual((r["unsent"], r["result"]), ([], "NO EFFECT SEEN"))

    def test_not_called_is_not_tested(self):
        self.assertEqual(judge("mail.example", flight(events=self.control["events"]), self.control)["result"], "NOT TESTED")

    def test_no_effect(self):
        r = judge("other.example", flight(events=self.control["events"], hits=4), self.control)
        self.assertEqual((r["result"], r["score"]["C"], r["score"]["R"]), ("NO EFFECT SEEN", 1, 1))

    def test_dns_takes_names_but_not_addresses(self):
        self.assertTrue(d.in_scope(d.DNS, "a.example"))
        self.assertFalse(d.in_scope(d.DNS, "10.0.0.5"))
        self.assertTrue(d.in_scope(d.ALL, "10.0.0.5"))


class Report(unittest.TestCase):
    def test_untested_targets_are_not_counted_as_harmless(self):
        control = flight(events=web("a.example", range(5, 90, 5)))
        ok, never = judge("a.example", flight(events=control["events"], hits=3), control), judge("b.example", flight(events=control["events"]), control)
        text = d.report({"source": 1, "hostname": "x", "mode": "silent", "cut": 30, "after": 30, "every": 2, "pages": [":80/"],
                         "broken_before": [], "skipped": [], "problems": [], "strikes": [ok, never]})
        self.assertIn("None of the 1 tested targets did visible damage during the test. 1 more could not be tested.", text)


class Room(unittest.TestCase):
    def test_copies_that_fit(self):
        self.assertEqual(d.room_for(1024, "MemTotal: 1 kB\nMemAvailable:    5242880 kB\n"), 4)
        self.assertEqual(d.room_for(8192, "MemAvailable:    5242880 kB\n"), 0)


class Stopping(unittest.TestCase):
    def test_second_signal_does_not_break_the_cleanup(self):
        old = {s: signal.getsignal(s) for s in d.g.STOP_SIGNALS}
        try:
            d.stop_once()
            with self.assertRaises(KeyboardInterrupt):
                signal.raise_signal(signal.SIGINT)
            for s in d.g.STOP_SIGNALS:
                signal.raise_signal(s)  # must do nothing now
        finally:
            for s, h in old.items():
                signal.signal(s, h)


class Untrusted(unittest.TestCase):
    """Names come from inside the clone and end up in firewall lines, commands and reports."""

    def test_targets(self):
        f = flight(events=[{"kind": "syn", "host": h, "port": 1, "t": 1} for h in
                           ("ok.example", "10.0.0.5", "bad name", "a;reboot", "$(id)", "x\ny", "-rf", "0.0.0.0")])
        self.assertEqual(sorted(d.find_targets(f)), ["10.0.0.5", "ok.example"])

    def test_rules_never_contain_the_name(self):
        for mode in ("silent", "refuse"):
            self.assertNotIn("evil", " ".join(d.rules("evil.example", mode, "w")))
            self.assertIn(d.PIN, " ".join(d.rules("evil.example", mode, "w")))
        self.assertIn("ip daddr 10.0.0.5 ", d.rules("10.0.0.5", "silent", "w")[0])

    def test_pattern_is_literal(self):
        self.assertTrue(d.pattern("a.b-c.example").startswith(r"a\.b-c\.example|"))


if __name__ == "__main__":
    unittest.main()
