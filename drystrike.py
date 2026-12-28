#!/usr/bin/env python3
"""drystrike - find out which outside service takes your server down, before it does.

It boots sealed copies of a Proxmox container in a fake internet, cuts the
outside services one at a time, gives them back, and measures the damage.
Nothing touches the real server or a real address.

Prototype: unprivileged LXC containers only. Standard library only. Run as root
on the host. The sealed copy and the fake internet come from ghostboot.py.

  drystrike.py recon 105                       which outside services does it use?
  drystrike.py strike 105 --probe 80/checkout  cut each of them and measure
"""
import argparse, collections, http.client, ipaddress, json, multiprocessing, os, pwd, re, signal, socket, ssl
import statistics, subprocess, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import ghostboot as g

DNS, ALL = "DNS", "EVERYTHING"
PIN = "198.19.0.1"         # the target's name always gets this address, so it can be cut
CALM = 1000                # a page may get this many ms slower before it counts as slow
SENT = ("email", "http")   # kinds of action that carry something out of the server


def is_ip(host):
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return False


def in_scope(target, host):
    """Is this host out of reach while the target is cut?"""
    return target == ALL or (target == DNS and not is_ip(host)) or target == host


# ------------------------------------------------------------- the strike
def rules(target, mode, wire):
    """Firewall lines that cut one target inside the fake internet."""
    if target == ALL:
        matches = [""]
    elif target == DNS:
        matches = ["udp dport 53 ", "tcp dport 53 "]
    else:
        matches = [f"ip daddr {target if is_ip(target) else PIN} "]
    out = []
    for m in matches:
        line = f'add rule ip strike cuts iifname "{wire}" {m}'
        if mode == "silent":
            out.append(line + "counter drop")
            continue
        if not m.startswith("udp"):
            out.append(line + "meta l4proto tcp counter reject with tcp reset")
        if not m.startswith("tcp"):
            out.append(line + "counter reject")
    return out


def in_net(*cmd, **k):
    return g.sh("ip", "netns", "exec", g.NS, *cmd, **k)


def cut(target, mode):
    in_net("nft", "-f", "-", stdin="\n".join(rules(target, mode, g.VN)) + "\n")


def give_back():
    """Lift the strike. Returns how many packets it stopped."""
    hits = sum(int(x) for x in re.findall(r"counter packets (\d+)", in_net("nft", "list", "chain", "ip", "strike", "cuts")))
    in_net("nft", "flush", "chain", "ip", "strike", "cuts")
    return hits


# ------------------------------------------------- fake internet with probes
class StrikeNet(g.FakeNet):
    """Ghostboot's fake internet, plus one fixed name and visits to the clone's own pages."""

    def __init__(self, workdir, clone_ip, pin):
        super().__init__(workdir)
        self.clone_ip, self.pin, self.seen_pin = clone_ip, pin, False
        self.results = open(os.path.join(workdir, "probes.jsonl"), "a", buffering=1)

    def fake_ip(self, name):
        if self.pin and name == self.pin:
            with self.lock:
                new, self.seen_pin = not self.seen_pin, True
                self.names[PIN] = name
            return PIN, new
        return super().fake_ip(name)

    def note(self, **r):
        with self.lock:
            self.results.write(json.dumps(r) + "\n")

    def visit(self, p, kind):
        """One request to the clone. Returns the HTTP status, or 0 for a plain connection."""
        if kind == "tcp":
            socket.create_connection((self.clone_ip, p["port"]), p["patience"]).close()
            return 0
        if kind == "https":
            c = http.client.HTTPSConnection(self.clone_ip, p["port"], timeout=p["patience"], context=ssl._create_unverified_context())
        else:
            c = http.client.HTTPConnection(self.clone_ip, p["port"], timeout=p["patience"])
        try:
            c.request(p["method"], p["path"], headers={"Host": p["host"], "User-Agent": "drystrike", "Connection": "close"})
            r = c.getresponse()
            r.read(1 << 20)
            return r.status
        finally:
            c.close()

    def find_kind(self, p):
        for kind in ("http", "https"):
            try:
                self.visit(p, kind)
                return kind
            except (OSError, http.client.HTTPException, ValueError):
                pass
        return "tcp"

    def sample(self, p, n):
        t = time.time()
        self.note(p=p["id"], n=n, t=round(t, 2))
        try:
            status, error = self.visit(p, p["kind"]), ""
        except (OSError, http.client.HTTPException, ValueError) as e:
            status, error = None, "no answer in time" if isinstance(e, TimeoutError) else "refused" if isinstance(e, ConnectionError) else "broken answer"
        self.note(p=p["id"], n=n, t=round(t, 2), ms=round((time.time() - t) * 1000), status=status, error=error)

    def prober(self):
        path = os.path.join(self.dir, "probes.json")
        while os.getuid() == 0 or not os.path.exists(path):  # never before serve() has dropped root
            time.sleep(0.3)
        with open(path) as f:
            probes = json.load(f)
        for p in probes:
            if p["kind"] == "auto":
                p["kind"] = self.find_kind(p)
            self.note(p=p["id"], kind=p["kind"])
        n = 0
        while True:
            n += 1
            for p in probes:
                threading.Thread(target=self.sample, args=(p, n), daemon=True).start()
            time.sleep(probes[0]["every"] if probes else 60)

    def serve(self):
        threading.Thread(target=self.prober, daemon=True).start()
        super().serve()


def plan_probes(a, ports):
    """Pages to visit: what the user asked for, and the front page of every other open port."""
    out = []
    host = a.host or ""

    def add(method, port, path):
        out.append({"id": f"{method + ' ' if method != 'GET' else ''}:{port}{path}", "method": method, "port": port, "path": path,
                    "host": host or "localhost", "kind": "auto", "patience": a.patience, "every": a.every})
    for text in a.probe:
        m = re.fullmatch(r"(?:(GET|POST|PUT|HEAD) )?:?(\d{1,5})(/[!-~]*)?", text.strip())
        if not m or not 0 < int(m[2]) < 65536:
            g.die(f"--probe {text}: use PORT/PATH, for example 80/checkout or 'POST 80/checkout'")
        add(m[1] or "GET", int(m[2]), m[3] or "/")
    asked = {p["port"] for p in out}
    for port in sorted({int(p.rsplit(":", 1)[1]) for p in ports if p.rsplit(":", 1)[1].isdigit()} - asked):
        add("GET", port, "/")
    return out[:20]


# --------------------------------------------------------- inside the clone
STATE = r"""systemctl list-units --type=service --all --plain --no-legend --no-pager 2>/dev/null
echo ==; docker ps -a --format '{{.Names}}|{{.State}}|{{.Status}}' 2>/dev/null
echo ==; systemctl show '*.service' --property=Id,NRestarts 2>/dev/null"""
# How often do the logs name the target? Counted before and after, never copied.
MENTIONS = r"""t=$(mktemp /dev/shm/logs.XXXXXX) || exit 1
{ journalctl -q -b --no-pager -o cat 2>/dev/null
for c in $(docker ps -aq 2>/dev/null); do docker logs "$c" 2>&1; done
find /var/log -xdev -type f -name '*log*' ! -name '*.gz' ! -name '*.xz' ! -path '*/journal/*' -exec cat {} + 2>/dev/null
} > "$t"; for n; do grep -acE -- "$n" "$t"; done; rm -f "$t"
"""
WORDS = {DNS: r"[Rr]esolv|[Rr]esolution|Name or service not known|EAI_AGAIN|ENOTFOUND|no such host",
         ALL: r"unreachable|[Tt]imed out|[Tt]imeout|refused|[Rr]esolv|[Rr]esolution|EAI_AGAIN|ENOTFOUND|ECONN"}


def pattern(target):
    """What a log line must contain to count as naming the target."""
    return WORDS.get(target) or re.escape(target).replace(r"\-", "-") + ("" if is_ip(target) else "|" + re.escape(PIN))


def parse_state(text):
    """{service or container: "running" or what it is instead}, {service: restarts}"""
    units, boxes, shows = (re.split(r"^==\n", text, flags=re.M) + ["", ""])[:3]
    state = {}
    for line in units.splitlines():
        f = line.split()
        if len(f) > 3 and f[0].endswith(".service"):
            state[f[0]] = "running" if f[2:4] == ["active", "running"] else f[3]
    for line in boxes.splitlines():
        name, _, rest = line.partition("|")
        kind, _, status = rest.partition("|")
        if kind:
            state["container " + name] = "unhealthy" if "(unhealthy)" in status else kind
    restarts = {}
    for block in shows.split("\n\n"):
        v = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        if v.get("NRestarts", "").isdigit():
            restarts[v.get("Id")] = int(v["NRestarts"])
    return state, restarts


class Observer(threading.Thread):
    """Watches services from inside the clone and the process count from the host."""

    def __init__(self, a):
        super().__init__(daemon=True)
        self.a, self.states, self.tasks, self.done = a, [], [], threading.Event()

    def look(self):
        t = time.time()
        code, out, _ = g.in_clone(self.a, "sh", "-c", STATE)
        if code == 0 and out.count("==") >= 2:
            state, restarts = parse_state(out)
            self.states.append({"t": round(t, 2), "state": state, "restarts": restarts})

    def run(self):
        due = 0
        while not self.done.wait(1):
            try:
                with open(f"/sys/fs/cgroup/lxc/{self.a.newid}/pids.current") as f:
                    self.tasks.append([round(time.time(), 2), int(f.read())])
            except (OSError, ValueError):
                pass
            if time.time() >= due:
                self.look()
                due = time.time() + 3

    def stop(self):
        self.done.set()
        self.join(20)


def mentions(a, targets):
    if not targets:
        return {}
    _, out, _ = g.in_clone(a, "sh", "-c", MENTIONS, "sh", *map(pattern, targets), timeout=60)
    return {t: int(n) for t, n in zip(targets, out.split()) if n.isdigit()}


# ----------------------------------------------------------------- a flight
def flight(a, src, snap, title, target=None, probes=None, names=(), command=None):
    """One sealed copy, from birth to destruction: warm up, cut the target, give it back.
    Without probes this is the recon flight, which only finds out what to watch and to cut."""
    t0 = time.time()
    say = lambda x: print(f"[{title} {time.time() - t0:3.0f}s] {x}", flush=True)
    recon = probes is None
    net = g.net_opts(src.get("net0", ""))
    ip = net.get("ip", "dhcp")
    if "/" not in ip or "gw" not in net:
        ip, net["gw"] = "10.99.0.2/24", "10.99.0.1"
    clone_ip = ip.split("/")[0]
    run_id = f"drystrike-{int(time.time())}-{os.getpid()}"
    work = tempfile.mkdtemp(prefix="drystrike-")
    os.chmod(work, 0o711)
    path = lambda name: os.path.join(work, name)
    server, watcher, created, volumes, out = None, None, False, [], {}

    def start_probes(plan):
        with open(path("probes.tmp"), "w") as f:
            json.dump(plan, f)
        os.chmod(path("probes.tmp"), 0o644)
        os.rename(path("probes.tmp"), path("probes.json"))
    try:
        created = True
        say(g.make_clone(a, src, snap, run_id, volumes) + " ready")
        g.network_up(net["gw"], clone_ip)
        in_net("sysctl", "-qw", "net.ipv4.icmp_ratelimit=0")  # every refused lookup gets its refusal at once
        # Answers to our own page visits must pass, also while everything is cut.
        in_net("nft", "-f", "-", stdin=f"""
table ip strike {{
  chain cuts {{ }}
  chain pre {{ type filter hook prerouting priority -190; policy accept;
    ct direction reply accept
    jump cuts
  }}
}}
""")
        g.sh("pct", "set", str(a.newid), "--net0", f"name={net.get('name', 'eth0')},bridge={g.BR},ip={ip},gw={net['gw']}",
             *(["--memory", str(a.memory)] if a.memory else []))
        g.make_ca(work)
        os.mkdir(path("certs"))
        nobody = pwd.getpwnam("nobody")
        for name in ("events.jsonl", "probes.jsonl"):
            open(path(name), "w").close()
        for root, ds, fs in os.walk(work):
            for x in ds + fs:
                os.chown(os.path.join(root, x), nobody.pw_uid, nobody.pw_gid)
        pin = target if target and target not in (DNS, ALL) and not is_ip(target) else ""
        server = subprocess.Popen(["ip", "netns", "exec", g.NS, sys.executable, "-I", os.path.abspath(__file__), "_net", work, g.VN,
                                   clone_ip, pin], stdout=subprocess.PIPE, text=True)
        if server.stdout.readline().strip() != "READY":
            raise RuntimeError("fake internet did not start")
        g.sh("pct", "mount", str(a.newid))
        try:
            rootfs = f"/var/lib/lxc/{a.newid}/rootfs"
            with open(path("ca.crt"), "rb") as f:
                inspect = g.write_inside(rootfs, g.BUNDLE, b"\n" + f.read())
            if inspect:
                g.write_inside(rootfs, "/etc/systemd/system.conf.d/ghostboot.conf", g.TRUST.encode(), create=True)
                if any(os.path.lexists(f"{rootfs}{d}/runc") for d in ("/usr/bin", "/usr/sbin")):
                    g.write_inside(rootfs, g.RUNC, g.RUNC_SCRIPT.encode(), create=True, mode=0o755)
        finally:
            g.sh("pct", "unmount", str(a.newid))

        out["began"] = g.power_on(a)
        watcher = Observer(a)
        watcher.start()
        if not recon:
            start_probes(probes)
        say(f"started, warming up for {a.warm}s")
        g.watch(server, a.warm)
        if recon:
            start_probes(plan_probes(a, g.health(a)["open_ports"]))
        before = mentions(a, names)
        out["cut"] = time.time()
        if target:
            say("cut")
            cut(target, a.mode)
        g.watch(server, a.cut)
        if target:
            out["hits"] = give_back()
        out["back"] = time.time()
        after = mentions(a, names)  # reading logs takes a moment, and must not make the strike longer
        if not recon:
            say("given back" if target else "nothing cut, still watching")
            g.watch(server, out["back"] + a.after - time.time())
        if command:
            _, text, err = g.in_clone(a, "sh", "-c", command, timeout=120)
            print("--- command inside the clone\n" + text + err + "---", flush=True)
        out["end"] = time.time()
        watcher.stop()
        out["named"] = {n: after[n] - before[n] for n in after if n in before}
        out["booted"] = g.sh("pct", "status", str(a.newid)).strip().endswith("running")
        out["states"], out["tasks"] = watcher.states, watcher.tasks
        for name in ("events", "probes"):
            with open(path(name + ".jsonl")) as f:
                out[name] = [json.loads(x) for x in f if x.endswith("\n")]
        out["inspect"], out["complete"] = inspect, len(out["events"]) < g.MAX_EVENTS
    finally:
        with g.no_interrupt():
            say("destroying the clone")
            if watcher:
                watcher.stop()
            if created:
                try:
                    if g.config(a.newid).get("description", "").strip().startswith(run_id):
                        if g.config(a.newid).get("lock") == "mounted":  # stopped while preparing the disk
                            g.sh("pct", "unlock", str(a.newid), check=False)
                            g.sh("umount", "-R", f"/var/lib/lxc/{a.newid}/rootfs", check=False)
                        g.sh("pct", "stop", str(a.newid), check=False)
                        g.sh("pct", "destroy", str(a.newid), "--purge")
                    else:
                        print(f"WARNING: {a.newid} does not carry this run's mark, left alone")
                except RuntimeError as e:
                    print("WARNING: clone cleanup:", e)
                try:
                    g.drop_volumes(run_id, volumes)
                except RuntimeError as e:
                    print("WARNING: disk cleanup:", e)
            if server:
                server.kill()
                server.wait()
            g.network_down()
            g.sh("rm", "-rf", "--", work)
    return out


def stop_once():
    """The first Ctrl+C or kill starts the cleanup. A second one must not break it off, or the copies would run on."""
    def stop(*_):
        for s in g.STOP_SIGNALS:
            signal.signal(s, signal.SIG_IGN)
        raise KeyboardInterrupt
    for s in g.STOP_SIGNALS:
        signal.signal(s, stop)


def fly(a, src, snap, jobs):
    """Run the flights, a.parallel at a time, each in its own process and with its own id."""
    fork = multiprocessing.get_context("fork")

    def child(pipe, slot, job):
        a.newid += slot
        g.use_names(a.newid)
        try:
            pipe.send(flight(a, src, snap, **job))
        except (RuntimeError, OSError) as e:
            pipe.send(f"{job['title']}: {e}")
        except KeyboardInterrupt:
            pipe.send(f"{job['title']}: stopped")
    waiting, running, results = list(enumerate(jobs)), {}, {}
    try:
        while waiting or running:
            for slot in range(a.parallel):
                if slot not in running and waiting:
                    n, job = waiting.pop(0)
                    mine, theirs = fork.Pipe(duplex=False)
                    p = fork.Process(target=child, args=(theirs, slot, job))
                    p.start()
                    theirs.close()
                    running[slot] = (p, mine, n)
            for slot, (p, mine, n) in list(running.items()):
                if mine.poll(0.2):
                    try:
                        results[n] = mine.recv()
                    except EOFError:
                        results[n] = "a flight died"
                    p.join()
                    del running[slot]
                    if isinstance(results[n], str):
                        raise RuntimeError(results[n])
    finally:
        with g.no_interrupt():
            for p, _, _ in running.values():
                if p.is_alive():
                    p.terminate()  # the child cleans up its own clone
            for p, _, _ in running.values():
                p.join()
    return [results[n] for n in range(len(jobs))]


# ------------------------------------------------------------- what to cut
def contacts(f, target):
    """How many connections the flight opened to the target."""
    return sum(1 for e in f["events"] if e["kind"] in ("syn", "udp") and in_scope(target, e["host"]))


def find_targets(f):
    """Every outside host the server called, most used first. Names come from the clone, so they are checked."""
    seen = collections.Counter(e["host"] for e in f["events"] if e["kind"] in ("syn", "udp") and e["host"] != "0.0.0.0")
    return [h for h, _ in seen.most_common() if re.fullmatch(r"[a-z0-9_]([a-z0-9._-]{0,250}[a-z0-9])?", h)]


# --------------------------------------------------------------- the damage
def samples(f, probe):
    """Finished visits of one page in order. A visit still open at the end counts as unanswered if it is late."""
    done, opened = {}, {}
    for r in f["probes"]:
        if r["p"] == probe and "n" in r:
            (done if "ms" in r else opened)[r["n"]] = r
    for n, r in opened.items():
        if n not in done and f["end"] - r["t"] > 3:
            done[n] = {**r, "ms": round((f["end"] - r["t"]) * 1000), "status": None, "error": "no answer in time"}
    return [done[n] for n in sorted(done)]


def judge_page(f, probe):
    """Compare a page with itself before the cut. None: it did not work before the cut either."""
    all_ = samples(f, probe)
    calm = [s for s in all_ if (f["began"] + f["cut"]) / 2 <= s["t"] < f["cut"] - 2]
    good = [s for s in calm if s["status"] is not None and s["status"] < 500]
    if len(good) < 2 or len(good) < len(calm) * 0.8:
        return None
    usual = statistics.median(s["ms"] for s in good)

    def bad(s):
        return "down" if s["status"] is None or s["status"] >= 500 else "slow" if s["ms"] > usual + CALM else ""
    during = [s for s in all_ if f["cut"] <= s["t"] < f["back"]]
    later = [s for s in all_ if s["t"] >= f["back"]]
    hurt = [s for s in during if bad(s)]
    r = {"page": probe, "usual_ms": round(usual), "result": "", "visits": len(during), "failed": sum(bad(s) == "down" for s in during)}
    if len(hurt) < 2:
        return r
    r["result"] = "down" if r["failed"] >= 2 else "slow"
    r["after_s"] = round(hurt[0]["t"] - f["cut"], 1)
    r["worst_ms"] = max(s["ms"] for s in hurt)
    r["error"] = collections.Counter(s["error"] or f"error {s['status']}" if bad(s) == "down" else "slow" for s in hurt).most_common(1)[0][0]
    still = [s for s in later if bad(s)]
    if later and bad(later[-1]):
        r["back_s"] = None
    else:
        fine = [s for s in later if not still or s["t"] > still[-1]["t"]]
        r["back_s"] = round(fine[0]["t"] - f["back"], 1) if fine else None
    return r


def steady(controls):
    """Services that ran all the time in both controls, and those that did only sometimes."""
    good, ever = None, set()
    for c in controls:
        calm = [s for s in c["states"] if s["t"] >= c["cut"]] or [{"state": {}, "restarts": {}}]
        ever |= {u for s in calm for u, v in s["state"].items() if v == "running"}
        mine = {u for u in calm[0]["state"] if all(s["state"].get(u) == "running" for s in calm)
                and calm[-1]["restarts"].get(u, 0) == calm[0]["restarts"].get(u, 0)}
        good = mine if good is None else good & mine
    return good, ever - good


def judge_services(f, controls):
    """Services that ran before the cut and stopped or restarted, and did not do that without a cut."""
    before = [s for s in f["states"] if s["t"] < f["cut"]]
    if not before:
        return []
    ran = steady(controls)[0] & {u for u, v in before[-1]["state"].items() if v == "running"}
    out = []
    later = [s for s in f["states"] if s["t"] >= f["cut"]]
    for u in sorted(ran):
        broke = [s for s in later if s["state"].get(u) != "running"]
        restarts = later[-1]["restarts"].get(u, 0) - before[-1]["restarts"].get(u, 0) if later else 0
        if not broke and restarts <= 0:
            continue
        first = broke[0] if broke else next(s for s in later if s["restarts"].get(u, 0) > before[-1]["restarts"].get(u, 0))
        r = {"service": u, "became": broke[0]["state"].get(u, "gone") if broke else "restarted", "restarts": max(0, restarts),
             "after_s": round(max(0, first["t"] - f["cut"]), 1), "back_s": 0}
        if restarts > 0 and r["became"] not in ("failed", "gone"):
            r["became"] = "restarted"  # caught between two starts
        if broke:
            fine = [s for s in later if s["t"] > broke[-1]["t"]]
            r["back_s"] = round(max(0, fine[0]["t"] - f["back"]), 1) if fine else None
        out.append(r)
    return out


def actions(f, start, stop, margin=0):
    return g.summarise([e for e in f["events"] if start + margin <= e["t"] < stop - margin], start)["actions"]


def judge_actions(f, controls, target):
    """Side effects: calls to other, healthy services that stopped. Unsent: work for the target that never left."""
    side, unsent = [], []
    expect = [actions(c, c["cut"], c["back"], 2) for c in controls]
    during, later = actions(f, f["cut"], f["back"]), actions(f, f["back"], f["end"])
    for k in sorted(set(expect[0]).intersection(*expect[1:])):
        v = expect[0][k]
        if in_scope(target, v["host"]) or v["kind"] not in ("http", "email", "raw", "tls_refused"):
            continue
        usual, now = min(e[k]["count"] for e in expect), during.get(k, {"count": 0})["count"]
        if now == 0 or (usual >= 4 and now < usual / 2):
            side.append({"host": v["host"], "port": v["port"], "kind": v["kind"], "what": v["what"], "usual": usual, "during": now,
                         "back_s": later[k]["first_seconds"] if k in later else None})
    whole = [actions(c, c["cut"], c["end"]) for c in controls]
    mine = actions(f, f["cut"], f["end"])
    for k in sorted(set(whole[0]).intersection(*whole[1:])):
        v = whole[0][k]
        if not in_scope(target, v["host"]) or v["kind"] not in SENT or v["what"].startswith(("GET ", "HEAD ")):
            continue
        usual, now = min(w[k]["count"] for w in whole), mine.get(k, {"count": 0})["count"]
        if now == 0 or now < min(usual - 1, usual * 0.8):
            unsent.append({"host": v["host"], "kind": v["kind"], "what": v["what"], "usual": usual, "sent": now})
    return side, unsent


def pile_up(f, controls):
    """Work that hangs shows as a growing number of processes and threads."""
    top = lambda x, a, b: max((n for t, n in x["tasks"] if a <= t < b), default=0)
    before, during = top(f, (f["began"] + f["cut"]) / 2, f["cut"]), top(f, f["cut"], f["back"])
    usual = max(top(c, c["cut"], c["back"]) for c in controls)
    return {"before": before, "during": during} if during > max(before, usual) + 10 and during > 1.3 * max(before, usual) else None


def judge(target, f, controls, probes):
    pages = [r for r in (judge_page(f, p["id"]) for p in probes if all(judge_page(c, p["id"]) for c in controls)) if r]
    # a page that also stumbled without a cut proves nothing
    shaky = {p["id"] for p in probes for c in controls if (judge_page(c, p["id"]) or {}).get("result")}
    pages = [r for r in pages if r["page"] not in shaky]
    services = judge_services(f, controls)
    side, unsent = judge_actions(f, controls, target)
    hurt = [p for p in pages if p["result"]] + services
    d = {"target": target, "hits": f.get("hits", 0), "pages": pages, "services": services, "side": side, "unsent": unsent,
         "pile_up": pile_up(f, controls), "named": f["named"].get(target, 0) > max(c["named"].get(target, 0) for c in controls),
         "per_minute": round(statistics.mean(contacts(c, target) / ((c["end"] - c["began"]) / 60) for c in controls), 1),
         "first_s": min((x["after_s"] for x in hurt), default=None)}
    backs = [x["back_s"] for x in hurt + side]
    d["back_s"] = None if None in backs else max(backs, default=0)
    down = [p for p in pages if p["result"] == "down"] + [s for s in services if s["became"] != "restarted" or s["back_s"] is None]
    d["result"] = ("NOT TESTED" if not d["hits"] else "DOWN" if down else "SLOW" if any(p["result"] for p in pages)
                   else "RESTARTS" if services else "SIDE EFFECT" if side else "UNSENT" if unsent else "NO EFFECT SEEN")
    d["said_so"] = d["named"] or any(s["became"] == "failed" for s in services)
    d["score"] = score(d, len(down), len(pages) + 1)
    return d


def score(d, down, watched):
    """CARVER, the six questions of US special forces target analysis, answered 1 to 5 by measurement."""
    hurt = d["result"] not in ("NOT TESTED", "NO EFFECT SEEN")
    step = lambda x, limits: 1 + sum(x > n for n in limits)
    s = {"C": 1 if not hurt else 5 if down >= max(2, watched / 2) else 4 if down else 3 if d["result"] in ("SLOW", "RESTARTS") else 2,
         "A": step(d["per_minute"], (0.5, 2, 10, 30)),
         "R": 1 if not hurt else 5 if d["back_s"] is None else step(d["back_s"], (5, 15, 30)),
         "V": 1 if not hurt else 2 if d["first_s"] is None else 6 - step(d["first_s"], (5, 15, 30)),
         "E": min(5, 1 + len(d["side"]) + bool(d["unsent"])),
         "R2": 1 if not hurt or d["said_so"] else 5}
    s["total"] = sum(s.values())
    return s


# --------------------------------------------------------------- the report
def seconds(x):
    return "" if x is None else f"{x:.0f} s"


def page_line(p):
    text = f"`{g.clean(p['page'])}` "
    if p["result"] == "down":
        text += f"stopped working ({g.clean(p['error'])}, {p['failed']} of {p['visits']} visits)"
    else:
        text += f"went from {p['usual_ms']} ms to {p['worst_ms'] / 1000:.1f} s"
    return text + (", not back to normal by the end" if p["back_s"] is None else f", normal again {p['back_s']:.0f} s after the return")


def service_line(s):
    if s["became"] == "restarted":
        return f"`{g.clean(s['service'])}` crashed and was restarted {s['restarts']} time(s)" + (
            ", still not running at the end" if s["back_s"] is None else f", running again {s['back_s']:.0f} s after the return")
    text = f"`{g.clean(s['service'])}` became {g.clean(s['became'])}" + (f", restarted {s['restarts']} time(s)" if s["restarts"] else "")
    return text + (", still not running at the end" if s["back_s"] is None else f", running again {s['back_s']:.0f} s after the return")


def side_line(s):
    return (f"{g.clean(s['host'])} was fine, but calls to it {'stopped' if not s['during'] else 'fell'} ({'email, ' if s['kind'] == 'email' else ''}"
            f"{g.clean(s['what'])}: usually {s['usual']}, now {s['during']})" +
            (", and they did not come back" if s["back_s"] is None else f", back {s['back_s']:.0f} s after the return"))


def details(d):
    out = [page_line(p) for p in d["pages"] if p["result"]] + [service_line(s) for s in d["services"]] + [side_line(s) for s in d["side"]]
    out += [f"{'email, ' if u['kind'] == 'email' else ''}{g.clean(u['what'])} to {g.clean(u['host'])}: {u['usual'] - u['sent']} of {u['usual']} "
            "never sent, also not after the return" for u in d["unsent"]]
    if d["pile_up"]:
        out.append(f"work piled up: {d['pile_up']['before']} processes and threads before, {d['pile_up']['during']} during")
    return out


def report(r):
    ds = sorted(r["strikes"], key=lambda d: (-d["score"]["C"], -d["score"]["total"]))
    single = [d for d in ds if d["target"] != ALL]
    hurt = [d for d in single if d["result"] not in ("NO EFFECT SEEN", "NOT TESTED")]
    tested = sum(d["result"] != "NOT TESTED" for d in single)
    rest = f" {len(single) - tested} more could not be tested." if tested < len(single) else ""
    how = "went silent" if r["mode"] == "silent" else "refused every connection"
    o = [f"# Drystrike report: {g.clean(r['hostname'])} ({r['source']})", "",
         f"Each outside service {how} for {r['cut']} s on its own sealed copy, then came back for {r['after']} s. "
         "Nothing below reached a real server.", ""]
    if r["problems"]:
        o += ["**NOT RELIABLE:** " + "; ".join(r["problems"]) + ".", ""]
    elif hurt:
        o += [f"**{len(hurt)} of {tested} tested targets hurt this server when they went away. The worst one is {g.clean(hurt[0]['target'])}.{rest}**", ""]
    else:
        o += [f"**None of the {tested} tested targets did visible damage during the test.{rest}**", ""]
    o += ["| | Target | Result | First damage | Normal again after | Did the logs say so? | Score |", "|---|---|---|---|---|---|---|"]
    for n, d in enumerate(ds, 1):
        bad = d["result"] not in ("NO EFFECT SEEN", "NOT TESTED")
        o.append(f"| {n} | {g.clean(d['target'])} | {d['result']} | {seconds(d['first_s'])} | "
                 f"{'' if not bad or d['result'] == 'UNSENT' else 'not during the test' if d['back_s'] is None else seconds(d['back_s'])} | "
                 f"{'' if not bad else 'yes' if d['said_so'] else 'NO'} | {d['score']['total']} |")
    for d in ds:
        lines = details(d)
        if lines:
            o += ["", f"## {g.clean(d['target'])}", ""] + ["- " + x for x in lines]
    o += ["", "## The six CARVER questions, 1 to 5", "", "| Target | Criticality | Accessibility | Recuperability | Vulnerability | Effect | Recognizability | Total |",
          "|---|---|---|---|---|---|---|---|"]
    o += [f"| {g.clean(d['target'])} | " + " | ".join(str(d["score"][k]) for k in ("C", "A", "R", "V", "E", "R2", "total")) + " |" for d in ds]
    watched = ", ".join(f"`{g.clean(p)}`" for p in r["pages"]) or "none"
    o += ["", f"Pages visited every {r['every']} s: {watched}."]
    if r["broken_before"]:
        o.append("Not judged, because they did not run steadily without a strike either: " + ", ".join(f"`{g.clean(p)}`" for p in r["broken_before"]) + ".")
    untested = [d["target"] for d in ds if d["result"] == "NOT TESTED"]
    if untested:
        o.append("NOT TESTED means the server did not call it while it was cut: " + ", ".join(map(g.clean, untested)) + ".")
    if r["skipped"]:
        o.append("Seen, but not cut: " + ", ".join(map(g.clean, r["skipped"])) + ".")
    return "\n".join(o) + "\n"


# ----------------------------------------------------------------- commands
def save(a, suffix, data, text):
    os.makedirs(a.out, mode=0o700, exist_ok=True)
    base = os.path.join(a.out, f"{a.src}-{time.strftime('%Y%m%d-%H%M%S')}{suffix}")
    for end, body in ((".json", json.dumps(data, indent=1)), (".md", text)):
        with open(base + end, "w") as f:
            f.write(body)
    print(f"saved {base}.md\n\n{text}")


def scout(a, src, snap, command=None):
    """The recon flight: which hosts are called, which pages answer, and how."""
    f, = fly(a, src, snap, [{"title": "recon", "command": command}])
    kinds = {r["p"]: r["kind"] for r in f["probes"] if "kind" in r}
    # rebuild the plan the flight used: same order, now with the kind that worked
    ports = [f":{re.search(r':(\d+)', p)[1]}" for p in kinds]
    probes = [{**p, "kind": kinds[p["id"]]} for p in plan_probes(a, ports) if p["id"] in kinds]
    for p in probes:
        if p["kind"] == "tcp":
            p["id"] = f"port {p['port']}"  # not a web page: only a connection is tried
    return f, find_targets(f), probes


def recon(a):
    src = g.preflight(a, clones=1)
    stop_once()
    with g.source_state(a) as snap:
        f, targets, probes = scout(a, src, snap, a.exec)
    o = [f"# Targets of {g.clean(src.get('hostname'))} ({a.src})", "", f"Seen in {f['end'] - f['began']:.0f} s. Nothing was cut.", "",
         "| Outside service | Connections | What it is for |", "|---|---|---|"]
    acts = g.summarise(f["events"], f["began"])["actions"].values()
    for t in targets:
        what = sorted({("email" if x["kind"] == "email" else x["what"]) for x in acts if x["host"] == t})
        o.append(f"| {g.clean(t)} | {contacts(f, t)} | {g.clean(', '.join(what[:3]))} |")
    o += ["", "Pages it would watch: " + (", ".join(f"`{g.clean(p['id'])}` ({p['kind']})" for p in probes) or "none")]
    save(a, "-recon", {"targets": targets, "probes": probes}, "\n".join(o) + "\n")


def room_for(memory, meminfo):
    """How many copies fit in the memory that is free now, leaving a tenth of it alone."""
    free = int(re.search(r"MemAvailable:\s+(\d+)", meminfo)[1]) // 1024
    return int(free * 0.9 // memory)


def strike(a):
    src = g.preflight(a, clones=a.parallel)
    stop_once()
    with open("/proc/meminfo") as f:
        room = room_for(a.memory or int(src.get("memory", 512)), f.read())
    if a.parallel > max(1, room):
        g.die(f"--parallel {a.parallel} does not fit in the free memory of this host, use {max(1, room)} or give each copy less with --memory")
    with g.source_state(a) as snap:
        _, found, probes = scout(a, src, snap)
        only = [x.strip().lower() for x in a.only.split(",") if x.strip()]
        targets = [t for t in found if not only or t in only][:a.max]
        missing = [x for x in only if x not in found and x not in (DNS.lower(), ALL.lower())]
        if missing:
            raise RuntimeError(f"--only {', '.join(missing)}: the server did not call that during recon")
        targets += [t for t in (DNS, ALL) if found and (not only or t.lower() in only)]
        if not targets:
            raise RuntimeError("the server called no outside service during recon, so there is nothing to cut")
        print(f"targets: {', '.join(map(g.clean, targets))}\npages: {', '.join(p['id'] for p in probes) or 'none'}", flush=True)
        jobs = [{"title": f"control {n}", "probes": probes, "names": targets} for n in (1, 2)]
        jobs += [{"title": g.clean(t), "target": t, "probes": probes, "names": [t]} for t in targets]
        one, two, *hits = fly(a, src, snap, jobs)
    controls = [one, two]
    strikes = [judge(t, f, controls, probes) for t, f in zip(targets, hits)]
    broken = [p["id"] for p in probes if any(not judge_page(c, p["id"]) or judge_page(c, p["id"])["result"] for c in controls)]
    problems = [f"the '{j['title']}' copy {why}" for j, f in zip(jobs, [one, two, *hits])
                for bad, why in ((not f["booted"], "was not running at the end"), (not f["complete"], "made too many calls to record")) if bad]
    r = {"source": a.src, "hostname": src.get("hostname"), "mode": a.mode, "warm": a.warm, "cut": a.cut, "after": a.after, "every": a.every,
         "pages": [p["id"] for p in probes], "broken_before": broken + sorted(steady(controls)[1]), "skipped": [t for t in found if t not in targets],
         "problems": problems, "strikes": strikes}
    save(a, "-strike", r, report(r))
    sys.exit(2 if problems else 1 if any(d["result"] not in ("NO EFFECT SEEN", "NOT TESTED") for d in strikes) else 0)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("src", type=int, help="id of the container to copy")
    common.add_argument("--probe", action="append", default=[], metavar="PORT/PATH", help="page to visit, for example 80/checkout (repeat for more)")
    common.add_argument("--host", default="", help="Host header for the visits, for servers with several sites")
    common.add_argument("--warm", type=int, default=30, help="seconds between boot and the strike")
    common.add_argument("--cut", type=int, default=45, help="seconds a target stays away")
    common.add_argument("--every", type=int, default=2, help="seconds between two visits of a page")
    common.add_argument("--patience", type=int, default=10, help="a page that needs more seconds than this is down")
    common.add_argument("--memory", type=int, default=0, metavar="MB", help="memory of each copy, normally the same as the original")
    common.add_argument("--without", default="", metavar="mp0,mp1", help="leave out the extra disks (all of them)")
    common.add_argument("--newid", type=int, default=9930, help="first free id for the copies")
    common.add_argument("--out", default="/root/drystrike")
    r = s.add_parser("recon", parents=[common], help="list the outside services, cut nothing")
    r.add_argument("--exec", help="also run this command inside the copy")
    k = s.add_parser("strike", parents=[common], help="cut each outside service on its own copy and report the damage")
    k.add_argument("--after", type=int, default=45, help="seconds to watch after the target is back")
    k.add_argument("--mode", choices=("silent", "refuse"), default="silent", help="silent: no answer at all. refuse: connection refused")
    k.add_argument("--only", default="", metavar="HOST,HOST", help="cut only these, DNS and EVERYTHING are allowed too")
    k.add_argument("--max", type=int, default=12, help="cut at most this many hosts, most used first")
    k.add_argument("--parallel", type=int, default=1, help="copies to run at the same time, needs memory for all")
    c = s.add_parser("cleanup", help="remove a leftover fake network")
    c.add_argument("--newid", type=int, default=9930)
    n = s.add_parser("_net")
    for x in ("dir", "wire", "clone", "pin"):
        n.add_argument(x)
    a = p.parse_args()
    if a.cmd == "_net":
        g.VN = a.wire
        StrikeNet(a.dir, a.clone, a.pin).serve()
    elif a.cmd == "cleanup":
        g.use_names(a.newid)
        g.network_down()
    else:
        a.images, a.packages, a.parallel, a.after = "", False, max(1, getattr(a, "parallel", 1)), getattr(a, "after", 0)
        if min(a.warm, a.cut) < 10 or a.every < 1 or a.patience < 2 or a.memory and a.memory < 64:
            g.die("--warm and --cut need at least 10 seconds, --every 1, --patience 2 and --memory 64")
        plan_probes(a, [])  # refuse a wrong --probe before anything is copied
        g.use_names(a.newid)
        recon(a) if a.cmd == "recon" else strike(a)


if __name__ == "__main__":
    # exit codes: 0 no damage, 1 damage found, 2 not reliable or failed
    try:
        main()
    except (RuntimeError, OSError) as e:
        print(f"FAILED: {e}", file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        print("stopped, everything was cleaned up", file=sys.stderr)
        sys.exit(130)
