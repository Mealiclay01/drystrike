![Drystrike: cut every outside service, one at a time, on a sealed copy of your server](docs/drystrike.png)

# Drystrike

**Find out which outside service takes your server down, before it does.**

Your server leans on services you do not run: a mail provider, a payment API, a license check, DNS. One of them will go away one day. Some of them you will not notice. One of them may take everything with it, and it may not be the one you expect.

Drystrike finds out by trying. It boots sealed copies of a Proxmox container in a fake internet, cuts one outside service on each copy, gives it back, and measures the damage. Your real server keeps running, and nothing reaches a real address.

> **Status: early prototype.** It runs as root on your Proxmox host. Read the [limits](#limits) and try it on a test container first.

## What you get

This is part of the report for a small demo clinic with online booking. The weak spots were planted there on purpose, and it found all of them:

| Target | Result | First damage | Normal again after | Did the logs say so? |
|---|---|---|---|---|
| flags.vendor.example | DOWN | 0 s | 1 s | NO |
| DNS | DOWN | 2 s | not during the test | yes |
| license.vendor.example | DOWN | 5 s | not during the test | yes |
| api.pay.example | SLOW | 2 s | 0 s | NO |
| chat.vendor.example | RESTARTS | 17 s | 0 s | yes |
| smtp.mailer.example | SIDE EFFECT |  | 0 s | NO |

The payment API looks like the big risk. It only made one page slow, because the page has a fallback. What took the whole site down is `flags.vendor.example`, a small service that picks the colour of a button. It is asked on every page, without a time limit, and no log said a word.

And the mail provider: while it was silent, the team's chat messages stopped too, although the chat service was fine. Of the eight emails a normal run sends, three never left, also not after the mail provider was back.

The same test on a real program, [n8n](https://n8n.io) with a made-up workflow, showed that emails stop when the payment API goes silent, although the mail provider is fine. Its own pages kept working through every strike.

The full reports: [the demo clinic](examples/reports/demo-clinic.md) and [n8n](examples/reports/n8n.md).

## Quick start

You need a Proxmox VE host (tested on 9.3) and an unprivileged LXC container. There is nothing to install: two Python files that use only the standard library, plus `nft` and `openssl`, which were already on the test host.

Copy `drystrike.py` and `ghostboot.py` to the same folder on the host and run as root. `105` is your container's ID.

```bash
# Which outside services does it use? Cuts nothing.
python3 -I drystrike.py recon 105

# Cut each of them, one at a time, while visiting your checkout page
python3 -I drystrike.py strike 105 --probe 80/checkout
```

Reports are saved in `/root/drystrike`. Exit codes: `0` no damage seen, `1` damage found, `2` not reliable or failed.

**Name the pages that matter with `--probe`.** A page nobody visits calls nobody, so its weak spots stay hidden. Without `--probe`, only the front page of each open port is visited.

Useful options:

| Option | What it does |
|---|---|
| `--parallel 4` | runs four copies at once: faster, needs memory for all |
| `--memory 1024` | gives each copy less memory than the original, so more of them fit |
| `--mode refuse` | the service refuses at once, instead of going silent |
| `--only smtp.mailer.example,DNS` | cuts only these |
| `--warm 30 --cut 45 --after 45` | seconds before, during and after the strike |
| `--host shop.example` | for a server with several sites |

## How a strike works

1. **Recon.** One copy boots and is only watched: which hosts it calls, which ports it opens.
2. **Two controls.** Two copies run the whole time without a strike. What also happens there is not counted as damage.
3. **One copy per target.** It warms up, the target goes silent, then it comes back. `DNS` and `EVERYTHING` are targets too.

During all of it, the pages are visited every 2 seconds, and the services, containers, process count and logs inside the copy are watched.

A result can be:

| | |
|---|---|
| **DOWN** | a page or a service stopped working |
| **SLOW** | a page became more than a second slower |
| **RESTARTS** | a service crashed and was started again |
| **SIDE EFFECT** | calls to another service, which was fine, stopped too |
| **UNSENT** | less was sent to the target than in the runs without a strike, and it did not catch up after the return. You decide whether it matters: a lost statistic is not a lost order |
| **NO EFFECT SEEN** | nothing of the above during the test |
| **NOT TESTED** | the server did not call it while it was cut |

## The score

[CARVER](https://en.wikipedia.org/wiki/CARVER_matrix) is a method from US special forces to decide which target matters most. People normally fill it in by judgement. Here the six answers come from the measurement, 1 to 5 each:

| | The question here | 1 | 5 |
|---|---|---|---|
| **C**riticality | how much stops working? | nothing | at least half of what is watched, and at least two things |
| **A**ccessibility | how often does the server call it? | about never | more than 30 times a minute |
| **R**ecuperability | how long until normal, once it is back? | 5 s or less | not during the test |
| **V**ulnerability | how soon is the first damage? | none | 5 s or less |
| **E**ffect | does it hurt things that were fine? | no | four or more |
| **R**ecognizability | do the logs name the culprit? | yes | not a word |

The limits between the numbers are a choice, so read the measured values first. The list is sorted by criticality, then by total.

## How it stays sealed

The copy and the fake internet come from [Ghostboot](https://github.com/Mealiclay01/ghostboot): a network without a way out, its own copy of the disk, and firewall rules that keep the host unreachable. The strike only changes rules inside the fake internet, never on the host. Everything is removed at the end, also after Ctrl+C or a failure. Give Ctrl+C a moment: it removes the copies first.

Reports leave out passwords, tokens and message text. Log lines are counted, not copied. Reports do contain host names and paths, so read one before you share it.

## How it differs from other tools

- [Chaos Toolkit](https://chaostoolkit.org/) runs failure experiments that you write yourself, against a system you point it at. Drystrike finds the targets on its own and only ever hits a copy.
- [Toxiproxy](https://github.com/Shopify/toxiproxy) breaks connections that you route through it, mostly in tests. Drystrike needs no change to your app or its settings.
- [Ghostboot](https://github.com/Mealiclay01/ghostboot) answers another question with the same sealed copy: what does an update change?

## Limits

- Unprivileged LXC containers only. No virtual machines yet.
- **"No effect seen" is not a promise.** It means none in these seconds, on these pages. A mail queue that fills up in an hour looks fine after 45 seconds.
- Every web call gets `200 {}`, so a program may behave differently than with the real service. Pages that do not work in the fake internet are listed and not judged.
- A database or another server in your network is only a silent address here. A program that needs one is broken before the strike.
- It cuts while the server is running. How a server starts without a service is not tested yet.
- IPv6 and long-lived connections (WebSocket) are not tested.
- "Do the logs say so" looks for the name of the target in the journal, `/var/log` and Docker logs. A program that logs somewhere else counts as silent.
- A copy shares the host's kernel. Use it on your own servers, not to run malware.
- After `kill -9` or a power cut, run `drystrike.py cleanup --newid N` for 9930 and the ids after it. Then remove those copies and the snapshot `ghostboot9930` by hand.

## Try it without your own data

`demo/demo-clinic.sh` turns an empty Debian container with `python3` into a small clinic with online booking and four weak spots. Cut the container's network first.

## Tests

```bash
python3 -m unittest discover tests
```

`tests/escape.sh` runs inside a copy and tries to get out. Its first lines say how.

## Something wrong?

Open an issue with the command you ran and what you saw. Remove host names and paths from a report before you post it. If a copy ever reached a real address, please say so in the title: that is the most serious bug this tool can have.

## License

[MIT](LICENSE)
