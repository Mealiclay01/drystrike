# Drystrike report: demo-n8n (9510)

Each outside service went silent for 60 s on its own sealed copy, then came back for 60 s. Nothing below reached a real server.

**2 of 4 tested targets hurt this server when they went away. The worst one is DNS. 2 more could not be tested.**

| | Target | Result | First damage | Normal again after | Did the logs say so? | Score |
|---|---|---|---|---|---|---|
| 1 | DNS | UNSENT |  |  | NO | 16 |
| 2 | EVERYTHING | UNSENT |  |  | NO | 16 |
| 3 | api.stripe.com | SIDE EFFECT |  | 3 s | NO | 15 |
| 4 | smtp.mailer.example | NO EFFECT SEEN |  |  |  | 8 |
| 5 | api.telegram.org | NO EFFECT SEEN |  |  |  | 8 |
| 6 | us.i.posthog.com | NOT TESTED |  |  |  | 7 |
| 7 | telemetry.n8n.io | NOT TESTED |  |  |  | 7 |

## DNS

- email, 1 recipient(s) at example.com to smtp.mailer.example: 2 of 6 never sent, also not after the return
- POST /v1/charges to api.stripe.com: 2 of 6 never sent, also not after the return
- POST /‹masked›/sendMessage to api.telegram.org: 2 of 6 never sent, also not after the return

## EVERYTHING

- email, 1 recipient(s) at example.com to smtp.mailer.example: 3 of 6 never sent, also not after the return
- POST /v1/charges to api.stripe.com: 3 of 6 never sent, also not after the return
- POST /‹masked›/sendMessage to api.telegram.org: 3 of 6 never sent, also not after the return

## api.stripe.com

- smtp.mailer.example was fine, but calls to it stopped (email, 1 recipient(s) at example.com: usually 3, now 0), back 3 s after the return

## The six CARVER questions, 1 to 5

| Target | Criticality | Accessibility | Recuperability | Vulnerability | Effect | Recognizability | Total |
|---|---|---|---|---|---|---|---|
| DNS | 2 | 4 | 1 | 2 | 2 | 5 | 16 |
| EVERYTHING | 2 | 4 | 1 | 2 | 2 | 5 | 16 |
| api.stripe.com | 2 | 3 | 1 | 2 | 2 | 5 | 15 |
| smtp.mailer.example | 1 | 3 | 1 | 1 | 1 | 1 | 8 |
| api.telegram.org | 1 | 3 | 1 | 1 | 1 | 1 | 8 |
| us.i.posthog.com | 1 | 2 | 1 | 1 | 1 | 1 | 7 |
| telemetry.n8n.io | 1 | 2 | 1 | 1 | 1 | 1 | 7 |

Pages visited every 2 s: `:5678/healthz`, `:5678/`, `port 22`.
NOT TESTED means the server did not call it while it was cut: us.i.posthog.com, telemetry.n8n.io.
