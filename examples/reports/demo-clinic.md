# Drystrike report: demo-clinic (9530)

Each outside service went silent for 25 s on its own sealed copy, then came back for 25 s. Nothing below reached a real server.

**7 of 7 tested targets hurt this server when they went away. The worst one is flags.vendor.example.**

| | Target | Result | First damage | Normal again after | Did the logs say so? | Score |
|---|---|---|---|---|---|---|
| 1 | flags.vendor.example | DOWN | 0 s | 1 s | NO | 24 |
| 2 | DNS | DOWN | 2 s | not during the test | yes | 23 |
| 3 | EVERYTHING | DOWN | 2 s | not during the test | yes | 23 |
| 4 | license.vendor.example | DOWN | 5 s | not during the test | yes | 19 |
| 5 | api.pay.example | SLOW | 2 s | 0 s | NO | 20 |
| 6 | chat.vendor.example | RESTARTS | 17 s | 0 s | yes | 13 |
| 7 | stats.vendor.example | UNSENT |  |  | NO | 17 |
| 8 | smtp.mailer.example | SIDE EFFECT |  | 0 s | NO | 16 |

## flags.vendor.example

- `:8080/book` stopped working (no answer in time, 9 of 13 visits), normal again 1 s after the return
- `:8080/` stopped working (no answer in time, 9 of 13 visits), normal again 1 s after the return
- api.pay.example was fine, but calls to it stopped (POST /v1/deposit: usually 10, now 0), back 0 s after the return
- stats.vendor.example was fine, but calls to it stopped (POST /hit: usually 20, now 0), back 0 s after the return
- work piled up: 16 processes and threads before, 42 during

## DNS

- `:8080/book` stopped working (no answer in time, 10 of 12 visits), normal again 1 s after the return
- `:8080/` stopped working (no answer in time, 10 of 12 visits), normal again 1 s after the return
- `clinic-license.service` became failed, still not running at the end
- email, 1 recipient(s) at example.com to smtp.mailer.example: 4 of 8 never sent, also not after the return
- POST /notify to chat.vendor.example: 3 of 8 never sent, also not after the return
- work piled up: 16 processes and threads before, 38 during

## EVERYTHING

- `:8080/book` stopped working (no answer in time, 10 of 12 visits), normal again 1 s after the return
- `:8080/` stopped working (no answer in time, 10 of 12 visits), normal again 1 s after the return
- `clinic-license.service` became failed, still not running at the end
- email, 1 recipient(s) at example.com to smtp.mailer.example: 5 of 8 never sent, also not after the return
- POST /notify to chat.vendor.example: 4 of 8 never sent, also not after the return
- work piled up: 16 processes and threads before, 37 during

## license.vendor.example

- `clinic-license.service` became failed, still not running at the end

## api.pay.example

- `:8080/book` went from 48 ms to 3.1 s, normal again 0 s after the return
- POST /v1/deposit to api.pay.example: 11 of 25 never sent, also not after the return

## chat.vendor.example

- `clinic-reminders.service` crashed and was restarted 3 time(s), running again 0 s after the return
- POST /notify to chat.vendor.example: 4 of 8 never sent, also not after the return

## stats.vendor.example

- POST /hit to stats.vendor.example: 24 of 50 never sent, also not after the return

## smtp.mailer.example

- chat.vendor.example was fine, but calls to it stopped (POST /notify: usually 4, now 0), back 0 s after the return
- email, 1 recipient(s) at example.com to smtp.mailer.example: 3 of 8 never sent, also not after the return

## The six CARVER questions, 1 to 5

| Target | Criticality | Accessibility | Recuperability | Vulnerability | Effect | Recognizability | Total |
|---|---|---|---|---|---|---|---|
| flags.vendor.example | 5 | 5 | 1 | 5 | 3 | 5 | 24 |
| DNS | 5 | 5 | 5 | 5 | 2 | 1 | 23 |
| EVERYTHING | 5 | 5 | 5 | 5 | 2 | 1 | 23 |
| license.vendor.example | 4 | 4 | 5 | 4 | 1 | 1 | 19 |
| api.pay.example | 3 | 4 | 1 | 5 | 2 | 5 | 20 |
| chat.vendor.example | 3 | 3 | 1 | 3 | 2 | 1 | 13 |
| stats.vendor.example | 2 | 5 | 1 | 2 | 2 | 5 | 17 |
| smtp.mailer.example | 2 | 3 | 1 | 2 | 3 | 5 | 16 |

Pages visited every 2 s: `:8080/book`, `:8080/`, `port 22`.
