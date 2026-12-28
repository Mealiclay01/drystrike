#!/bin/bash
# Turns an empty Debian container with python3 into a small clinic with online booking.
# Cut the container's network first. All addresses and keys are made up.
mkdir -p /opt/clinic
cat > /opt/clinic/web.py <<'P'
import http.server, json, urllib.request

def call(url, data=None, **k):
    return urllib.request.urlopen(urllib.request.Request(url, data, {"Authorization": "Bearer not-a-real-key"}), **k).read()

class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        code, text = 200, "Clinic"
        try:
            # a "small" service that only picks the colour of a button, asked on every page, without a time limit
            call("https://flags.vendor.example/v1/flags")
            if self.path == "/book":
                try:
                    call("https://api.pay.example/v1/deposit", b'{"amount": 100}', timeout=3)
                except OSError:
                    text = "Clinic. Pay at the desk"      # a good fallback
        except OSError:
            code, text = 502, "error"
        try:
            call("https://stats.vendor.example/hit", b"{}", timeout=0.5)
        except OSError:
            pass                                             # nobody needs statistics
        self.send_response(code)
        self.end_headers()
        self.wfile.write(text.encode())
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Page).serve_forever()
P
cat > /opt/clinic/reminders.py <<'P'
import smtplib, time, urllib.request
while True:
    try:
        with smtplib.SMTP("smtp.mailer.example", 587) as s:   # no time limit here either
            s.login("clinic", "not-a-real-password")
            s.sendmail("clinic@demo.example", "patient@example.com", "Subject: Your appointment\n\nTomorrow at 9:00")
    except OSError:
        pass                                                   # and nobody is told
    urllib.request.urlopen("https://chat.vendor.example/notify", b'{"text": "reminder sent"}', timeout=5).read()
    time.sleep(6)
P
cat > /opt/clinic/license.py <<'P'
import sys, time, urllib.request
while True:
    try:
        urllib.request.urlopen("https://license.vendor.example/check", timeout=4).read()
    except OSError as e:
        sys.exit(f"license.vendor.example: {e}, stopping")    # and nothing starts it again
    time.sleep(5)
P
for s in web reminders license; do
  printf '[Unit]\nDescription=Clinic %s\nAfter=network.target\n[Service]\nExecStartPre=/bin/sh -c "until getent hosts license.vendor.example; do sleep 1; done"\nExecStart=/usr/bin/python3 -u /opt/clinic/%s.py\n%s[Install]\nWantedBy=multi-user.target\n' \
    $s $s "$([ $s = reminders ] && printf 'Restart=always\nRestartSec=2\n')
" > /etc/systemd/system/clinic-$s.service
  systemctl enable -q clinic-$s
done
