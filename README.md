# Personal fax tool

A small private web app for sending and receiving faxes through [Telnyx](https://telnyx.com), for you and people you invite.
Sign in, upload a document, type a fax number, send. Incoming faxes show up in the history as PDFs.

## 1. Telnyx setup (once)

1. Create a Telnyx account and add a little credit.
2. **Programmable Fax > Add New App.** Set the webhook URL to `https://YOUR-DOMAIN/webhooks/telnyx`. Note the app's ID.
3. **Numbers:** buy a fax-capable number and assign it to that fax app.
4. **Outbound Voice Profiles:** create one and add the fax app to it (needed for sending).
5. **API Keys:** create a V2 API key, and copy the **Public Key** shown on the same page.

## 2. Install on the VPS (Debian/Ubuntu)

Point a domain or subdomain (e.g. `fax.example.com`) at the VPS first. HTTPS is required.

```bash
sudo apt update && sudo apt install -y python3-venv caddy
sudo useradd --system --home /opt/fax-app --shell /usr/sbin/nologin fax
sudo mkdir -p /opt/fax-app/data
# copy app.py, requirements.txt, .env.example and deploy/ into /opt/fax-app, then:
cd /opt/fax-app
sudo python3 -m venv venv
sudo venv/bin/pip install -r requirements.txt
sudo cp .env.example .env && sudo nano .env      # fill in every value
sudo chown -R fax:fax /opt/fax-app && sudo chmod 600 .env
sudo cp deploy/fax.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now fax
```

Then edit `deploy/Caddyfile` with your domain and:

```bash
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Open `https://YOUR-DOMAIN` and sign in as `admin` with `APP_PASSWORD`.

## 3. Check it works

- `sudo systemctl status fax` and `journalctl -u fax -f` show the app's log.
- Send a test fax to a number you control, or to a free fax test service.
- The status in History should move from `queued` to `delivered`. If it stays at `queued`, the
  webhook is not reaching the app: check the webhook URL in the Telnyx fax app and that
  `TELNYX_PUBLIC_KEY` is set.

## The dashboard

- **Send a fax:** type the number, drop in a document, send. Progress shows in the Activity list.
- **System status:** Telnyx connection and account balance, whether status updates are arriving,
  email notifications, and free disk space. The dot in the top bar turns amber or red if any of these needs attention.
- **Last 30 days:** counts of sent, delivered, failed and received faxes, and pages.
- **Activity:** every fax, updating live. Filter by In progress, Sent, Received or Failed, or search by
  number or file name. Click a fax for its step-by-step history, the reason for a failure, and the document.

## People and privacy

Accounts are by invitation only; there is no public sign-up.

- **First sign-in:** name `admin` (or `ADMIN_USERNAME`) with the `APP_PASSWORD` from `.env`. Change it under Account.
- **Adding someone:** open **People**, enter a name and a starting password, and tell them both.
  They change the password under Account.
- **What each person sees:** only their own faxes, documents and statistics. The People page shows the
  administrator how many faxes and pages each person used, never the faxes themselves.
- **Receiving:** an incoming fax goes to whoever owns the number it was sent to. To let someone receive,
  buy another number in Telnyx, assign it to the same fax application, and enter it for them under People.
  Someone without a number can only send; their faxes go out from the shared number, so any reply
  arrives in the administrator's account.
- **Limits:** set pages per month per person to cap what they can send on your Telnyx balance.
- **Removing someone:** "Can sign in" switches access off and keeps their data; "Delete person" also
  deletes all their faxes and documents.

Be honest with the people you invite: the documents are stored unencrypted on this server, so whoever
administers the server can technically read the files, and Telnyx handles every fax in transit.

## Updating

```bash
sudo -u fax git -C /opt/fax-app pull && sudo systemctl restart fax
```

## Email notifications (optional)

Fill in the `SMTP_*` settings in `.env` and restart (`sudo systemctl restart fax`). You then get an email when:

- a sent fax is delivered, or fails (with the reason);
- a fax arrives, with the PDF attached (up to 15 MB; larger ones stay in the app only).

For Gmail use `smtp.gmail.com`, port `587`, and an app password. If no email arrives,
`journalctl -u fax` shows "Could not send notification email" with the cause.

## Notes

- Faxes are stored in `DATA_DIR` (`sent/`, `received/`, and `faxes.db`). Back that folder up if the faxes matter.
- Upload limit is 20 MB per fax (Telnyx's limit for direct uploads).
- The webhook rejects anything not signed by Telnyx. Everything else requires signing in.
- Already running nginx instead of Caddy? Proxy your HTTPS site to `127.0.0.1:8000`, pass
  `X-Forwarded-For` and `X-Forwarded-Proto`, and set `client_max_body_size 25m;`.
