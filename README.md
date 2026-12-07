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

## Automatic retries

With **Keep trying until it goes through** ticked on the send form (the default), a fax that fails because
the line was busy, nobody answered or the call dropped is sent again automatically: after 2, 5, 10, 20, 30
and 60 minutes, then every one to two hours, up to the number of attempts chosen (3, 5 or 10).

- Failures that will not fix themselves (invalid number, not a fax machine, unsupported file) stop at once.
- It is one fax in Activity throughout: it shows "Will try again" with the time of the next attempt, and its
  step-by-step history lists every attempt. **Stop retrying** in the fax's details cancels further attempts.
- You are emailed only about the final outcome, not each failed attempt.
- Every attempt is a call the carrier charges for, which is why the number of attempts is capped.
- While retries are pending, the server keeps a copy of the document that it can read itself (locked with a
  key from `SECRET_KEY`), because it must be able to resend while you are signed out. That copy is deleted
  when the fax is delivered, the attempts run out or you stop them; 24 hours at the latest.

## Proof of delivery

Every finished outgoing fax has a printable record: open the fax in Activity and choose **Proof of delivery**
(or **Transmission report** for a failed one), then **Print or save as PDF**. It shows the result, both
numbers, the submitted and delivered times, page count, call duration, the step-by-step history, the
carrier's fax ID, and a SHA-256 fingerprint of the exact file that was sent. The record is built only from
what Telnyx reported and stays available after the document itself has been deleted. Faxes sent before
this feature was added show no fingerprint or call duration. The delivery email links to the record.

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

## Encryption and retention

- **Stored documents are encrypted per person.** Each account has its own key pair. A document is locked
  with the owner's public key as soon as Telnyx has it, and can only be opened with their private key,
  which is itself locked with their password. Neither the database nor the files on disk are enough to
  read a document, and the administrator has no way to open another person's documents.
- **A forgotten password loses the documents.** When the administrator sets a new password for someone
  under People, that person's stored documents are removed, because only the old password could open
  them. Changing your own password under Account keeps everything readable.
- **Documents are deleted after `RETENTION_DAYS`** (30 by default; 0 keeps them forever). The history
  line stays. Download anything that must be kept longer.
- **Emails never contain the document.** A notification says a fax arrived; you sign in to read it.
- **Accounts created before this feature** get their keys, and have their existing documents locked,
  the next time they sign in.

What this does not cover, and what to tell the people you invite: Telnyx handles every fax in transit;
a document is briefly in plain form on the server while it is being sent or received; and whoever
controls the server could change the software. It protects stored documents, not a hostile operator.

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

- Faxes are stored encrypted in `DATA_DIR` (`sent/`, `received/`, and `faxes.db`). A backup must include `faxes.db`: it holds the locked keys, and the files are useless without it.
- Upload limit is 20 MB per fax (Telnyx's limit for direct uploads).
- The webhook rejects anything not signed by Telnyx. Everything else requires signing in.
- Already running nginx instead of Caddy? Proxy your HTTPS site to `127.0.0.1:8000`, pass
  `X-Forwarded-For` and `X-Forwarded-Proto`, and set `client_max_body_size 25m;`.
