# City of Newport Darktrace dashboard

A read-only wallboard for the City of Newport IT team. It shows current Darktrace alerts in one dark page: what needs a look right now, AI Analyst incidents, model breaches, busy devices and accounts, email security, DMARC, and appliance health.

Times are Pacific (America/Los_Angeles). The page reloads itself about once a minute. Darktrace answers are cached on the server for about 60 seconds, so a refresh does not hammer the appliance.

The dashboard never creates, changes, or acknowledges anything in Darktrace. It only sends GET requests to the product API. The one POST it makes to Darktrace is the sign-in that gets an access token. It does not use the Darktrace MCP server, because that server can take actions.

There are two separate sign-ins:

- Techs sign in with Microsoft Entra, and only members of one security group can see the page.
- The server signs in to Darktrace by itself, with a client application. That secret never goes to the browser.

## Try it with practice data

You do not need Darktrace or Microsoft credentials for this.

```bash
docker compose up --build
```

Open http://127.0.0.1:8080

You should see a yellow "Practice data" banner and sample alerts for newportoregon.gov. Nothing is read from the real appliance while practice mode is on, even if Darktrace credentials are filled in.

Check that the process is up:

```bash
curl -s http://127.0.0.1:8080/health
```

A healthy answer looks like `{"status":"ok","demo":true,"auth":"off"}`.

Stop it with Ctrl+C, or `docker compose down` from another terminal.

## Settings

Copy the example file and edit the copy. The real file is named `.env` and is not committed.

```bash
cp .env.example .env
```

| Name | What it is |
| --- | --- |
| `DEMO_MODE` | `true` shows practice alerts and never calls Darktrace. Set `false` on the city server. |
| `APP_BASE_URL` | The public address of this site, with `https://` and no path on the end. Example: `https://darktrace.newportoregon.gov` |
| `SESSION_SECRET` | A long random string. On the server run `openssl rand -hex 32` and paste the result. The practice value is refused when `DEMO_MODE=false`. |
| `ENTRA_TENANT_ID` | Directory (tenant) ID from the Entra app registration. |
| `ENTRA_CLIENT_ID` | Application (client) ID from the same page. |
| `ENTRA_CLIENT_SECRET` | The secret *value*, not the secret ID. Entra shows it only once. |
| `ENTRA_ALLOWED_GROUP_ID` | Object ID of the IT security group. People outside this group get an access-denied page. |
| `DARKTRACE_CLIENT_ID` | Client ID of the Darktrace client application. |
| `DARKTRACE_CLIENT_SECRET` | Client secret of that application. Darktrace shows it only once. |
| `DARKTRACE_ACCESS_ID` | Threat Visualizer instance id. Default: `dt-30624-01-threat-visualiser-instance` |
| `DARKTRACE_UI_BASE` | Darktrace website used for "Open in Darktrace" links. Default: `https://dt-30624-01.ui.darktrace.com` |
| `DARKTRACE_DEPLOYMENT_ID` | Only if the client application is allowed on more than one Darktrace deployment. |
| `DARKTRACE_EMAIL_ACCESS_ID` | Optional. Leave blank and the app picks the email product from the product list. |
| `DARKTRACE_DMARC_ACCESS_ID` | Optional. Same idea, for the DMARC product. |
| `DARKTRACE_CSENSOR_ACCESS_ID` | Optional. Same idea, for the cSensor product. |

`docker compose` reads `.env` by itself. You do not pass the file to a command.

The Darktrace customer id is `15a0b851-af38-45ed-9982-5a57b9702c4f`. You may need it when you create the client application. The dashboard does not send it on each request.

## What the page shows

**Critical now.** Unacknowledged items from the last 24 hours that are any of these:

- an AI Analyst incident with a score of 80 or higher
- an Office 365 or other SaaS account hijack, at any score
- OT or SCADA activity (a hostname containing `scadom` or `wwtp`, or an OT model name), at any score
- an Antigena or RESPOND action, at any score

A model breach is not critical just because its score is high. An acknowledged item stays in the 7-day list and leaves the critical wall. A RESPOND action that is still active can stay on the wall after 24 hours.

**AI Analyst incidents** from the last 7 days. The column headers sort by score, time, or device.

**Model breaches** for the last 24 hours and the last 7 days, in three bands: 80 and up, 50 to 79, and under 50. Darktrace sends model scores as fractions (`0.80` means 80). AI Analyst scores are already 0 to 100.

**Top devices and accounts** by how many alerts mention them.

**Email security.** Held and actioned counts, plus the top threats, when the email API answers.

**DMARC.** Domain compliance and new senders, when that product answers. If Darktrace does not expose those reads, the panel says so and the rest of the page still works.

**Health.** Appliance version, probes, cSensor traffic when it is available, and the newest data time.

Each row links to the Darktrace website when a link can be built.

## Microsoft sign-in

You are the M365 admin. This is an ordinary Entra app registration. The dashboard uses the authorization-code flow. Techs never type a Darktrace password here.

1. Open [Entra admin center](https://entra.microsoft.com) → **Identity** → **Applications** → **App registrations** → **New registration**.
2. Name it something like `Newport Darktrace dashboard`.
3. Supported account types: **Accounts in this organizational directory only** (single tenant).
4. Redirect URI: platform **Web**, and the URI is your public address plus `/auth/callback`. If `APP_BASE_URL` is `https://darktrace.newportoregon.gov`, the redirect URI is exactly `https://darktrace.newportoregon.gov/auth/callback`. No trailing slash. http and https are different. A mismatch is the usual reason sign-in fails.
5. Register. Copy **Application (client) ID** into `ENTRA_CLIENT_ID` and **Directory (tenant) ID** into `ENTRA_TENANT_ID`.
6. **Certificates & secrets** → **New client secret**. Copy the **Value** immediately into `ENTRA_CLIENT_SECRET`. The secret ID is not the secret. Entra will not show the value again.
7. **API permissions** → **Add a permission** → **Microsoft Graph** → **Delegated permissions**. Add `User.Read` and `GroupMember.Read.All`. Then click **Grant admin consent** for the city tenant. Without that consent, a signed-in person who is in many groups cannot be checked, and they see a setup message instead of the dashboard.
8. **Token configuration** → **Add groups claim**. Choose **Security groups**. Emit it on the **ID** token and the **Access** token. This puts the group id in the sign-in so the dashboard can allow the IT group without an extra call. If someone is in so many groups that the token cannot list them (Microsoft's limit is about 200), the dashboard asks Microsoft Graph instead. That is why `GroupMember.Read.All` and admin consent are still required.
9. **Groups** → open the IT security group → copy **Object ID** into `ENTRA_ALLOWED_GROUP_ID`.
10. Put the same four values, plus `APP_BASE_URL` and a real `SESSION_SECRET`, in `.env`. Set `DEMO_MODE=false` only after the Darktrace settings below are filled in too.

People who sign in and are not in that group see a page that says they are not in the City of Newport IT security group. The session lasts 8 hours. Sign out is on the page.

## Darktrace client application

This is the server's own login. Create it in the Darktrace ActiveAI portal, not in the MCP settings.

1. In the Darktrace portal, open **Client Applications** (the OAuth clients used by the API).
2. Create an application for this dashboard. Give it a **read** or **basic** scope. Do not give it Administrator. The dashboard never needs to acknowledge an alert or run a response.
3. Copy the client id into `DARKTRACE_CLIENT_ID` and the client secret into `DARKTRACE_CLIENT_SECRET`. The secret is shown once.
4. Limit the application to the products you want on the wall: the Threat Visualizer (`dt-30624-01-threat-visualiser-instance`), email, DMARC, and cSensor if those products are in the tenant.
5. If the application is allowed on more than one deployment, set `DARKTRACE_DEPLOYMENT_ID` to the deployment this wall should read. Leave it blank when there is only one.
6. In the Platform Portal **System Config**, API proxying to the master must be allowed. Without that, `https://api.darktrace.com` cannot reach the appliance and the panels stay empty.
7. Do not point this app at the MCP server (`https://activeai.darktrace.com/mcp`) and do not use the MCP redirect `http://localhost:7778/oauth/callback`. Those are for a chat client that can take actions. This dashboard signs in by itself.

The server posts the client id and secret to `https://auth.login.darktrace.com/oauth/token` and then calls `https://api.darktrace.com/products/<id>/<path>` with the token. You do not need to do that by hand, and you should not paste the secret into a shell history.

## Put it on an Ubuntu VM or a droplet

The dashboard listens on port 8080, and only on the machine itself (`127.0.0.1`). A web server in front of it handles HTTPS. Do not open 8080 to the internet.

1. Install Docker Engine and the Compose plugin. On Ubuntu:

   ```bash
   sudo apt-get update
   sudo apt-get install -y docker.io docker-compose-v2
   sudo systemctl enable --now docker
   ```

2. Copy this folder to the server, for example `/opt/newport-darktrace`.
3. Create `.env` from `.env.example`. Set `DEMO_MODE=false`, the public `APP_BASE_URL`, a real `SESSION_SECRET`, the four Entra values, and the Darktrace client id and secret.
4. Start it:

   ```bash
   cd /opt/newport-darktrace
   sudo docker compose up -d --build
   curl -s http://127.0.0.1:8080/health
   ```

   Live mode answers `"demo": false` and `"auth": "entra"`. If a setting is missing, the home page lists what to fix and `/health` still returns ok.

5. Open only ports 80 and 443:

   ```bash
   sudo ufw allow 22/tcp
   sudo ufw allow 80/tcp
   sudo ufw allow 443/tcp
   sudo ufw enable
   ```

   Leave 8080 closed. The compose file already binds it to localhost.

### HTTPS with Caddy (Let's Encrypt)

Install Caddy, copy `deploy/Caddyfile`, and change `darktrace.example.com` to the real name. Point that name at the server first, and make sure ports 80 and 443 are reachable, or Let's Encrypt cannot issue the certificate.

```bash
sudo apt-get install -y caddy
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Set `APP_BASE_URL` to `https://` plus that same hostname, and set the Entra redirect URI to that URL plus `/auth/callback`. Then `sudo docker compose up -d`.

For a certificate that stays inside the city network, add a line `tls internal` inside the site block in the Caddyfile. Browsers will warn until the city trusts Caddy's local CA.

### HTTPS with nginx

Copy `deploy/nginx.conf` into `/etc/nginx/sites-available/`, change the hostname, and enable the site. For a public name:

```bash
sudo apt-get install -y nginx certbot python3-certbot-nginx
sudo certbot --nginx -d darktrace.example.com
```

For a private CA, put the full chain and the private key on the server and change the two `ssl_certificate` lines in `deploy/nginx.conf` to those files.

## Practice mode versus the city server

`DEMO_MODE=true` is the default in `compose.yaml`, so a checkout runs with no secrets. The Python process itself defaults to practice mode off: if you start it without that variable, it shows a setup page instead of fake alerts. On the city server, `DEMO_MODE` must be `false`. Practice mode never calls Darktrace.

## Tests

The tests check score bands, the critical-now rules, the Darktrace client (it only GETs product data), and the pages. They do not need Docker or real credentials.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/pytest
```

## If something is wrong

- **Redirect URI mismatch.** The Entra Web redirect URI must be exactly `APP_BASE_URL` + `/auth/callback`.
- **Admin consent.** `GroupMember.Read.All` needs a tenant admin to click Grant admin consent. Until then, people whose group list does not fit in the token see a setup message.
- **Not in the group.** The Object ID in `ENTRA_ALLOWED_GROUP_ID` has to be the IT security group. A display name will not work.
- **Practice data on the city server.** `DEMO_MODE` is still `true`. Set it to `false` and run `sudo docker compose up -d`.
- **Empty panels, credentials look right.** Check the deployment id, and check that Platform Portal System Config allows API proxying to the master. A wrong product id is rejected before it is sent.
- **Clock.** Sign-in tokens are short-lived. If the server clock is far off, both Microsoft and Darktrace will refuse the login. Turn on NTP.
- **DMARC or email panel says the data is not available.** The rest of the wall still works. Those products do not always expose the read paths this app tries (`/domains` and `/sources` for DMARC, and the Antigena Email dashboard reads). The panel will fill in when the product answers.
