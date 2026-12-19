# Gmail AutoAuth MCP Server (Actively Maintained Fork)

[![Net CI time saved in this repository over the last 30 days](https://metrics.stoop.build/b/mw33g33d6v7hncktos2ettwpwa.svg)](https://github.com/mcp-wave/gmail-mcp-server/actions/workflows/stoop-report.yml)

**Installation:** just tell your Claude to install the MCP from this repo — point it at `https://github.com/ArtyMcLabin/Gmail-MCP-Server` and let it set up. Prefer manual steps? See [Installation & Authentication](#installation--authentication).

[![CI](https://github.com/ArtyMcLabin/Gmail-MCP-Server/actions/workflows/ci.yml/badge.svg)](https://github.com/ArtyMcLabin/Gmail-MCP-Server/actions/workflows/ci.yml)

> **This is an actively maintained fork of [GongRzhe/Gmail-MCP-Server](https://github.com/GongRzhe/Gmail-MCP-Server).**
>
> The original repository has been unmaintained since August 2025 — 7+ months with zero maintainer activity and 72+ unmerged pull requests. I use this MCP server daily as part of my Claude Code workflow and depend on it working correctly, so I picked it up.
>
> **Pull requests are welcome.** If you've been sitting on fixes or features with nowhere to submit them, this is the place.

## Philosophy

This fork is **lean and pragmatic**, and it runs in two modes:

- **Local (stdio)** — the default. You run it on your own machine; your LLM client already has shell + filesystem access. The threat model is "don't leak credentials to third parties, don't break the Gmail surface." Minimal dependencies, single account, zero network exposure.
- **Remote (HTTP + OAuth)** — a first-class mode for connecting to [claude.ai](https://claude.ai) (or any MCP client that speaks Streamable HTTP). The server becomes its own OAuth 2.1 authorization server that federates to Google, so each user signs into their **own** Gmail and gets their own isolated session. See [Remote mode (claude.ai connector)](#remote-mode-claudeai-connector).

Remote mode is genuinely multi-tenant, so it carries a real "defend a hosted service" threat model: per-user token isolation, opaque hashed bearer tokens, encrypted-at-rest Google refresh tokens, PKCE, audience binding, and origin checks. If you only need it on your own laptop, stay on stdio — you don't pay for any of that.

I use this daily in my own workflow. If I wouldn't run it or maintain it myself, it doesn't go in. PRs welcome.

### What this fork adds

- **Fixed reply threading** — auto-resolves `In-Reply-To` and `References` headers so email replies land in the correct thread instead of creating orphaned messages ([upstream PR #91](https://github.com/GongRzhe/Gmail-MCP-Server/pull/91), still pending)
- **Send-as alias support** — optional `from` parameter for multi-identity email management (send from any configured Gmail alias)
- **Reply-all tool** — `reply_all` automatically fetches the original email, builds To/CC recipient lists (excluding yourself), and sets proper threading headers ([PR #3](https://github.com/ArtyMcLabin/Gmail-MCP-Server/pull/3) by [@MaxGhenis](https://github.com/MaxGhenis))
- **Fixed `list_filters`** — was returning empty array due to wrong response property name ([PR #4](https://github.com/ArtyMcLabin/Gmail-MCP-Server/pull/4) by [@nicholas-anthony-ai](https://github.com/nicholas-anthony-ai))
- **Custom OAuth2 scoping** — `--scopes` flag to request only the permissions you need, with automatic tool filtering ([PR #6](https://github.com/ArtyMcLabin/Gmail-MCP-Server/pull/6) by [@tansanDOTeth](https://github.com/tansanDOTeth))
- **CI/CD hardening** — fixed shell injection vector in GitHub Actions workflow, added least-privilege permissions scope ([PR #9](https://github.com/ArtyMcLabin/Gmail-MCP-Server/pull/9) by [@JF10R](https://github.com/JF10R))
- **Security hardening** — fixed path traversal in attachment download, restricted OAuth credential file permissions ([PR #10](https://github.com/ArtyMcLabin/Gmail-MCP-Server/pull/10) by [@JF10R](https://github.com/JF10R))
- **Dependency security** — upgraded MCP SDK to v1.27.1 (3 CVE fixes), upgraded nodemailer (DoS + routing fix), moved dev-only packages out of production deps ([PR #11](https://github.com/ArtyMcLabin/Gmail-MCP-Server/pull/11) by [@JF10R](https://github.com/JF10R))
- **Thread-level tools** — `get_thread`, `list_inbox_threads`, `get_inbox_with_threads`, `modify_thread` for efficient thread-based email operations in a single call
- **CC/BCC visibility** — `read_email` now shows CC and BCC headers when present ([PR #21](https://github.com/ArtyMcLabin/Gmail-MCP-Server/pull/21) by [@panghy](https://github.com/panghy))
- **Phishing report tools** — `report_phishing` and `batch_report_phishing` for marking messages as spam via the Gmail API ([PR #24](https://github.com/ArtyMcLabin/Gmail-MCP-Server/pull/24) by [@ShivamB25](https://github.com/ShivamB25))
- **Draft lifecycle tools** — `send_draft`, `delete_draft`, `update_draft` close the orphan-draft gap: `send_draft` atomically sends an existing draft and removes it from Drafts (no ghost copy); `update_draft` mutates a draft in place preserving its ID (no draft pile-up across iteration loops); `delete_draft` discards an abandoned draft ([PR #30](https://github.com/ArtyMcLabin/Gmail-MCP-Server/pull/30) by [@thisisambros](https://github.com/thisisambros))
- **Tool annotations** — MCP spec annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`) on all tools for safer LLM tool execution ([PR #14](https://github.com/ArtyMcLabin/Gmail-MCP-Server/pull/14) by [@bryankthompson](https://github.com/bryankthompson))
- **Download email tool** — `download_email` saves emails to disk in json/eml/txt/html formats without consuming LLM context ([PR #13](https://github.com/ArtyMcLabin/Gmail-MCP-Server/pull/13) by [@icanhasjonas](https://github.com/icanhasjonas))

All features are production-tested in daily use.

[![Star History Chart](https://api.star-history.com/svg?repos=ArtyMcLabin/Gmail-MCP-Server&type=Date)](https://star-history.com/#ArtyMcLabin/Gmail-MCP-Server&Date)

---

A Model Context Protocol (MCP) server for Gmail integration in Claude Desktop with auto authentication support. This server enables AI assistants to manage Gmail through natural language interactions.

![](https://badge.mcpx.dev?type=server 'MCP Server')


## Features

- Send emails with subject, content, **attachments**, and recipients
- **Attachments from anywhere** — send the bytes inline as base64, so a remote client with no filesystem on the server can still attach files; local paths still work for a stdio deployment
- **Download email attachments** to local filesystem
- **Download full emails** to files in json/eml/txt/html formats
- **Thread-level operations** — get full threads, list inbox threads, batch-expand threads
- **Markdown bodies rendered to HTML by default** — every composed message goes out as `multipart/alternative` (rendered HTML plus a plain-text part) unless you opt out with `mimeType`
- **Gmail signatures appended by default**: `send_email`, `draft_email`, `reply_all` and `update_draft` append the signature configured for the sending alias, never twice however many times a draft is read back and edited, with `includeSignature: false` to opt one message out
- **No more stranded drafts** — trashing a draft is refused (it leaves a message Gmail calls deleted but IMAP clients still list as a draft), and `repair_drafts` cleans up any already in that state
- **Draft edits cannot clobber your own changes** — revising a draft requires reading it first, the edit is refused if the draft changed since that read, and fields you omit keep their current values
- Full support for international characters in subject lines and email content
- Read email messages by ID with advanced MIME structure handling
- **Enhanced attachment display** showing filenames, types, sizes, and download IDs
- Search emails with various criteria (subject, sender, date range)
- **Comprehensive label management with ability to create, update, delete and list labels**
- List all available Gmail labels (system and user-defined)
- List emails in inbox, sent, or custom labels
- Mark emails as read/unread
- Move emails to different labels/folders
- Delete emails
- **Batch operations for efficiently processing multiple emails at once**
- Full integration with Gmail API
- Simple OAuth2 authentication flow with auto browser launch
- Support for both Desktop and Web application credentials
- Global credential storage for convenience

## Installation & Authentication

### Installing from this fork

```bash
git clone https://github.com/ArtyMcLabin/Gmail-MCP-Server.git
cd Gmail-MCP-Server
npm install
npm run build
```

> **Note**: The `npx @gongrzhe/server-gmail-autoauth-mcp` commands found in older docs reference the [unmaintained upstream fork](https://github.com/GongRzhe/Gmail-MCP-Server). To use **this** fork's features, install from source as shown above.

### Setting up Google Cloud credentials

1. Create a Google Cloud Project and obtain credentials:

   a. Create a Google Cloud Project:
      - Go to [Google Cloud Console](https://console.cloud.google.com/)
      - Create a new project or select an existing one
      - Enable the Gmail API for your project

   b. Create OAuth 2.0 Credentials:
      - Go to "APIs & Services" > "Credentials"
      - Click "Create Credentials" > "OAuth client ID"
      - Choose either "Desktop app" or "Web application" as application type
      - Give it a name and click "Create"
      - For Web application, add `http://localhost:3000/oauth2callback` to the authorized redirect URIs
      - Download the JSON file of your client's OAuth keys
      - Rename the key file to `gcp-oauth.keys.json`

2. Run Authentication:

   You can authenticate in two ways:

   a. Global Authentication (Recommended):
   ```bash
   # First time: Place gcp-oauth.keys.json in your home directory's .gmail-mcp folder
   mkdir -p ~/.gmail-mcp
   mv gcp-oauth.keys.json ~/.gmail-mcp/

   # Run authentication from anywhere
   node dist/index.js auth
   ```

   b. Local Authentication:
   ```bash
   # Place gcp-oauth.keys.json in your current directory
   # The file will be automatically copied to global config
   node dist/index.js auth
   ```

   The authentication process will:
   - Look for `gcp-oauth.keys.json` in the current directory or `~/.gmail-mcp/`
   - If found in current directory, copy it to `~/.gmail-mcp/`
   - Open your default browser for Google authentication
   - Save credentials as `~/.gmail-mcp/credentials.json`

   > **Note**: 
   > - After successful authentication, credentials are stored globally in `~/.gmail-mcp/` and can be used from any directory
   > - Both Desktop app and Web application credentials are supported
   > - For Web application credentials, make sure to add `http://localhost:3000/oauth2callback` to your authorized redirect URIs

3. Configure in Claude Desktop:

```json
{
  "mcpServers": {
    "gmail": {
      "command": "node",
      "args": [
        "/absolute/path/to/Gmail-MCP-Server/dist/index.js"
      ]
    }
  }
}
```

### Docker Support

If you prefer using Docker:

1. Authentication:
```bash
docker run -i --rm \
  --mount type=bind,source=/path/to/gcp-oauth.keys.json,target=/gcp-oauth.keys.json \
  -v mcp-gmail:/gmail-server \
  -e GMAIL_OAUTH_PATH=/gcp-oauth.keys.json \
  -e "GMAIL_CREDENTIALS_PATH=/gmail-server/credentials.json" \
  -p 3000:3000 \
  mcp/gmail auth
```

2. Usage:
```json
{
  "mcpServers": {
    "gmail": {
      "command": "docker",
      "args": [
        "run",
        "-i",
        "--rm",
        "-v",
        "mcp-gmail:/gmail-server",
        "-e",
        "GMAIL_CREDENTIALS_PATH=/gmail-server/credentials.json",
        "mcp/gmail"
      ]
    }
  }
}
```

### Cloud Server Authentication

For cloud server environments (like n8n), you can specify a custom callback URL during authentication:

```bash
node dist/index.js auth https://gmail.gongrzhe.com/oauth2callback
```

#### Setup Instructions for Cloud Environment

1. **Configure Reverse Proxy:**
   - Set up your n8n container to expose a port for authentication
   - Configure a reverse proxy to forward traffic from your domain (e.g., `gmail.gongrzhe.com`) to this port

2. **DNS Configuration:**
   - Add an A record in your DNS settings to resolve your domain to your cloud server's IP address

3. **Google Cloud Platform Setup:**
   - In your Google Cloud Console, add your custom domain callback URL (e.g., `https://gmail.gongrzhe.com/oauth2callback`) to the authorized redirect URIs list

4. **Run Authentication:**
   ```bash
   node dist/index.js auth https://gmail.gongrzhe.com/oauth2callback
   ```

5. **Configure in your application:**
   ```json
   {
     "mcpServers": {
       "gmail": {
         "command": "node",
         "args": [
           "/absolute/path/to/Gmail-MCP-Server/dist/index.js"
         ]
       }
     }
   }
   ```

This approach allows authentication flows to work properly in environments where localhost isn't accessible, such as containerized applications or cloud servers.

## Remote mode (claude.ai connector)

Everything above runs the server **locally over stdio** for a single account. To add Gmail to **[claude.ai](https://claude.ai)** as a custom connector instead, run the server in **remote (HTTP) mode**. It exposes a Streamable HTTP MCP endpoint guarded by OAuth 2.1: the server is its own authorization server and federates each login to Google, so every claude.ai user connects their **own** Gmail.

### How it works

```
claude.ai ──OAuth (DCR + PKCE)──▶ this server ──OAuth──▶ Google
          ◀──── opaque bearer ───            ◀── Gmail tokens ──
```

- claude.ai discovers the server's OAuth metadata, dynamically registers, and runs an authorization-code + PKCE flow against it.
- The server redirects the user to Google, receives the Gmail grant, and mints its **own** opaque bearer token mapped to that user's Google tokens.
- Each MCP request is authenticated by that bearer and routed to the caller's own Gmail client.

The server never hands Google's tokens to claude.ai. Google refresh tokens are encrypted at rest; bearer tokens and auth codes are stored hashed.

### 1. Create a Google **Web** OAuth client

Remote mode needs a **Web application** client (not Desktop). In the [Google Cloud Console](https://console.cloud.google.com/) → APIs & Services → Credentials → Create OAuth client ID → **Web application**, add this authorized redirect URI:

```
https://YOUR_DOMAIN/oauth2/google/callback
```

Download it as `gcp-oauth.keys.json` and place it in `~/.gmail-mcp/` (or point `GMAIL_OAUTH_PATH` at it). The file must contain a `"web"` block.

### 2. Configure and run

Remote mode requires a **public HTTPS URL** (claude.ai only connects to HTTPS issuers). Terminate TLS at a reverse proxy or tunnel (Cloudflare Tunnel, ngrok, a load balancer, etc.) and point `BASE_URL` at the external HTTPS address.

| Env var | Required | Description |
|---|---|---|
| `BASE_URL` | ✅ | Public HTTPS base URL, e.g. `https://gmail.example.com` (no trailing slash, no path). |
| `TOKEN_ENCRYPTION_KEY` | ✅ | Secret (≥16 chars) used to encrypt Google refresh tokens at rest. Keep it stable across restarts and back it up. |
| `PORT` | | Port to bind (default `3000`). |
| `GMAIL_MCP_SCOPES` | | Comma-separated Gmail scopes to request (default `gmail.modify,gmail.settings.basic`). See [OAuth Scopes](#oauth-scopes). |
| `MCP_ALLOWED_ORIGINS` | | Extra comma-separated `Origin` values allowed to call `/mcp` (for browser-based MCP clients). |
| `GMAIL_OAUTH_PATH` | | Path to `gcp-oauth.keys.json` if not in `~/.gmail-mcp/`. |
| `STORE_BACKEND` | | `file` or `firestore`. Defaults to `firestore` on Cloud Run (`K_SERVICE` is set), `file` everywhere else. |
| `FIRESTORE_DATABASE_ID` | | Firestore database id (default `(default)`). Firestore backend only. |
| `GOOGLE_CLOUD_PROJECT` | | GCP project for Firestore. Auto-detected on Cloud Run; `GCP_PROJECT` also works. |

```bash
npm run build
BASE_URL=https://gmail.example.com \
TOKEN_ENCRYPTION_KEY='a-long-random-secret' \
node dist/index.js http
```

The server prints its endpoints on startup. Health check: `GET /healthz`.

### 3. Add it to claude.ai

In claude.ai → **Settings → Connectors → Add custom connector**, enter your MCP endpoint:

```
https://YOUR_DOMAIN/mcp
```

claude.ai walks the OAuth flow automatically: you'll be sent to Google to sign in and grant access, then dropped back into claude.ai with Gmail connected. Each person who adds the connector authenticates their own mailbox.

### Stateless transport

The MCP endpoint is **stateless** (MCP 2025-11-25 Streamable HTTP). Sessions are optional in the spec and this server does not use them:

- No `Mcp-Session-Id` is issued at initialization, so clients never have to send one back.
- Every POST stands on its own: it carries its own bearer token, resolves its own principal, and is torn down when the response closes. Nothing about a connection is held in memory between requests.
- `GET /mcp` (the optional standalone notification stream) and `DELETE /mcp` (session teardown) both answer `405`. There are no unsolicited notifications to stream and no session to delete.

In practice that means a redeploy or a restart does not strand connected clients on a session id that no longer exists, and any instance can serve any request.

**Scaling out.** Set `STORE_BACKEND=firestore` (the default on Cloud Run) and run as many instances as you like behind a plain round-robin load balancer. No session affinity, no sticky routing.

That includes the prompts the server raises mid-call, the send-policy gate and the permanent-delete confirmation. Those are the one thing statelessness makes hard: the answer arrives as a separate HTTP request and can land on any instance, not the one holding the open call. Firestore carries it across. The asking instance records the request it is waiting on, whichever instance receives the answer publishes it against that record, and the asking instance is woken. Answers are encrypted with `TOKEN_ENCRYPTION_KEY` in transit through the store, and only the connection that was asked can answer.

With `STORE_BACKEND=file` that hand-off is in-process, which is all a single-process deployment needs.

**Firestore TTL policies.** Expiring records carry an `expireAt` timestamp. Every read re-checks expiry, so correctness never depends on deletion, but configure a TTL policy per collection to keep the database from growing without bound:

```bash
for c in oauth_pending_auths oauth_auth_codes oauth_access_tokens oauth_refresh_tokens \
         oauth_link_tickets oauth_auth_requests mcp_client_requests; do
  gcloud firestore fields ttls update expireAt --collection-group="$c" --enable-ttl
done
```

**Who a connection is.** The server holds no browser session and sets no cookie: identity comes only from the Google account signed in during the connect flow. That sign-in resumes the principal it *established* (is the primary of) and nothing else. An account that was merely linked into someone's principal as a secondary never resumes that principal, so a shared or team mailbox can be linked in two places without either side inheriting the other's mailboxes. Membership and per-account send policy are stored per principal, and unlinking a mailbox from one principal leaves it working in any other that still links it.

> **Security note.** Remote mode is a real multi-tenant service. Run it behind HTTPS, keep `TOKEN_ENCRYPTION_KEY` secret and stable, and treat `~/.gmail-mcp/oauth-store.json` as sensitive (it holds encrypted grants). The file-backed store is single-process; use the Firestore backend to run more than one instance. If a user revokes access in their Google account, they reconnect the connector to refresh the grant.

### Deploying

`.github/workflows/deploy.yml` deploys `main` to Cloud Run. It is the only path to production; do not run `gcloud run deploy` from a workstation.

Every push to `main` runs the full suite (lockfile lint, typecheck, tests) and then builds and deploys only if it passes. Authentication is Workload Identity Federation against `github-deployer@mcp-wave.iam.gserviceaccount.com`, so there are no static service account keys in the repository.

The image is tagged with the commit SHA and the revision is labelled with it, so the running commit is always recoverable:

```bash
gcloud run services describe gmail-mcp --project mcp-wave --region us-central1 \
  --format='value(spec.template.metadata.labels.commit-sha)'
```

A hand-run deploy cannot answer that question, which is how a merged security fix once sat unshipped while production served a build from an unrelated working copy.

The workflow ships **code only**. Environment variables, secrets (`TOKEN_ENCRYPTION_KEY`), scaling, and the `http` argument stay as configured on the service; change those deliberately with `gcloud`, not by editing the workflow.

**What is in the image.** The Dockerfile is two-stage: the build stage compiles `dist/` with the dev toolchain, the runtime stage installs production dependencies only (`npm ci --omit=dev --ignore-scripts`) and copies `dist/` across. Neither `typescript` nor `vitest` reaches the running container, and no dependency lifecycle script runs in it. The dependency audit gate is scoped to match (`npm audit --omit=dev`), so it reports on what is actually deployed.

## OAuth Scopes

You can limit the server's Gmail access by specifying OAuth scopes during authentication. This controls which tools are available to the LLM, reducing the attack surface for sensitive operations.

### Available Scopes

| Scope | Description |
|-------|-------------|
| `gmail.readonly` | Read-only access to emails (search, read, download attachments) |
| `gmail.modify` | Full read/write access to emails (superset of `readonly` - includes sending, modifying, deleting) |
| `gmail.compose` | Create drafts and send emails only |
| `gmail.send` | Send emails only |
| `gmail.labels` | Manage labels only |
| `gmail.settings.basic` | Manage filters and settings |

> **Note**: `gmail.modify` is a superset that includes all read capabilities. You don't need `gmail.readonly` if you have `gmail.modify`.

### Authenticating with Specific Scopes

Use the `--scopes` flag to request only the permissions you need:

```bash
# Read-only access (recommended for safe browsing)
node dist/index.js auth --scopes=gmail.readonly

# Read-only with filter management
node dist/index.js auth --scopes=gmail.readonly,gmail.settings.basic

# Full access (default behavior)
node dist/index.js auth --scopes=gmail.modify,gmail.settings.basic
```

If no `--scopes` flag is provided, the server defaults to `gmail.modify,gmail.settings.basic` for full functionality.

### Scope-to-Tool Mapping

The server automatically filters available tools based on your authorized scopes:

| Tools | Required Scope (any) |
|-------|---------------------|
| `read_email`, `search_emails`, `download_attachment` | `gmail.readonly` or `gmail.modify` |
| `list_email_labels` | `gmail.readonly`, `gmail.modify`, or `gmail.labels` |
| `send_email`, `draft_email`, `reply_all`, `send_draft` | `gmail.modify`, `gmail.compose`, or `gmail.send` |
| `delete_draft`, `update_draft` | `gmail.modify` or `gmail.compose` |
| `read_draft`, `list_drafts` | `gmail.readonly`, `gmail.modify`, or `gmail.compose` |
| `modify_email`, `delete_email`, `batch_modify_emails`, `batch_delete_emails`, `modify_thread`, `report_phishing`, `batch_report_phishing` | `gmail.modify` |
| `find_stranded_drafts` | `gmail.readonly` or `gmail.modify` |
| `repair_drafts` | `gmail.modify` |
| `create_label`, `update_label`, `delete_label`, `get_or_create_label` | `gmail.modify` or `gmail.labels` |
| `list_filters`, `get_filter`, `create_filter`, `delete_filter`, `create_filter_from_template` | `gmail.settings.basic` |
| `get_settings` | `gmail.readonly`, `gmail.modify`, or `gmail.settings.basic` |
| `set_signature`, `update_send_as` | `gmail.settings.basic` or `gmail.settings.sharing` |
| `set_vacation_responder` | `gmail.settings.basic` |

### Re-authenticating

To change your scopes, simply run the auth command again with different scopes. This will replace your existing credentials.

## Claude Code CLI Configuration

To use this MCP server with [Claude Code](https://docs.anthropic.com/en/docs/claude-code), add it to your MCP settings.

### Read-Only Configuration (Recommended for Safe Browsing)

First, authenticate with read-only scope:

```bash
node dist/index.js auth --scopes=gmail.readonly
```

Then add to your Claude Code MCP settings (`~/.claude/mcp_settings.json` or project-level `.mcp.json`):

```json
{
  "mcpServers": {
    "gmail": {
      "command": "npx",
      "args": ["/absolute/path/to/Gmail-MCP-Server/dist/index.js"]
    }
  }
}
```

With read-only scopes, only these 4 tools will be available to Claude:
- `read_email` - Read email content
- `search_emails` - Search your inbox
- `list_email_labels` - List available labels
- `download_attachment` - Download attachments

### Full Access Configuration

For full Gmail management capabilities:

```bash
node dist/index.js auth --scopes=gmail.modify,gmail.settings.basic
```

```json
{
  "mcpServers": {
    "gmail": {
      "command": "npx",
      "args": ["/absolute/path/to/Gmail-MCP-Server/dist/index.js"]
    }
  }
}
```

This enables all 23 tools including sending emails, managing labels, creating filters, reply-all, thread operations, phishing reports, and batch operations.

## Available Tools

The server provides the following tools that can be used through Claude Desktop:

### 1. Send Email (`send_email`)

Sends a new email immediately, **with optional file attachments**.

The `body` is **Markdown**. By default it is rendered to HTML and sent as a
`multipart/alternative` message: the rendered HTML plus the raw Markdown as the
plain-text part. No `mimeType` is needed for that; pass one only to override it.

Basic Email (Markdown, sent as HTML plus plain text):
```json
{
  "to": ["recipient@example.com"],
  "subject": "Meeting Tomorrow",
  "body": "Hi,\n\nJust a reminder about our **meeting tomorrow** at 10 AM.\n\n- Bring the deck\n- Dial in early\n\nBest regards",
  "cc": ["cc@example.com"],
  "bcc": ["bcc@example.com"]
}
```

**Plain text only** (opt out of HTML):
```json
{
  "to": ["recipient@example.com"],
  "subject": "Meeting Tomorrow",
  "body": "Hi,\n\nJust a reminder about our meeting tomorrow at 10 AM.\n\nBest regards",
  "mimeType": "text/plain"
}
```

**Email with Attachments:**

Each attachment is either the bytes inline, or a path on the machine running
the server. Inline is the only form available to a remote client, which has no
path on the server to name:

```json
{
  "to": ["recipient@example.com"],
  "subject": "Project Files",
  "body": "Hi,\n\nPlease find the project files attached.\n\nBest regards",
  "attachments": [
    { "filename": "document.pdf", "content": "JVBERi0xLjQK...", "mimeType": "application/pdf" },
    { "filename": "notes.txt", "content": "aGVsbG8gd29ybGQ=" }
  ]
}
```

`content` is base64. `mimeType` is inferred from the filename when omitted.
Invalid base64 is rejected rather than silently truncated.

When the server runs locally alongside the caller (stdio), a path still works:

```json
{
  "to": ["recipient@example.com"],
  "subject": "Project Files",
  "body": "Please find the files attached.",
  "attachments": ["/path/to/document.pdf", "/path/to/spreadsheet.xlsx"]
}
```

Hand-Authored HTML (bypasses Markdown rendering):
```json
{
  "to": ["recipient@example.com"],
  "subject": "Meeting Tomorrow",
  "body": "Just a reminder about our meeting tomorrow at 10 AM.",
  "htmlBody": "<h1>Meeting Reminder</h1><p>Just a reminder about our <b>meeting tomorrow</b> at 10 AM.</p>"
}
```

HTML Only (no plain-text part):
```json
{
  "to": ["recipient@example.com"],
  "subject": "Meeting Tomorrow",
  "mimeType": "text/html",
  "body": "## Meeting Reminder\n\nJust a reminder about our **meeting tomorrow** at 10 AM."
}
```

**Opting out of the signature (`includeSignature: false`):**
```json
{
  "to": ["recipient@example.com"],
  "subject": "System Notification",
  "body": "Automated alert: batch run completed successfully.",
  "includeSignature": false
}
```

By default, `send_email` and `draft_email` append the Gmail signature configured for the sending alias (`includeSignature: true`). It is never doubled: a copy already in the body is removed wherever it sits and exactly one is put back at the end, and an HTML body already carrying a `gmail_signature` block is left as it is. That matters for the `draft_email` then `read_draft` then `update_draft` cycle, because `read_draft` hands back a body with the signature already in it, and an edit that adds text below it would otherwise produce two.

The signature is read from `users.settings.sendAs` for the sending address, which needs a scope that can read settings (`gmail.readonly`, `gmail.modify`, or `gmail.settings.basic`). If it cannot be read, or the alias has no signature configured, the message still goes out, unsigned, and the tool response says so.

**Body field reference:**

| Input | Result |
| --- | --- |
| `body` only | `multipart/alternative`: rendered HTML plus the raw Markdown as the plain-text part |
| `body` + `htmlBody` | `multipart/alternative`, `htmlBody` used verbatim (not re-rendered) |
| `mimeType: "text/plain"` | single `text/plain` part, Markdown left as written |
| `mimeType: "text/html"` | single `text/html` part |
| blank `body`, no `htmlBody` | single `text/plain` part |

### 2. Draft Email (`draft_email`)
Creates a draft email without sending it. Attachments take the same two forms as `send_email`. The `body` is Markdown and follows the same HTML-by-default rules as `send_email`.

```json
{
  "to": ["recipient@example.com"],
  "subject": "Draft Report",
  "body": "Here's the draft report for your review.",
  "cc": ["manager@example.com"],
  "attachments": [{ "filename": "draft_report.docx", "content": "UEsDBBQA..." }]
}
```

### 3. Read Email (`read_email`)
Retrieves the content of a specific email by its ID. **Now shows enhanced attachment information**.

```json
{
  "messageId": "182ab45cd67ef"
}
```

**Enhanced Response includes CC/BCC headers (when present) and attachment details:**
```
Subject: Project Files
From: sender@example.com
To: recipient@example.com
CC: colleague@example.com
Date: Thu, 19 Jun 2025 10:30:00 -0400

Email body content here...

Attachments (2):
- document.pdf (application/pdf, 245 KB, ID: ANGjdJ9fkTs-i3GCQo5o97f_itG...)
- spreadsheet.xlsx (application/vnd.openxmlformats-officedocument.spreadsheetml.sheet, 89 KB, ID: BWHkeL8gkUt-j4HDRp6o98g_juI...)
```

### 4. Download Attachment (`download_attachment`)

Pass `messageId` and `attachmentId` from `read_email`. When the connection has
multiple accounts, pass the exact `account` as well.

- **Local stdio:** saves the attachment in the current directory. Optional
  `savePath` and `filename` select another local destination.
- **Hosted HTTP:** returns a short-lived capability such as
  `https://gmail.example/download#<capability>`. The fragment is a credential for one attachment.
  Send it in the `Authorization: Bearer <capability>` header to the same URL
  without the fragment. Disable redirects and do not log the URL or header.
  The capability expires within 15 minutes or when its originating connection
  expires, whichever comes first. Revoking the connection or unlinking the
  mailbox also prevents later retrieval. Hosted downloads are limited to 30 MiB.
- **Inline:** set `returnContent: true` for an MCP image or embedded resource,
  limited to 10 MiB. Inline bytes enter the MCP result and may consume context.
  Gmail can issue different attachment identifiers on separate message reads;
  use the identifier returned by `read_email` rather than matching it against
  a later read. If the filename is unavailable, the download uses `attachment`.

Hosted mode rejects `savePath` and `filename` because those paths belong to the
server, not the remote client. A failed or oversized request does not create a
server-side attachment file.
For failed attachment requests, hosted logs include the provider status when
available or a predefined failure category. They exclude mailbox content and
capability credentials.

### 5. Search Emails (`search_emails`)
Searches for emails using Gmail search syntax.

```json
{
  "query": "from:sender@example.com after:2024/01/01 has:attachment",
  "maxResults": 10
}
```

### 6. Modify Email (`modify_email`)
Adds or removes labels from emails (move to different folders, archive, etc.).

```json
{
  "messageId": "182ab45cd67ef",
  "addLabelIds": ["IMPORTANT"],
  "removeLabelIds": ["INBOX"]
}
```

### 7. Delete Email (`delete_email`)
Permanently deletes an email.

```json
{
  "messageId": "182ab45cd67ef"
}
```

### 8. List Email Labels (`list_email_labels`)
Retrieves all available Gmail labels.

```json
{}
```

### 9. Create Label (`create_label`)
Creates a new Gmail label.

```json
{
  "name": "Important Projects",
  "messageListVisibility": "show",
  "labelListVisibility": "labelShow"
}
```

### 10. Update Label (`update_label`)
Updates an existing Gmail label.

```json
{
  "id": "Label_1234567890",
  "name": "Urgent Projects",
  "messageListVisibility": "show",
  "labelListVisibility": "labelShow"
}
```

### 11. Delete Label (`delete_label`)
Deletes a Gmail label.

```json
{
  "id": "Label_1234567890"
}
```

### 12. Get or Create Label (`get_or_create_label`)
Gets an existing label by name or creates it if it doesn't exist.

```json
{
  "name": "Project XYZ",
  "messageListVisibility": "show",
  "labelListVisibility": "labelShow"
}
```

### 13. Batch Modify Emails (`batch_modify_emails`)
Modifies labels for multiple emails in efficient batches.

```json
{
  "messageIds": ["182ab45cd67ef", "182ab45cd67eg", "182ab45cd67eh"],
  "addLabelIds": ["IMPORTANT"],
  "removeLabelIds": ["INBOX"],
  "batchSize": 50
}
```

### 14. Batch Delete Emails (`batch_delete_emails`)
Permanently deletes multiple emails in efficient batches.

```json
{
  "messageIds": ["182ab45cd67ef", "182ab45cd67eg", "182ab45cd67eh"],
  "batchSize": 50
}
```

### 15. Create Filter (`create_filter`)
Creates a new Gmail filter with custom criteria and actions.

```json
{
  "criteria": {
    "from": "newsletter@company.com",
    "hasAttachment": false
  },
  "action": {
    "addLabelIds": ["Label_Newsletter"],
    "removeLabelIds": ["INBOX"]
  }
}
```

### 16. List Filters (`list_filters`)
Retrieves all Gmail filters.

```json
{}
```

### 17. Get Filter (`get_filter`)
Gets details of a specific Gmail filter.

```json
{
  "filterId": "ANe1Bmj1234567890"
}
```

### 18. Delete Filter (`delete_filter`)
Deletes a Gmail filter.

```json
{
  "filterId": "ANe1Bmj1234567890"
}
```

### 19. Create Filter from Template (`create_filter_from_template`)
Creates a filter using pre-defined templates for common scenarios.

```json
{
  "template": "fromSender",
  "parameters": {
    "senderEmail": "notifications@github.com",
    "labelIds": ["Label_GitHub"],
    "archive": true
  }
}
```

### 20. Reply All (`reply_all`)
Replies to all recipients of an email. Automatically fetches the original email to build the recipient list and sets proper threading headers (`In-Reply-To`, `References`, `threadId`).

**How it works:**
1. Fetches the original email by `messageId`
2. Builds **To** from the original sender (From header)
3. Builds **CC** from original To + CC, excluding your own email
4. Sets threading headers so the reply lands in the correct thread
5. Sends via the existing `send_email` pipeline, so the same Markdown-to-HTML default, attachments and `mimeType` overrides apply

```json
{
  "messageId": "182ab45cd67ef",
  "body": "Thanks for the update, everyone. I'll review and **get back to you** today."
}
```

**With hand-authored HTML and attachments:**
```json
{
  "messageId": "182ab45cd67ef",
  "body": "Thanks for the update. See attached notes.",
  "htmlBody": "<p>Thanks for the update. See attached notes.</p>",
  "attachments": [{ "filename": "notes.pdf", "content": "JVBERi0xLjQK..." }]
}
```

**Opting out of the signature (`includeSignature: false`):**
```json
{
  "messageId": "182ab45cd67ef",
  "body": "Acknowledged.",
  "includeSignature": false
}
```

Parameters:
- `messageId` (required): ID of the email to reply to
- `body` (required): Reply body in Markdown, rendered to HTML by default
- `includeSignature` (optional, default `true`): whether to append the sender's configured Gmail signature. It is never doubled: a copy already in the body is removed wherever it sits and exactly one is put back at the end, and an HTML body already carrying a `gmail_signature` block is left as it is.
- `htmlBody` (optional): Explicit HTML body, used verbatim instead of the rendered Markdown
- `mimeType` (optional): override the default `multipart/alternative`; `text/plain` for plain text only, `text/html` for HTML only
- `attachments` (optional): Array of attachments, each either `{filename, content (base64), mimeType?}` or a path on the machine running the server
- `from` (optional): Send-as alias to send the reply from
### 21. Modify Thread (`modify_thread`)
Atomically modifies labels on an entire thread (all messages at once). Solves the problem where archiving only the latest message leaves older messages in the inbox.

```json
{
  "threadId": "182ab45cd67ef",
  "addLabelIds": ["IMPORTANT"],
  "removeLabelIds": ["INBOX"]
}
```

### 22. Report Phishing (`report_phishing`)
Reports a message as phishing using the closest public Gmail API behavior by applying the SPAM label.

```json
{
  "messageId": "182ab45cd67ef"
}
```

> **Note**: The Gmail API does not expose the full native "Report phishing" workflow. This tool applies the SPAM label as the closest available approximation.

### 23. Batch Report Phishing (`batch_report_phishing`)
Reports multiple messages as phishing in efficient batches.

```json
{
  "messageIds": ["182ab45cd67ef", "182ab45cd67eg", "182ab45cd67eh"],
  "batchSize": 50
}
```

### 24. Send Draft (`send_draft`)
Atomically sends an existing draft via `users.drafts.send` and removes it from the Drafts folder in the same operation — no orphan/ghost draft left behind. Use after a `draft_email` (or `update_draft`) once the content is confirmed.

```json
{
  "draftId": "r-1234567890123456789"
}
```

### 25. Read Draft (`read_draft`)

Reads an outstanding draft's current content, plus the `baseToken` that `update_draft` requires.

```json
{
  "draftId": "r-1234567890123456789"
}
```

Returns the recipients, subject, both body representations, any attachments, and:

```
baseToken: v1:msg-abc123:hist-456
```

**Call this before every `update_draft`.** The user may have opened the draft in Gmail and rewritten it since the agent last saw it.

### 26. List Drafts (`list_drafts`)

Lists outstanding drafts with recipients, subject and a snippet, so a draft can be found by what it says rather than by a remembered ID.

```json
{
  "maxResults": 25
}
```

A draft whose metadata cannot be read is listed with the reason, rather than omitted. Dropping it would understate how many drafts the mailbox holds.

### 27. Update Draft (`update_draft`)

Revises a draft in place via `users.drafts.update`, **preserving the draft ID**, so an iteration loop does not accumulate copies in Drafts.

```json
{
  "draftId": "r-1234567890123456789",
  "baseToken": "v1:msg-abc123:hist-456",
  "subject": "Revised Report"
}
```

**Opting out of the signature:**
```json
{
  "draftId": "r-1234567890123456789",
  "baseToken": "v1:msg-abc123:hist-456",
  "body": "Short reply without signature.",
  "includeSignature": false
}
```

`update_draft` appends the sender's configured Gmail signature by default (`includeSignature: true`), and never doubles it. Keeping the draft's existing body leaves the copy already there. Handing back a body read from `read_draft`, with the signature still in it and new text added below, moves that copy to the end rather than adding a second one.

#### It cannot overwrite what you wrote

`drafts.update` is documented as "Replaces a draft's content": the whole message is rebuilt from what the caller supplies. That makes the obvious implementation destructive, because an agent revising a draft you have since edited will happily rebuild it from its own stale memory.

Three things prevent that:

**1. An edit must prove it read the draft.** `baseToken` is required. Without it the edit is refused:

```
Editing a draft requires the current content. Call read_draft on "r-123..." first,
then pass its baseToken back.
```

**2. The draft is re-read at edit time and the token compared.** If it changed since you read it, the edit is refused *and the current content is handed back* so the agent can fold your changes in:

```
This draft changed after you read it, so the edit was refused to avoid overwriting
those changes. You based the edit on "v1:msg-abc:hist-456" but the draft is now at
"v1:msg-def:hist-789".
```

The token is `v1:<messageId>:<historyId>`. Both halves are compared because Gmail documents [`Message.historyId`](https://developers.google.com/workspace/gmail/api/reference/rest/v1/users.messages) as "The ID of the last history record that modified this message", while `Message.id` is immutable for a given message but an edit may swap the message out entirely. Comparing both is correct either way, so the guard does not depend on which one Gmail does.

**3. Omitted fields are preserved, not blanked.** `to`, `subject`, `body`, `cc` and `bcc` are all optional now. Anything you leave out is carried over from the live draft, so changing the subject leaves a body you rewrote untouched. The response says what it did:

When rebuilding a draft, the server also carries over its sender, Gmail thread ID, RFC `Message-ID`, `Date`, `In-Reply-To`, and complete `References` chain unless the edit explicitly supplies a new sender or reply target. The Gmail API `Message.id` used by the staleness token is separate from the RFC `Message-ID` header. Changing `inReplyTo` starts the reference chain at that new target rather than retaining an unrelated prior chain. Omitting `threadId`, or repeating the draft's current thread ID, preserves the existing reply metadata. To retarget a draft to a different thread, pass both its nonblank `threadId` and a nonblank `inReplyTo` parent. That resets `References` to the supplied parent, even if the parent is the same message as before, unless an internal caller supplies a replacement chain explicitly.

```
Draft r-123... updated (ID unchanged). Changes: replaced subject; kept the draft's
existing to, body, cc, bcc.
New baseToken for further edits: v1:msg-ghi:hist-012
```

That new token means consecutive edits do not need another `read_draft` between them.

#### Attachments

An edit to a draft that already has attachments is **refused** unless you either re-supply them with `attachments` or pass `dropAttachments: true`:

```
This draft has 1 attachment(s) (contract.pdf) that an edit cannot preserve: Gmail
holds the bytes and rebuilding the message needs them again. Re-supply them with
"attachments" (inline base64, or a path on the machine running this server), or
pass "dropAttachments": true to remove them deliberately.
```

Gmail stores the attachment bytes and this server does not retain them between calls, so rebuilding the MIME body needs them again. Silently dropping them was the old behavior.

#### One thing that is not preserved

Display names in recipient headers. `Jason Waldrip <jason@example.com>` is preserved as `jason@example.com`, because the message builder validates recipients as bare addresses. Delivery is unaffected.

### 28. Delete Draft (`delete_draft`)
Discards an abandoned draft via `users.drafts.delete`.

```json
{
  "draftId": "r-1234567890123456789"
}
```

#### Canonical draft lifecycle

Draft message ids rotate whenever a draft is saved (by the user in Gmail or by an update), so a message id captured from `search_emails` can 404 later; that reads as deletion but is not. Identify drafts with `list_drafts` or by re-searching, and address them by their stable `r`-prefixed draft id.

```
draft_email(...) → draftId
  ↓ (user wants changes)
read_draft(draftId) → baseToken + current content   // always, the user may have edited it
  ↓
update_draft(draftId, baseToken, ...)               // mutate in place, same ID
  ↓ (user confirms)
send_draft(draftId)                                  // atomic send + draft removal
```

Or abort: `delete_draft(draftId)`.

### 33. Find Stranded Drafts (`find_stranded_drafts`)

Finds messages holding both the `DRAFT` and `TRASH` labels.

```json
{}
```

Gmail labels are not exclusive, so a message can be both a draft and trashed. The two client families then disagree about what it is: **Gmail's web UI honours `TRASH`** and collapses the message into the "N deleted messages in this conversation" affordance, while **IMAP clients (Apple Mail, Outlook, Thunderbird) map labels onto folders**, so `DRAFT` still present means the message keeps showing up in the Drafts folder, indefinitely, as something you can open and try to edit.

This state comes from trashing a draft *message* (adding the `TRASH` label) instead of discarding the *draft* (`delete_draft`). `trash_email` and `batch_trash_emails` now refuse to trash a draft for exactly this reason, so the state should not arise again; this tool finds any that already exist.

### 34. Repair Stranded Drafts (`repair_drafts`)

Resolves DRAFT+TRASH messages into one consistent state, in either direction:

```json
{
  "mode": "restore",
  "messageIds": ["optional", "specific", "ids"]
}
```

| Mode | Removes | Result |
| --- | --- | --- |
| `restore` | `TRASH` | A live draft again, visible and editable in Gmail **and** IMAP clients |
| `discard` | `DRAFT` | An ordinary trashed message; IMAP Drafts folders stop listing it; Gmail purges it on its own schedule |

Neither mode deletes anything. The message and its content stay in the mailbox either way, so a wrong choice is recoverable by re-adding the other label with `modify_email`. Omit `messageIds` to repair every stranded draft in the mailbox.

> **Guards at every sink:** `trash_email`, `batch_trash_emails`, `modify_email`, `batch_modify_emails` and `modify_thread` all refuse to add `TRASH` to a draft. Discard drafts with `delete_draft`.

### 35. Get Mailbox Settings (`get_settings`)

Reads the whole `users.settings` surface in one call: send-as addresses and their signatures, vacation responder, auto-forwarding, forwarding addresses, delegates, IMAP, POP and display language.

```json
{}
```

**Each section reports its own state.** Some settings are only readable by domain-wide-delegated service accounts (`delegates.list` is documented that way), so under normal per-user OAuth that section is refused. When a read fails the section says so:

```
## Delegates
Could not read this section: not permitted (403): Delegation is not supported for this account.
```

Send-as entries print the signature twice: a tag-stripped one-line preview for skimming, then `signature html:` with the stored markup verbatim. The full markup matters because `set_signature` replaces rather than merges, so anything the reader cannot see is content a caller would destroy without ever knowing it existed.

It never prints `None configured.` for a section it could not read. "No delegates" and "not allowed to ask about delegates" are different answers, and only one of them is safe to act on. `None configured.` appears only when the read actually succeeded and came back empty.

This makes the tool usable as a quick exfiltration check: auto-forwarding and forwarding addresses are readable with ordinary scopes, so you can see whether anything is siphoning mail out of the account.

### 36. Set Signature (`set_signature`)

Sets the Gmail signature on a send-as address. The signature is **Markdown**, rendered to HTML before saving, consistent with how message bodies work.

```json
{
  "signature": "**Jason Waldrip**\nCTO\n[imacto.com](https://imacto.com)"
}
```

Targets the account's default From address unless `sendAsEmail` names another. Pass `signatureHtml` instead to save hand-authored HTML verbatim, or `"signature": ""` to clear it.

> **Gmail signature integration.** This is the signature the server appends to outgoing mail by default (`send_email`, `draft_email`, `reply_all`, `update_draft`), and it is also what Gmail's web composer uses. Set `includeSignature: false` on any send or draft call to opt out for that message.

Gmail sanitizes signature HTML server-side. The tool reads back what Gmail stored and tells you when it differs from what was sent.

### 37. Update Send-As Address (`update_send_as`)

Updates the identity fields of a send-as address. Uses `sendAs.patch`, so fields you do not pass are left alone.

```json
{
  "displayName": "Jason Waldrip",
  "replyToAddress": "jason@example.com"
}
```

| Field | Notes |
| --- | --- |
| `displayName` | Name in the From header. Empty string clears it. |
| `replyToAddress` | Adds a Reply-To header. Empty string removes it. |
| `treatAsAlias` | Custom From addresses only. |
| `makeDefault` | Only `true` is accepted: an account always has exactly one default, changed by promoting another address. |

Gmail documents that a `displayName` update on the primary address **silently fails** when an admin has disabled name changes: the request succeeds and nothing changes. This tool compares the response against what it asked for and reports any field Gmail accepted but ignored, rather than claiming success.

Use `set_signature` for the signature; this tool does not touch it.

### 38. Set Vacation Responder (`set_vacation_responder`)

Turns the out-of-office auto-reply on or off.

```json
{
  "enabled": true,
  "subject": "Out of office",
  "body": "I'm away until **Monday**. For anything urgent, contact the team.",
  "startTime": "2026-08-20",
  "endTime": "2026-08-27T17:00:00-07:00"
}
```

- `body` is Markdown, rendered to HTML. `bodyHtml` saves HTML verbatim.
- `startTime` / `endTime` accept an ISO date or datetime. **A bare date means UTC midnight**, so pass an offset when the exact local hour matters. Both are optional; with neither, the responder runs until turned off.
- `restrictToContacts` limits replies to your contacts; `restrictToDomain` limits them to your own domain (Workspace only).

`updateVacation` replaces the entire resource, so this tool reads the current settings and merges your fields over them. Changing only the subject keeps the existing body, and `{"enabled": false}` turns the responder off without discarding the stored message.

Gmail requires a nonempty subject or body to enable the responder. That is checked against the merged result, so enabling against a body you set earlier works without repeating it.

### Settings this server deliberately does not write

| Setting | Why not |
| --- | --- |
| Auto-forwarding | `updateAutoForwarding` is documented as "only available to service account clients that have been delegated domain-wide authority". Under this server's per-user OAuth it cannot succeed, so there is no tool for it. Reading it works and is included in `get_settings`. |
| Delegates, forwarding-address creation | Same domain-wide-delegation restriction. |
| Send-as alias create / delete / verify | Require `gmail.settings.sharing` plus domain-wide delegation for addresses other than the primary. |
| IMAP, POP, display language | Readable via `get_settings`. These are one-time client-setup toggles; an agent changing them on your behalf is almost always wrong, so they are read-only here. |

## Filter Management Features

### Filter Criteria

You can create filters based on various criteria:

| Criteria | Example | Description |
|----------|---------|-------------|
| `from` | `"sender@example.com"` | Emails from a specific sender |
| `to` | `"recipient@example.com"` | Emails sent to a specific recipient |
| `subject` | `"Meeting"` | Emails with specific text in subject |
| `query` | `"has:attachment"` | Gmail search query syntax |
| `negatedQuery` | `"spam"` | Text that must NOT be present |
| `hasAttachment` | `true` | Emails with attachments |
| `size` | `10485760` | Email size in bytes |
| `sizeComparison` | `"larger"` | Size comparison (`larger`, `smaller`) |

### Filter Actions

Filters can perform the following actions:

| Action | Example | Description |
|--------|---------|-------------|
| `addLabelIds` | `["IMPORTANT", "Label_Work"]` | Add labels to matching emails |
| `removeLabelIds` | `["INBOX", "UNREAD"]` | Remove labels from matching emails |
| `forward` | `"backup@example.com"` | Forward emails to another address |

### Filter Templates

The server includes pre-built templates for common filtering scenarios:

#### 1. From Sender Template (`fromSender`)
Filters emails from a specific sender and optionally archives them.

```json
{
  "template": "fromSender",
  "parameters": {
    "senderEmail": "newsletter@company.com",
    "labelIds": ["Label_Newsletter"],
    "archive": true
  }
}
```

#### 2. Subject Filter Template (`withSubject`)
Filters emails with specific subject text and optionally marks as read.

```json
{
  "template": "withSubject",
  "parameters": {
    "subjectText": "[URGENT]",
    "labelIds": ["Label_Urgent"],
    "markAsRead": false
  }
}
```

#### 3. Attachment Filter Template (`withAttachments`)
Filters all emails with attachments.

```json
{
  "template": "withAttachments",
  "parameters": {
    "labelIds": ["Label_Attachments"]
  }
}
```

#### 4. Large Email Template (`largeEmails`)
Filters emails larger than a specified size.

```json
{
  "template": "largeEmails",
  "parameters": {
    "sizeInBytes": 10485760,
    "labelIds": ["Label_Large"]
  }
}
```

#### 5. Content Filter Template (`containingText`)
Filters emails containing specific text and optionally marks as important.

```json
{
  "template": "containingText",
  "parameters": {
    "searchText": "invoice",
    "labelIds": ["Label_Finance"],
    "markImportant": true
  }
}
```

#### 6. Mailing List Template (`mailingList`)
Filters mailing list emails and optionally archives them.

```json
{
  "template": "mailingList",
  "parameters": {
    "listIdentifier": "dev-team",
    "labelIds": ["Label_DevTeam"],
    "archive": true
  }
}
```

### Common Filter Examples

Here are some practical filter examples:

**Auto-organize newsletters:**
```json
{
  "criteria": {
    "from": "newsletter@company.com"
  },
  "action": {
    "addLabelIds": ["Label_Newsletter"],
    "removeLabelIds": ["INBOX"]
  }
}
```

**Handle promotional emails:**
```json
{
  "criteria": {
    "query": "unsubscribe OR promotional"
  },
  "action": {
    "addLabelIds": ["Label_Promotions"],
    "removeLabelIds": ["INBOX", "UNREAD"]
  }
}
```

**Priority emails from boss:**
```json
{
  "criteria": {
    "from": "boss@company.com"
  },
  "action": {
    "addLabelIds": ["IMPORTANT", "Label_Boss"]
  }
}
```

**Large attachments:**
```json
{
  "criteria": {
    "size": 10485760,
    "sizeComparison": "larger",
    "hasAttachment": true
  },
  "action": {
    "addLabelIds": ["Label_LargeFiles"]
  }
}
```

## Advanced Search Syntax

The `search_emails` tool supports Gmail's powerful search operators:

| Operator | Example | Description |
|----------|---------|-------------|
| `from:` | `from:john@example.com` | Emails from a specific sender |
| `to:` | `to:mary@example.com` | Emails sent to a specific recipient |
| `subject:` | `subject:"meeting notes"` | Emails with specific text in the subject |
| `has:attachment` | `has:attachment` | Emails with attachments |
| `after:` | `after:2024/01/01` | Emails received after a date |
| `before:` | `before:2024/02/01` | Emails received before a date |
| `is:` | `is:unread` | Emails with a specific state |
| `label:` | `label:work` | Emails with a specific label |

You can combine multiple operators: `from:john@example.com after:2024/01/01 has:attachment`

## Advanced Features

### **Email Attachment Support**

The server provides comprehensive attachment functionality:

- **Sending Attachments**: Supply each attachment inline as `{filename, content (base64), mimeType?}`, or as a path on the machine running the server. Remote clients have no server-side path, so inline is their only form.
- **Attachment Detection**: Automatically detects MIME types and file sizes
- **Download Capability**: Download any email attachment to your local filesystem
- **Enhanced Display**: View detailed attachment information including filenames, types, sizes, and download IDs
- **Multiple Formats**: Support for all common file types (documents, images, archives, etc.)
- **RFC822 Compliance**: Uses Nodemailer for proper MIME message formatting

**Supported File Types**: All standard file types including PDF, DOCX, XLSX, PPTX, images (PNG, JPG, GIF), archives (ZIP, RAR), and more.

### Email Content Extraction

The server intelligently extracts email content from complex MIME structures:

- Prioritizes plain text content when available
- Falls back to HTML content if plain text is not available
- Handles multi-part MIME messages with nested parts
- **Processes attachments information (filename, type, size, download ID)**
- Preserves original email headers (From, To, Subject, Date)

### International Character Support

The server fully supports non-ASCII characters in email subjects and content, including:
- Turkish, Chinese, Japanese, Korean, and other non-Latin alphabets
- Special characters and symbols
- Proper encoding ensures correct display in email clients

### Comprehensive Label Management

The server provides a complete set of tools for managing Gmail labels:

- **Create Labels**: Create new labels with customizable visibility settings
- **Update Labels**: Rename labels or change their visibility settings
- **Delete Labels**: Remove user-created labels (system labels are protected)
- **Find or Create**: Get a label by name or automatically create it if not found
- **List All Labels**: View all system and user labels with detailed information
- **Label Visibility Options**: Control how labels appear in message and label lists

Label visibility settings include:
- `messageListVisibility`: Controls whether the label appears in the message list (`show` or `hide`)
- `labelListVisibility`: Controls how the label appears in the label list (`labelShow`, `labelShowIfUnread`, or `labelHide`)

These label management features enable sophisticated organization of emails directly through Claude, without needing to switch to the Gmail interface.

### Batch Operations

The server includes efficient batch processing capabilities:

- Process up to 50 emails at once (configurable batch size)
- Automatic chunking of large email sets to avoid API limits
- Detailed success/failure reporting for each operation
- Graceful error handling with individual retries
- Perfect for bulk inbox management and organization tasks

## Security Notes

- OAuth credentials are stored securely in your local environment (`~/.gmail-mcp/`)
- The server uses offline access to maintain persistent authentication
- Never share or commit your credentials to version control
- Regularly review and revoke unused access in your Google Account settings
- Credentials are stored globally but are only accessible by the current user
- **Attachment files are processed locally and never stored permanently by the server**

## Troubleshooting

1. **OAuth Keys Not Found**
   - Make sure `gcp-oauth.keys.json` is in either your current directory or `~/.gmail-mcp/`
   - Check file permissions

2. **Invalid Credentials Format**
   - Ensure your OAuth keys file contains either `web` or `installed` credentials
   - For web applications, verify the redirect URI is correctly configured

3. **Port Already in Use**
   - If port 3000 is already in use, please free it up before running authentication
   - You can find and stop the process using that port

4. **Batch Operation Failures**
   - If batch operations fail, they automatically retry individual items
   - Check the detailed error messages for specific failures
   - Consider reducing the batch size if you encounter rate limiting

5. **Attachment Issues**
   - **File Not Found**: A file path is resolved on the machine running the server. If you are talking to a remote server, no path of yours exists there: send the bytes inline as `{filename, content}` instead.
   - **Not Valid Base64**: Inline `content` must be base64. It is validated rather than silently truncated, so fix the encoding rather than retrying.
   - **Permission Errors**: For the path form, check that the server has read access to the file
   - **Size Limits**: Gmail has a 25MB attachment size limit per email
   - **Download Failures**: Verify you have write permissions to the download directory

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

### Branch workflow

This repo uses a **two-branch model**:

- **`main`** — stable. Only receives changes promoted from `experimental` after they're confirmed working. PRs are **never** merged directly into `main`.
- **`experimental`** — staging / active development. All PRs are retargeted here and merged into `experimental` first.

Lifecycle of a contribution:

```
PR opened (any base)
  → retargeted to `experimental`
  → security audit + review + CI
  → merged into `experimental`
  → soak / verify on experimental
  → `experimental` promoted to `main` (maintainer confirms)
```

Open your PR against `experimental` when possible. If you target `main`, a maintainer will retarget it to `experimental` before merge.

**CI requires README updates** — every push to `main` and every PR must include a README.md change (even a version bump or changelog entry). This ensures documentation stays current as the codebase evolves.

To bypass for commits that genuinely don't need a docs update (dependency bumps, CI config changes), include `[skip-readme]` or `[no-readme]` in your commit message or PR title.


## Running evals

The evals package loads an mcp client that then runs the index.ts file, so there is no need to rebuild between tests. You can load environment variables by prefixing the npx command. Full documentation can be found [here](https://www.mcpevals.io/docs).

```bash
OPENAI_API_KEY=your-key  npx mcp-eval src/evals/evals.ts src/index.ts
```

## License

MIT

## Support

If you encounter any issues or have questions, please [file an issue](https://github.com/ArtyMcLabin/Gmail-MCP-Server/issues).
