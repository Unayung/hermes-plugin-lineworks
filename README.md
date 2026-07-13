# Hermes LINE WORKS Platform Plugin

Hermes Agent gateway platform plugin for **LINE WORKS** (Works Mobile), aligned with the npm package [`@unayung/lineworks@0.9.0`](https://www.npmjs.com/package/@unayung/lineworks) for its **service-account-only** surface. Per-user-OAuth surfaces (mail, board, and the `oauth`/consent-flow routes) are intentionally not ported — see "Known gaps" below.

This is a Hermes-native Python plugin, not the OpenClaw TypeScript package.

## Features

- inbound LINE WORKS bot webhooks at `/lineworks/webhook`
- `X-WORKS-Signature` HMAC-SHA256 verification
- service-account JWT bearer auth via `https://auth.worksmobile.com/oauth2/v2.0/token`
- access-token cache with refresh skew + single-flight lock per account
- inbound text, image, file, sticker, location, postback normalization
- inbound `joined`/`left` (member join/leave) and `begin`/`end` (1:1 talk start/end) webhook events are recognized and logged (structured log line with type/channelId/members) — no downstream consumer wired up yet
- image/file download into local temp files so Hermes vision/document tools can see them
- outbound text, image URL, local image upload, file upload
- rich outbound directives compatible with npm 0.9.0:
  - `[[flex: <altText> ||| <JSON>]]`
  - `[[location: <title> | <address> | <lat> | <lng>]]`
  - `[[quick_replies: Label, More > https://example.com, Payload > data:x=1]]`
- multi-account config compatible with the OpenClaw plugin style
- optional group mention gate
- optional sender profile enrichment via Directory API (`user.profile.read`)
- Hermes tools for official LINE WORKS REST APIs:
  - `lineworks_calendar` — list/create calendar events (`calendar`, `calendar.read`)
  - `lineworks_task` — **DISABLED**: the Task API rejects service-account tokens
    (verified live: 403 "Not allowed api"); needs per-user OAuth, not implemented
  - `lineworks_drive` — **DISABLED**: same per-user OAuth requirement as Task
  - `lineworks_channel` — list a bot channel's members (paginated, bot's own id excluded) or fetch its info/title/type (`bot`, `bot.read`)
  - `lineworks_directory` — list every user or group in the LINE WORKS domain (paginated org directory; `user.read`/`user` or `group.read`/`group`)
  - `lineworks_persistent_menu` — get/register/delete the bot's persistent menu, up to 4 actions (`bot`, `bot.read`)
  - all listing tools **fail closed**: an API/HTTP error surfaces as an explicit tool error, never a fabricated empty list

## Install

Local checkout:

```bash
hermes plugins install /absolute/path/to/hermes-plugin-lineworks
hermes gateway restart
```

From GitHub once published:

```bash
hermes plugins install https://github.com/Unayung/hermes-plugin-lineworks.git
hermes gateway restart
```

For pip distribution, this package exposes the Hermes entry point:

```toml
[project.entry-points."hermes_agent.plugins"]
lineworks = "lineworks_platform"
```

## LINE WORKS Developer Console

In <https://developers.worksmobile.com/console/>:

1. create an app
2. issue a Service Account and download the PKCS#8 PEM private key
3. grant scopes:
   - `bot` — send messages
   - `bot.read` — download bot attachments
   - `user.profile.read` — optional, sender profile enrichment
   - `calendar`, `calendar.read` — calendar tool
   - `task`, `task.read` — task tool
   - `file`, `file.read` — Drive tool
   - `user.read` / `group.read` (or `directory`, `directory.read`) — optional, `lineworks_directory` tool; not requested by default (add `["user.read", "group.read"]` to that account's `extra_scopes` config to opt in)
4. create a bot and copy Bot ID + Bot Secret
5. enable callback events, at minimum:
   - `message.text`
   - `message.image`
   - `message.file` optional
   - `message.sticker`, `message.location`, `postback` optional
   - `joined`, `left`, `begin`, `end` optional — recognized and logged, no downstream behavior yet
6. set callback URL:

```text
https://<your-gateway-host>/lineworks/webhook
```

Hermes must be publicly reachable: VPS reverse proxy, Cloudflare Tunnel, Tailscale Funnel, or ngrok.

## Configure Hermes

Minimal `~/.hermes/config.yaml`:

```yaml
gateway:
  platforms:
    lineworks:
      enabled: true
      extra:
        port: 3981
        client_id: "<app client ID>"
        client_secret: "<app client secret>"
        service_account: "<uuid>.serviceaccount@<domain>"
        private_key_file: "/home/you/.hermes/keys/lineworks.pem"
        bot_id: "<bot ID>"
        bot_secret: "<bot secret>"
        domain_id: "<domain ID>"          # optional
        dm_policy: "pairing"              # open | allowlist | pairing | disabled
        group_policy: "allowlist"         # open | allowlist | disabled
        group_require_mention: true
        bot_mention_handle: "Hermes"
        sender_profile_enrichment: true
```

CamelCase aliases from the npm/OpenClaw config are also accepted (`clientId`, `privateKeyFile`, `groupRequireMention`, etc.).

Env fallback:

```bash
LINEWORKS_CLIENT_ID=...
LINEWORKS_CLIENT_SECRET=...
LINEWORKS_SERVICE_ACCOUNT=...
LINEWORKS_PRIVATE_KEY_FILE=/home/you/.hermes/keys/lineworks.pem
LINEWORKS_BOT_ID=...
LINEWORKS_BOT_SECRET=...
LINEWORKS_DOMAIN_ID=...
LINEWORKS_PORT=3981
```

`private_key_file` is strongly preferred. Inline PEMs inside YAML/JSON love to get mangled. ask me how i know. actually don't.

## Multiple accounts

```yaml
gateway:
  platforms:
    lineworks:
      enabled: true
      extra:
        port: 3981
        accounts:
          main:
            client_id: "..."
            client_secret: "..."
            service_account: "..."
            private_key_file: "/home/you/.hermes/keys/main.pem"
            bot_id: "..."
            bot_secret: "..."
          support:
            client_id: "..."
            client_secret: "..."
            service_account: "..."
            private_key_file: "/home/you/.hermes/keys/support.pem"
            bot_id: "..."
            bot_secret: "..."
            webhook_path: "/lineworks/support/webhook"
```

## Send targets

Inbound messages use Hermes chat IDs:

- DMs: `user:<lineworks-user-id>`
- groups/channels: `channel:<lineworks-channel-id>`

Examples:

```text
send_message(target="lineworks:user:abc123", message="hello")
send_message(target="lineworks:channel:room123", message="hello group")
```

## Agent tools

After the plugin is loaded, Hermes registers these tool calls:

```text
lineworks_calendar(action="list", user_id="...", start="2026-05-01T00:00:00+09:00", end="2026-05-31T23:59:59+09:00")
lineworks_calendar(action="create", user_id="...", event={...})
lineworks_task(action="list", user_id="...", status="TODO")
lineworks_task(action="create", user_id="...", task={...})
lineworks_task(action="complete", task_id="...")
lineworks_drive(action="list", user_id="...", file_id="root")
lineworks_drive(action="download", user_id="...", file_id="...", output_path="/tmp/file")
lineworks_drive(action="upload", user_id="...", parent_file_id="root", file_path="/tmp/file.pdf")
lineworks_channel(action="members", channel_id="...")
lineworks_channel(action="info", channel_id="...")
lineworks_directory(action="list_users")
lineworks_directory(action="list_groups")
lineworks_persistent_menu(action="get")
lineworks_persistent_menu(action="register", actions=[{"type": "message", "label": "Help", "text": "help"}])
lineworks_persistent_menu(action="delete")
```

Calendar list follows LINE WORKS' 31-day window limit. Drive download handles the 302/`Location` flow; upload creates an upload URL then posts multipart `FileData` to storage. `lineworks_channel`/`lineworks_directory` listings use `count=100` + `cursor` pagination internally and fail closed — any API error comes back as an explicit tool error, never a silently-empty list.

## Development / verification

```bash
PYTHONPATH=/home/unayung/.hermes/hermes-agent:. python -m pytest tests -q
python -m pip wheel . -w /tmp/hermes-plugin-lineworks-dist --no-deps
```

Current verification:

- `21 passed`
- wheel builds: `hermes_plugin_lineworks-0.5.5-py3-none-any.whl`
- Hermes plugin scan detects `('lineworks', 'platform', 'lineworks', '/home/unayung/Projects/hermes-plugin-lineworks')` when scanning a plugins root/parent directory

## Known gaps vs OpenClaw npm 0.9.0

Hermes platform plugins do not expose the exact OpenClaw ChannelPlugin SDK surface, so these are not 1:1 ports yet. All of the gaps below are **per-user-OAuth** surfaces — features LINE WORKS only grants to a 3-legged user token, not a service account — and are intentionally out of scope for this plugin:

- user OAuth consent routes / token store (only needed for endpoints that reject service-account access)
- mail higher-level tools
- board tools
- `[[mail_send: ...]]` directive execution
- Thinking ack delayed placeholder message

The core messaging channel plus every **service-account-only** surface from npm 0.9.0 is ported: auth, webhook verification, multi-account, inbound media, sender profile enrichment, rich outbound directives, attachment upload/download, channel member listing, org directory listing, and the persistent menu.
