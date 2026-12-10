# google-gateway

A narrow Gmail and Google Drive gateway for [OpenClaw](https://openclaw.ai)
agents. It lets a personal assistant sort mail, turn mail that asks for
something into tasks, and answer "find the email about X" or "reply to it",
without handing a model that has a shell and a browser a Google token.

## Why

Google has no "labels only" scope: `gmail.modify`, which applies labels, also
sends and trashes. Mail is written by strangers, so anything a model reads in
it may be a prompt injection. And every OpenClaw agent runs as one Linux user,
so a token or a guard flag the agent can read is no boundary.

## How

```
 Gmail / Drive ──▶ google-gateway (own user, holds the tokens)
                     │  allowlisted Google API calls only
                     │
       raw mail ──▶  │ ──▶ reader agent (small model, every tool denied)
                     │       └─ JSON verdict, reduced to the schema
                     │
 unix socket ◀────── │ ──▶ main agent (headers, verdicts, links; writes rules)
                     │
 Telegram ◀───────── │  approval prompt with a one-time code (Bot API)
```

- **Gateway** (this repo): polls Gmail history every few minutes, gives each
  new message to the reader, checks the verdict against the taxonomy and
  applies labels. Exactly one `Area/*` per message, an existing one wins.
  Archives only messages with an area and without protected labels.
- **Reader**: an OpenClaw agent with `tools: { deny: ["*"] }`, called over
  OpenClaw's local `/v1/chat/completions`. Only it sees message bodies and
  Drive files. Its answer is JSON: area, flags, typed facts (obligation,
  payment, deadline, ...), the open loop it relates to, a summary of at most
  500 characters with links stripped, and a Gmail filter candidate.
- **Main agent**: gets notable mail and a daily digest through OpenClaw's
  `/hooks/agent`, writes the reader's rules and the open-loops list, searches,
  asks the reader questions and drafts replies. It never reads raw mail
  bodies. It can save an attachment to disk and open the file itself: that
  file is as untrusted as the mail it came with.
- **Owner**: approves every send and every new Gmail filter. The gateway posts
  the request with buttons and a one-time code straight through the Bot API in
  the owner's chat with the agent; the agent learns the code only from the
  button tap (`callback_data: gw:a:<id>:<code>`) or the owner's words and
  relays it to `approvals`. Three wrong codes cancel the request.

Labels: the gateway creates any taxonomy label missing in Gmail, at start
and when it first needs one. It creates no other label and never renames or
deletes one.

Stable rules move into native Gmail filters: the reader proposes candidates,
the gateway measures their coverage by search, the main agent picks, the
owner approves. Filter actions are only "add a taxonomy label" and "skip the
inbox": no forwarding, trash, mark-read or never-spam.

Scopes: `gmail.modify` (also covers creating labels and reading
attachments), `gmail.settings.basic`, `drive.readonly`. The gateway
further restricts calls to the method and URL list in `google_gateway/google.py`.

## API

Unix socket `/run/google-gateway/api.sock`, group-readable by the agents.
`{p}` is a profile name.

| Request | Does |
| --- | --- |
| `GET /v1/{p}/search?q=<Gmail query>` | headers, labels, reader summaries, links |
| `POST /v1/{p}/ask` `{message_ids, question}` | the reader answers about messages |
| `POST /v1/{p}/labels` `{message_id, add, remove}` | labels within the taxonomy; recorded as a correction |
| `GET /v1/{p}/messages/{id}/attachments` | the message's attachments: `part`, `filename`, `mime_type`, `size` |
| `POST /v1/{p}/messages/{id}/attachments/{part}` | saves it as `/var/lib/google-gateway-attachments/{p}/{id}/<name>`, returns `path` |
| `GET`/`PUT /v1/{p}/rules` `{text, examples}` | the reader's rules, versioned |
| `PUT /v1/{p}/loops` `{loops: [{id, service, what, due}]}` | open loops for `relates_to` |
| `GET /v1/{p}/filters`, `POST /v1/{p}/filters/propose` `{spec, apply_existing, reason}` | filters; a new one waits for approval |
| `DELETE /v1/{p}/filters/{id}` | only filters the gateway created |
| `POST /v1/{p}/drafts` `{body, to?, cc?, subject?, reply_to?, attachments?}` | draft; replies go to the header address; files see below |
| `POST /v1/{p}/drafts/{id}/send` | asks for approval; sends if the draft is unchanged |
| `POST /v1/{p}/approvals/{id}` `{approve, code}` | the owner's answer |
| `POST /v1/{p}/drive/ask` `{file, question}` | the reader answers about a Drive file |
| `GET /v1/{p}/status`, `POST /v1/{p}/poll` | state, poll now |

### Files in a draft

`attachments` is a list of up to 10 items, at most `attachmentMaxMB` in all:

- `{filename, data_base64, mime_type?}`: a file the agent made, sent in the
  request (requests to `drafts` may be up to 40 MB). The name is reduced to a
  safe basename; without a valid `mime_type` it is guessed from the extension.
- `{message_id, part}`: an attachment of received mail, as listed by
  `GET .../attachments`, attached again without a trip through the disk.

The gateway never reads a path the agent names, so a draft cannot pick up
the gateway's own files. A draft with files is uploaded with
`uploadType=multipart`. The send approval in Telegram lists every file with
its size, so the owner sees what leaves.

```sh
jq -n --rawfile doc <(base64 -w0 translation.pdf) \
  '{body: "Перевод во вложении", reply_to: "18c...", attachments: [{filename: "translation.pdf", data_base64: $doc}]}' |
  curl -s --unix-socket /run/google-gateway/api.sock -H 'Content-Type: application/json' \
    --data-binary @- http://gw/v1/alice/drafts
```

## NixOS

```nix
{
  inputs.google-gateway.url = "github:geningdm-lab/google-gateway/v0.2.0";

  # in a host
  imports = [ google-gateway.nixosModules.default ];
  services.google-gateway = {
    enable = true;
    profiles.alice = { account = "alice@example.com"; main_agent = "alice"; telegram_user_id = 123; };
  };
}
```

Options: `readerAgent` (`mail-reader`), `openclawUrl`, `socketGroup`
(`openclaw`), `pollMinutes`, `digestHour`, `timezone`, `taxonomyFile` (default
`google_gateway/taxonomy.json`), `attachmentMaxMB` (25: the largest saved
attachment, and all files of one draft together), `attachmentsMaxAge`
(`7d`, systemd-tmpfiles age for saved attachments), `environmentFile`
(`/var/lib/google-gateway/secrets.env`, needs `OPENCLAW_GATEWAY_PASSWORD`,
`OPENCLAW_HOOKS_TOKEN`, `TELEGRAM_BOT_TOKEN`; the unit waits for it).

Commands (as root, the wrapper drops to `google-gw`):

- `google-gateway auth <profile> <client.json>`: OAuth sign-in with a Desktop
  client; open the link, sign in, paste back the `127.0.0.1` URL.
- `google-gateway import-hermes <profile> <state.json>`: carry over processed
  and withheld message ids from a Hermes Gmail classifier.

The OAuth app must be **published**: in Testing, refresh tokens die after 7 days.

## OpenClaw plugin for approval buttons

OpenClaw hands a tap on a button it did not send to the agent as plain text
(`callback_data: gw:a:<id>:<code>`), which would show the agent the code.
`openclaw-plugin/` claims the `gw` callback namespace instead: a tap on
"Разрешить" (`gw:a:<id>:<code>`) or "Отклонить" (`gw:r:<id>`) goes from the
plugin straight to `POST /v1/<profile>/approvals/<id>` on the socket, and the
agent never sees it. On success the gateway edits the prompt to the result;
on an error the plugin replies in the chat.

Config maps the Telegram user id of whoever may tap to their gateway profile;
taps from anyone else are refused. Install it from a local directory the
OpenClaw user can read, then restart OpenClaw:

```json
{
  "plugins": {
    "load": { "paths": ["/var/lib/openclaw/plugins/google-gateway-approvals"] },
    "entries": {
      "google-gateway-approvals": {
        "enabled": true,
        "config": { "profiles": { "123": "alice" } }
      }
    }
  }
}
```

`socket` overrides `/run/google-gateway/api.sock`. The OpenClaw user must be
in `socketGroup`.

## Development

Standard library only. `nix flake check` builds the package, runs the tests
and evaluates the module; without Nix, `python3 -m unittest discover -s tests`.

Releases are tags. Consumers should pin a tag and its commit, so an automatic
`nix flake update` never moves the gateway without review.
