# Transit Connector: Slack

Build-time Slack adapter for Transit. Receives Slack Events API webhooks, turns a
Slack thread into a Transit conversation, and posts an agent's settled reply back
into that same thread.

## Why webhooks and not Socket Mode

Socket Mode is the obvious answer and the wrong one here. A socket opened from
inside the Integration Durable Object is an *outbound* socket, so WebSocket
hibernation does not apply: the object stays resident and bills wall-clock
duration for every silent hour. The host also schedules nothing for a socket
connector — `Connector.mode` is descriptive metadata, and the DO's alarm only
calls `wake()` and `poll()`. `start()` runs once; after the first eviction the
socket is gone and nothing reopens it.

Polling is worse. `conversations.history` and `conversations.replies` are the
only read paths, and non-Marketplace apps get roughly one request per minute
returning at most fifteen messages. That is not a chat relay.

Webhooks leave the object hibernated between events, cost nothing while a
workspace is quiet, and touch no read quota. The full argument lives at the top
of `src/index.ts`.

## Configuration

- `bot_token` — the app's bot token (`xoxb-…`); secret.
- `signing_secret` — the app's signing secret, used to verify every delivery; secret.
- `bot_user_id` — optional. Read from the first event's `authorizations` when blank.
- `allowed_channel_ids` — optional comma-separated allowlist. Blank means every
  channel the bot has joined.
- `reply_mode` — default `root` or `thread`. Threading is the default.
- `instructions` — optional text appended to `read_message` results.

## Slack app setup

Create a Slack app from this manifest, install it to the workspace, and invite
the bot to the channels it should watch.

```yaml
display_information:
  name: Transit
features:
  bot_user:
    display_name: Transit
    always_online: false
oauth_config:
  scopes:
    bot:
      - app_mentions:read
      - channels:history
      - groups:history
      - im:history
      - mpim:history
      - chat:write
      - users:read
settings:
  event_subscriptions:
    request_url: https://<your-transit-host>/hooks/slack/<integration_id>
    bot_events:
      - message.channels
      - message.groups
      - message.im
      - message.mpim
  interactivity:
    is_enabled: false
  socket_mode_enabled: false
```

Slack verifies the request URL with a signed `url_verification` challenge, so
create the Transit integration first — the URL contains its id, and the
connector cannot answer the challenge before the signing secret is stored.

No app-level (`xapp-`) token is needed; that is Socket Mode only.

## Behaviour

A direct message always relays. In a channel, nothing relays until the bot is
mentioned; a mention starts a followed thread, and later replies in that thread
keep arriving with `trigger="thread"` even without another mention.

`conversationId` is `{channel}:{thread_root_ts}`, so a reply lands in the thread
that asked rather than at the bottom of the channel. `reply_mode: root` posts
unthreaded instead.

Message text is unescaped on the way in — `<@U123>` renders as a display name
where `users:read` can resolve one, `<#C1|general>` as `#general`, `<url|label>`
as `label (url)` — and re-escaped on the way out. That escaping is
unconditional: an agent writing a literal `<@U123>` gets the characters, not a
mention. Replies longer than 3,500 UTF-16 code units are chunked, and chunk
progress is stored so a failed post resumes rather than restarts.

The bot never re-ingests its own messages: `bot_id`, the `bot_message` subtype,
a matching `app_id`, and a matching author id are all filtered.

Events are keyed on `{channel}:{ts}`, not on Slack's `event_id`, so a workspace
subscribed to both `message.channels` and `app_mention` does not deliver one
mention twice.

A 429 while resolving a display name is swallowed — the event ingests with raw
Slack IDs rather than being dropped. A 429 from `chat.postMessage` propagates,
because the host's reply ledger already owns that retry.

Attachments are reported by count in the event content; file download is outside
v1.

```bash
bun install
bun run typecheck
bun run test
```

MIT licensed.
