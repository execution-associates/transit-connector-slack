import {
  CONNECTOR_API,
  chunkUtf16,
  hmacVerify,
  type Connector,
  type ConnectorCtx,
  type ConnectorEvent,
  type ReplyRequest,
} from "transit-connector-kit";

/**
 * Slack connector.
 *
 * Slack offers three shapes and only one of them survives contact with the
 * Integration Durable Object.
 *
 * **Socket Mode is not available to us.** `apps.connections.open` hands back a
 * WSS URL that a process is expected to hold open and reconnect on demand, and
 * the kit's `openWebSocket` can indeed dial it. But a socket opened from inside
 * a Durable Object is an *outbound* socket: WebSocket hibernation only covers
 * inbound sockets accepted through `state.acceptWebSocket()`, so a held Slack
 * socket pins the object in memory and bills wall-clock duration for every hour
 * the workspace is silent. Worse, the host never schedules anything for a
 * socket connector — `Connector.mode` is descriptive metadata rendered in the
 * UI, nothing dispatches on it, and `alarm()` only ever calls `wake()` and
 * `poll()`. `start()` runs once; the moment the object is evicted the socket
 * dies and no alarm exists to reopen it. A socket connector here would work
 * until the first eviction and then go quiet forever.
 *
 * **Polling is what Slack charges the most for.** The only read paths are
 * `conversations.history` and `conversations.replies`, and for apps outside the
 * Marketplace those sit at one request per minute returning at most fifteen
 * messages. One channel per minute is not a chat relay. Even on the legacy
 * tier, the DO's burst cadence (a poll every second while a conversation is
 * live) would spend the entire budget on 429s, and the connector would report
 * `backoffMs` more often than it reported messages.
 *
 * **So: webhooks.** The Events API pushes each message to
 * `/hooks/slack/{integration_id}`. The object stays hibernated between events
 * and is billed only for the milliseconds an event takes to ingest, latency is
 * push-immediate instead of a cadence compromise, and no read quota is touched
 * at all. Slack signs every delivery, and the signature is an exact-bytes HMAC
 * over `v0:{timestamp}:{body}` — the same shape Transit already verifies for
 * custom ingest. The one cost is a publicly reachable URL, which the Worker
 * already is.
 *
 * Rate limits still exist on the write side, and they are handled where each
 * one lands. A 429 while resolving a display name is swallowed: the event is
 * ingested with raw Slack IDs rather than dropped. A 429 from
 * `chat.postMessage` is raised, because the host's reply ledger already owns
 * that retry — it records the reply before posting and re-posts the identical
 * record without prompting the agent again.
 */

const SLACK_API = "https://slack.com/api";

/** Slack rejects a signed request older than five minutes; so do we. */
const SIGNATURE_WINDOW_S = 300;

/**
 * `chat.postMessage` accepts more, but renders a wall past roughly 4k and
 * truncates hard in some surfaces. Chunk below the boundary rather than let
 * Slack decide where an agent's answer stops.
 */
const MAX_TEXT_CODE_UNITS = 3_500;

/** One noisy message must not fan out into dozens of `users.info` calls. */
const MAX_NAME_LOOKUPS = 8;

const DEFAULT_RETRY_MS = 5_000;

/**
 * Subtypes that still represent a human saying something. Everything else —
 * joins, leaves, topic changes, pins, deletions — is workspace noise.
 * `message_changed` is handled separately because the real message is nested.
 */
const SPEAKING_SUBTYPES = new Set(["file_share", "thread_broadcast", "me_message"]);

type SlackMessage = {
  type?: string;
  subtype?: string;
  channel?: string;
  channel_type?: string;
  user?: string;
  bot_id?: string;
  app_id?: string;
  text?: string;
  ts?: string;
  thread_ts?: string;
  files?: unknown[];
  edited?: { ts?: string };
  message?: SlackMessage;
  previous_message?: SlackMessage;
};

type SlackEnvelope = {
  type?: string;
  challenge?: string;
  api_app_id?: string;
  team_id?: string;
  event_id?: string;
  event?: SlackMessage;
  authorizations?: Array<{ user_id?: string; is_bot?: boolean }>;
};

type SlackResponse = {
  ok?: boolean;
  error?: string;
  user?: { name?: string; real_name?: string; profile?: { display_name?: string; real_name?: string } };
};

class SlackRateLimited extends Error {
  constructor(readonly retryAfterMs: number) {
    super(`Slack rate limited; retry in ${retryAfterMs}ms`);
  }
}

async function call<T extends SlackResponse>(
  ctx: ConnectorCtx,
  method: string,
  init?: { method?: string; body?: unknown; query?: Record<string, string> },
): Promise<T> {
  const token = ctx.config.bot_token;
  if (!token) throw new Error("Slack connector has no bot_token");
  const query = init?.query
    ? `?${new URLSearchParams(init.query).toString()}`
    : "";
  const response = await ctx.fetch(`${SLACK_API}/${method}${query}`, {
    method: init?.method ?? "GET",
    headers: {
      authorization: `Bearer ${token}`,
      ...(init?.body === undefined
        ? {}
        : { "content-type": "application/json; charset=utf-8" }),
    },
    ...(init?.body === undefined ? {} : { body: JSON.stringify(init.body) }),
  });
  if (response.status === 429) {
    const retryAfter = Number(response.headers.get("retry-after"));
    throw new SlackRateLimited(
      Number.isFinite(retryAfter) && retryAfter > 0
        ? retryAfter * 1_000
        : DEFAULT_RETRY_MS,
    );
  }
  if (!response.ok) {
    throw new Error(`Slack ${method} failed (${response.status})`);
  }
  const body = (await response.json()) as T;
  // Slack answers 200 with `ok: false` for every application error, including
  // an expired token. Treating that as success would silently drop replies.
  if (!body.ok) {
    if (body.error === "ratelimited") throw new SlackRateLimited(DEFAULT_RETRY_MS);
    throw new Error(`Slack ${method} failed: ${body.error ?? "unknown error"}`);
  }
  return body;
}

/**
 * Slack escapes exactly three characters in message text. Decoding must run
 * *after* the angle-bracket tokens are consumed, or a human who typed `&lt;@U1&gt;`
 * would come out looking like a mention. `&amp;` decodes last for the same
 * reason: `&amp;lt;` is the literal text `&lt;`, not a `<`.
 */
function decodeEntities(text: string): string {
  return text
    .replace(/&lt;/gu, "<")
    .replace(/&gt;/gu, ">")
    .replace(/&amp;/gu, "&");
}

/** Everything Slack expects escaped on the way back in. */
function escapeText(text: string): string {
  return text
    .replace(/&/gu, "&amp;")
    .replace(/</gu, "&lt;")
    .replace(/>/gu, "&gt;");
}

const TOKEN = /<([^<>]*)>/gu;

/** User IDs mentioned without an inline label, which are the ones worth resolving. */
function mentionedUsers(text: string): Set<string> {
  const ids = new Set<string>();
  for (const [, inner] of text.matchAll(TOKEN)) {
    if (!inner?.startsWith("@")) continue;
    if (inner.includes("|")) continue;
    ids.add(inner.slice(1));
  }
  return ids;
}

/**
 * Render Slack's angle-bracket tokens as something an agent can read.
 * `names` supplies resolved display names; anything missing degrades to the
 * raw ID rather than failing the ingest.
 */
function renderTokens(text: string, names: Map<string, string>): string {
  return text.replace(TOKEN, (_match, inner: string) => {
    const bar = inner.indexOf("|");
    const head = bar < 0 ? inner : inner.slice(0, bar);
    const label = bar < 0 ? "" : inner.slice(bar + 1);
    if (head.startsWith("@")) {
      const id = head.slice(1);
      return `@${label || names.get(id) || id}`;
    }
    if (head.startsWith("#")) return `#${label || head.slice(1)}`;
    if (head.startsWith("!")) {
      const command = head.slice(1);
      // `<!subteam^S123|@group>` and `<!date^…|fallback>` both carry their own
      // human-readable label; the bare ones are the channel-wide keywords.
      if (label) return label;
      return `@${command.split("^")[0]}`;
    }
    // A link. Keep both halves when they differ — the label alone loses the
    // destination, and the URL alone loses what the human called it.
    if (label && label !== head) return `${label} (${head})`;
    return head;
  });
}

function unescapeSlack(text: string, names: Map<string, string>): string {
  return decodeEntities(renderTokens(text, names));
}

/**
 * Resolve display names, best effort. A rate limit or a missing scope leaves
 * the ID in place; an unreadable name is never a reason to drop a message.
 */
async function displayNames(
  ctx: ConnectorCtx,
  ids: Iterable<string>,
): Promise<Map<string, string>> {
  const names = new Map<string, string>();
  let budget = MAX_NAME_LOOKUPS;
  for (const id of ids) {
    if (!id) continue;
    const cached = await ctx.storage.get<string>(`user:${id}`);
    if (cached) {
      names.set(id, cached);
      continue;
    }
    if (budget <= 0) continue;
    budget -= 1;
    try {
      const body = await call<SlackResponse>(ctx, "users.info", {
        query: { user: id },
      });
      const name =
        body.user?.profile?.display_name ||
        body.user?.profile?.real_name ||
        body.user?.real_name ||
        body.user?.name;
      if (!name) continue;
      names.set(id, name);
      await ctx.storage.put(`user:${id}`, name);
    } catch (error) {
      ctx.log("warn", "slack_user_lookup_failed", {
        user: id,
        detail: error instanceof Error ? error.message : String(error),
      });
    }
  }
  return names;
}

/**
 * The bot's own user ID, needed for mention matching and loop suppression.
 * Slack names it in the `authorizations` block of every event, so this costs
 * a network call only when an operator has neither configured it nor let one
 * event through yet.
 */
async function selfUserId(
  ctx: ConnectorCtx,
  payload: SlackEnvelope,
): Promise<string> {
  if (ctx.config.bot_user_id) return ctx.config.bot_user_id;
  const cached = ctx.runtime.get<string>("self");
  if (cached) return cached;
  const stored = await ctx.storage.get<string>("self");
  if (stored) {
    ctx.runtime.set("self", stored);
    return stored;
  }
  const authorized = payload.authorizations?.find((entry) => entry.is_bot)?.user_id;
  if (!authorized) return "";
  await ctx.storage.put("self", authorized);
  ctx.runtime.set("self", authorized);
  return authorized;
}

function allowedChannel(ctx: ConnectorCtx, channel: string): boolean {
  const allowed = (ctx.config.allowed_channel_ids ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
  return allowed.length === 0 || allowed.includes(channel);
}

/** A message Slack itself produced, or that we produced. Never re-ingest it. */
function machineAuthored(
  message: SlackMessage,
  payload: SlackEnvelope,
  self: string,
): boolean {
  if (message.bot_id) return true;
  if (message.subtype === "bot_message") return true;
  if (!message.user) return true;
  if (self && message.user === self) return true;
  if (message.app_id && payload.api_app_id && message.app_id === payload.api_app_id) {
    return true;
  }
  return false;
}

/**
 * Turn one Slack event into a Transit event, or `null` when the bot has no
 * business reacting to it.
 *
 * Trigger precedence matches the rest of Transit: a direct message, an explicit
 * mention, or a reply inside a thread the bot was already pulled into. A
 * channel the bot merely sits in produces nothing until someone addresses it.
 */
async function normalize(
  ctx: ConnectorCtx,
  payload: SlackEnvelope,
): Promise<ConnectorEvent | null> {
  const outer = payload.event;
  if (!outer) return null;
  if (outer.type !== "message" && outer.type !== "app_mention") return null;

  const edited = outer.subtype === "message_changed";
  // On an edit the real message is nested and the outer frame carries only the
  // channel; `previous_message` is what the text used to be and is not news.
  const message = edited ? outer.message : outer;
  if (!message) return null;
  if (outer.subtype === "message_deleted") return null;
  if (!edited && outer.subtype && !SPEAKING_SUBTYPES.has(outer.subtype)) return null;
  if (edited && message.subtype && !SPEAKING_SUBTYPES.has(message.subtype)) return null;

  const channel = outer.channel ?? message.channel ?? "";
  const ts = message.ts ?? "";
  if (!channel || !ts) return null;
  if (!allowedChannel(ctx, channel)) return null;

  const self = await selfUserId(ctx, payload);
  if (machineAuthored(message, payload, self)) return null;

  const raw = message.text ?? "";
  const isDM = (outer.channel_type ?? message.channel_type) === "im";
  // Match the mention against the raw text: Slack encodes a mention as
  // `<@U123>` and unescaping would have already turned it into a name.
  const mentioned = Boolean(self) && raw.includes(`<@${self}>`);
  const threadTs = message.thread_ts || ts;
  const threadKey = `thread:${channel}:${threadTs}`;

  let trigger: string;
  if (isDM) {
    trigger = "dm";
  } else if (mentioned || outer.type === "app_mention") {
    trigger = "mention";
    await ctx.storage.put(threadKey, { followedAt: Date.now() });
  } else if (message.thread_ts && (await ctx.storage.get(threadKey))) {
    trigger = "thread";
  } else {
    return null;
  }
  if (edited) trigger = "edit";

  const names = await displayNames(
    ctx,
    new Set([message.user ?? "", ...mentionedUsers(raw)]),
  );
  const author = names.get(message.user ?? "") ?? message.user ?? "someone";

  let body = unescapeSlack(raw, names).trim();
  const fileCount = message.files?.length ?? 0;
  if (fileCount > 0) {
    body += `${body ? "\n\n" : ""}[Slack attachments: ${fileCount}]`;
  }
  if (!body) body = "(empty Slack message)";
  const location = isDM ? "a direct message" : `channel ${channel}`;
  const content = `Slack ${trigger} from ${author} in ${location}:\n\n${body}`;

  return {
    // Keyed on the message, not on `event_id`. A workspace subscribed to both
    // `message.channels` and `app_mention` delivers one mention twice under two
    // event IDs; keying on the message collapses them in the host's dedupe.
    eventKey: edited ? `${channel}:${ts}:edit:${message.edited?.ts ?? ""}` : `${channel}:${ts}`,
    conversationId: `${channel}:${threadTs}`,
    user: author,
    trigger,
    content,
    meta: {
      channel,
      ts,
      thread_ts: threadTs,
      ...(isDM ? { channel_type: "im" } : {}),
      ...(message.user ? { slack_user: message.user } : {}),
      ...(payload.team_id ? { team_id: payload.team_id } : {}),
      ...(fileCount > 0 ? { attachments: String(fileCount) } : {}),
    },
  };
}

/**
 * Slack signs `v0:{timestamp}:{raw body}` with the app's signing secret. The
 * body must be the exact bytes that arrived — parsing first and re-serialising
 * would verify a signature over something Slack never sent.
 */
async function verifySignature(
  ctx: ConnectorCtx,
  request: Request,
  raw: string,
): Promise<boolean> {
  const secret = ctx.config.signing_secret;
  if (!secret) return false;
  const signature = request.headers.get("x-slack-signature") ?? "";
  const timestamp = request.headers.get("x-slack-request-timestamp") ?? "";
  if (!signature.startsWith("v0=")) return false;
  const seconds = Number(timestamp);
  if (!Number.isFinite(seconds)) return false;
  if (Math.abs(Date.now() / 1_000 - seconds) > SIGNATURE_WINDOW_S) return false;
  return hmacVerify(secret, `v0:${timestamp}:${raw}`, signature.slice(3));
}

async function webhook(ctx: ConnectorCtx, request: Request): Promise<Response> {
  if (request.method !== "POST") {
    return new Response("Method not allowed", { status: 405 });
  }
  const raw = await request.text();
  if (!(await verifySignature(ctx, request, raw))) {
    return new Response("Forbidden", { status: 403 });
  }

  let payload: SlackEnvelope;
  try {
    payload = JSON.parse(raw) as SlackEnvelope;
  } catch {
    return new Response("Bad JSON", { status: 400 });
  }

  // Slack proves the endpoint is ours before it will save the subscription.
  if (payload.type === "url_verification") {
    ctx.setStatus({ state: "webhook" });
    return Response.json({ challenge: payload.challenge ?? "" });
  }
  if (payload.type !== "event_callback") {
    return Response.json({ status: "ignored" });
  }

  let event: ConnectorEvent | null;
  try {
    event = await normalize(ctx, payload);
  } catch (error) {
    if (error instanceof SlackRateLimited) {
      ctx.setStatus({
        state: "error",
        detail: `rate limited; retry in ${error.retryAfterMs}ms`,
      });
      // Slack retries a non-2xx up to three times with backoff, which is the
      // only redelivery lever a webhook connector has.
      return new Response("Rate limited", {
        status: 429,
        headers: { "retry-after": String(Math.ceil(error.retryAfterMs / 1_000)) },
      });
    }
    throw error;
  }
  if (!event) return Response.json({ status: "ignored" });

  const result = await ctx.ingest(event);
  ctx.setStatus({ state: "webhook" });
  return Response.json({ status: result.status });
}

function decomposeConversation(conversationID: string): {
  channel: string;
  threadTs: string;
} {
  const separator = conversationID.indexOf(":");
  if (separator < 0) return { channel: conversationID, threadTs: "" };
  return {
    channel: conversationID.slice(0, separator),
    threadTs: conversationID.slice(separator + 1),
  };
}

async function postReply(ctx: ConnectorCtx, request: ReplyRequest): Promise<void> {
  const { channel, threadTs } = decomposeConversation(request.conversationId);
  if (!channel) throw new Error("Slack reply has no channel");
  const replyMode = request.replyMode ?? ctx.config.reply_mode ?? "thread";
  // `root` puts the answer at the bottom of the channel; `thread` — the default
  // — keeps it under the message that asked, which is the whole point of
  // encoding the thread root in the conversation id.
  const root =
    replyMode === "root"
      ? ""
      : threadTs || request.event.meta?.thread_ts || request.event.meta?.ts || "";

  const chunks = chunkUtf16(escapeText(request.message), MAX_TEXT_CODE_UNITS);
  if (chunks.length === 0) throw new Error("Slack reply is empty");
  // A multi-chunk reply that dies halfway must resume, not restart: the host
  // re-posts the identical record and Slack has no idempotency key of its own.
  const progressKey = `reply:${request.deliveryId}:chunks`;
  let posted = (await ctx.storage.get<number>(progressKey)) ?? 0;
  try {
    for (; posted < chunks.length; posted += 1) {
      await call(ctx, "chat.postMessage", {
        method: "POST",
        body: {
          channel,
          text: chunks[posted],
          ...(root ? { thread_ts: root } : {}),
        },
      });
      await ctx.storage.put(progressKey, posted + 1);
    }
  } catch (error) {
    if (error instanceof SlackRateLimited) {
      ctx.setStatus({
        state: "error",
        detail: `rate limited; retry in ${error.retryAfterMs}ms`,
      });
    }
    throw error;
  }
  await ctx.storage.delete(progressKey);
  await ctx.settleConversation(request.conversationId);
}

async function start(ctx: ConnectorCtx): Promise<void> {
  // Deliberately no network call. The bot user ID arrives in every event's
  // `authorizations` block, so configuring an integration must not depend on
  // Slack being reachable at that instant.
  ctx.setStatus({ state: "webhook" });
}

async function stop(ctx: ConnectorCtx): Promise<void> {
  ctx.runtime.delete("self");
}

const slack = {
  api: CONNECTOR_API,
  name: "slack",
  mode: "webhook",
  configFields: [
    { key: "bot_token", label: "Bot token (xoxb-)", secret: true, required: true },
    { key: "signing_secret", label: "Signing secret", secret: true, required: true },
    {
      key: "bot_user_id",
      label: "Bot user ID",
      help: "Optional — read from the first event's authorizations when blank.",
    },
    {
      key: "allowed_channel_ids",
      label: "Allowed channel IDs",
      placeholder: "C0123ABCD, C0456EFGH",
      help: "Optional allowlist. Blank means every channel the bot has joined.",
    },
    { key: "reply_mode", label: "Default reply mode", placeholder: "thread" },
    { key: "instructions", label: "Agent instructions" },
  ],
  start,
  stop,
  webhook,
  postReply,
} satisfies Connector;

export { decomposeConversation, escapeText, normalize as normalizeSlackEvent, unescapeSlack };
export default slack;
