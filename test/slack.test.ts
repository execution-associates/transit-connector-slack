import { beforeEach, describe, expect, it, vi } from "vitest";
import { hmacSign, type ConnectorCtx, type ConnectorEvent } from "transit-connector-kit";
import slack, {
  decomposeConversation,
  escapeText,
  normalizeSlackEvent,
  unescapeSlack,
} from "../src";

const SIGNING_SECRET = "test-signing-secret";
const BOT = "U0BOT";

type Call = { method: string; url: string; body: string };

type Harness = {
  ctx: ConnectorCtx;
  calls: Call[];
  ingested: ConnectorEvent[];
  settled: string[];
  statuses: Array<{ state: string; detail?: string }>;
  storage: Map<string, unknown>;
  respond(
    apiMethod: string,
    body: unknown,
    status?: number,
    headers?: Record<string, string>,
  ): void;
};

function harness(overrides: Record<string, string> = {}): Harness {
  const durable = new Map<string, unknown>();
  const runtime = new Map<string, unknown>();
  const calls: Call[] = [];
  const ingested: ConnectorEvent[] = [];
  const settled: string[] = [];
  const statuses: Array<{ state: string; detail?: string }> = [];
  const responses = new Map<
    string,
    { body: unknown; status: number; headers: Record<string, string> }
  >();

  const ctx: ConnectorCtx = {
    config: {
      bot_token: "xoxb-test",
      signing_secret: SIGNING_SECRET,
      bot_user_id: BOT,
      ...overrides,
    },
    storage: {
      get: async <T>(key: string) => durable.get(key) as T | undefined,
      put: async (key, value) => {
        durable.set(key, value);
      },
      delete: async (key) => {
        durable.delete(key);
      },
      list: async <T>(prefix: string) =>
        new Map(
          [...durable]
            .filter(([key]) => key.startsWith(prefix))
            .map(([key, value]) => [key, value as T]),
        ),
    },
    runtime: {
      get: <T>(key: string) => runtime.get(key) as T | undefined,
      set: (key, value) => {
        runtime.set(key, value);
      },
      delete: (key) => {
        runtime.delete(key);
      },
    },
    ingest: async (event) => {
      ingested.push(event);
      return { status: "queued" };
    },
    fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
      const request = new Request(input, init);
      const url = new URL(request.url);
      const apiMethod = url.pathname.replace("/api/", "");
      calls.push({
        method: request.method,
        url: request.url,
        body: await request.clone().text(),
      });
      const canned = responses.get(apiMethod);
      if (!canned) throw new Error(`unexpected Slack call: ${apiMethod}`);
      return new Response(JSON.stringify(canned.body), {
        status: canned.status,
        headers: { "content-type": "application/json", ...canned.headers },
      });
    }) as typeof fetch,
    scheduleWake: () => undefined,
    settleConversation: async (id) => {
      settled.push(id);
    },
    setStatus: (status) => {
      statuses.push(status);
    },
    log: () => undefined,
    openWebSocket: async () => {
      throw new Error("Slack connector holds no socket");
    },
  };

  return {
    ctx,
    calls,
    ingested,
    settled,
    statuses,
    storage: durable,
    respond(apiMethod, body, status = 200, headers = {}) {
      responses.set(apiMethod, { body, status, headers });
    },
  };
}

/** Build a request Slack would actually have signed. */
async function signed(
  body: unknown,
  options: { secret?: string; timestamp?: number; signature?: string } = {},
): Promise<Request> {
  const raw = typeof body === "string" ? body : JSON.stringify(body);
  const timestamp = String(options.timestamp ?? Math.floor(Date.now() / 1_000));
  const signature =
    options.signature ??
    `v0=${await hmacSign(options.secret ?? SIGNING_SECRET, `v0:${timestamp}:${raw}`)}`;
  return new Request("https://transit.test/hooks/slack/int_1", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-slack-signature": signature,
      "x-slack-request-timestamp": timestamp,
    },
    body: raw,
  });
}

function messageEvent(overrides: Record<string, unknown> = {}) {
  return {
    type: "event_callback",
    api_app_id: "A0APP",
    team_id: "T0TEAM",
    event_id: "Ev0001",
    authorizations: [{ user_id: BOT, is_bot: true }],
    event: {
      type: "message",
      channel: "C0CHAN",
      channel_type: "channel",
      user: "U0HUMAN",
      text: `<@${BOT}> ship it`,
      ts: "1700000000.000100",
      ...overrides,
    },
  };
}

describe("Slack signature verification", () => {
  it("answers the url_verification challenge only when the signature checks out", async () => {
    const h = harness();
    const challenge = { type: "url_verification", challenge: "abc123" };

    const forged = await slack.webhook!(h.ctx, await signed(challenge, { secret: "wrong" }));
    expect(forged.status).toBe(403);

    const response = await slack.webhook!(h.ctx, await signed(challenge));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ challenge: "abc123" });
  });

  it("rejects a body altered after signing", async () => {
    const h = harness();
    const raw = JSON.stringify(messageEvent());
    const request = await signed(raw);
    const tampered = new Request(request, { body: `${raw} ` });
    expect((await slack.webhook!(h.ctx, tampered)).status).toBe(403);
  });

  it("rejects a replayed signature outside the five minute window", async () => {
    const h = harness();
    const stale = Math.floor(Date.now() / 1_000) - 600;
    const response = await slack.webhook!(
      h.ctx,
      await signed(messageEvent(), { timestamp: stale }),
    );
    expect(response.status).toBe(403);
  });

  it("rejects a signature that is not v0 hex", async () => {
    const h = harness();
    const response = await slack.webhook!(
      h.ctx,
      await signed(messageEvent(), { signature: "v1=deadbeef" }),
    );
    expect(response.status).toBe(403);
  });
});

describe("Slack ingest", () => {
  it("ingests a channel mention and encodes channel plus thread root", async () => {
    const h = harness();
    const response = await slack.webhook!(h.ctx, await signed(messageEvent()));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ status: "queued" });
    expect(h.ingested).toHaveLength(1);
    const event = h.ingested[0]!;
    expect(event.conversationId).toBe("C0CHAN:1700000000.000100");
    expect(event.eventKey).toBe("C0CHAN:1700000000.000100");
    expect(event.trigger).toBe("mention");
    expect(event.content).toContain("ship it");
  });

  it("keys on the message, so a mention delivered twice collapses", async () => {
    const h = harness();
    await slack.webhook!(h.ctx, await signed(messageEvent()));
    // Slack sends the same message again as `app_mention` under a new event id.
    const asMention = messageEvent();
    asMention.event.type = "app_mention";
    asMention.event_id = "Ev0002";
    await slack.webhook!(h.ctx, await signed(asMention));
    expect(h.ingested.map((event) => event.eventKey)).toEqual([
      "C0CHAN:1700000000.000100",
      "C0CHAN:1700000000.000100",
    ]);
  });

  it("stays silent in a channel until the bot is addressed", async () => {
    const h = harness();
    const quiet = messageEvent({ text: "morning everyone" });
    await slack.webhook!(h.ctx, await signed(quiet));
    expect(h.ingested).toHaveLength(0);
  });

  it("follows a thread once mentioned, then relays unmentioned replies", async () => {
    const h = harness();
    await slack.webhook!(h.ctx, await signed(messageEvent()));
    const followUp = messageEvent({
      text: "and add tests",
      ts: "1700000005.000200",
      thread_ts: "1700000000.000100",
    });
    await slack.webhook!(h.ctx, await signed(followUp));
    expect(h.ingested).toHaveLength(2);
    expect(h.ingested[1]!.trigger).toBe("thread");
    expect(h.ingested[1]!.conversationId).toBe("C0CHAN:1700000000.000100");
  });

  it("relays every direct message without a mention", async () => {
    const h = harness();
    const dm = messageEvent({
      channel: "D0DM",
      channel_type: "im",
      text: "are you there",
    });
    await slack.webhook!(h.ctx, await signed(dm));
    expect(h.ingested[0]!.trigger).toBe("dm");
    expect(h.ingested[0]!.meta?.channel_type).toBe("im");
  });

  it("re-ingests an edit under its own key", async () => {
    const h = harness();
    await slack.webhook!(h.ctx, await signed(messageEvent()));
    const edit = {
      ...messageEvent(),
      event: {
        type: "message",
        subtype: "message_changed",
        channel: "C0CHAN",
        channel_type: "channel",
        ts: "1700000009.000000",
        message: {
          type: "message",
          user: "U0HUMAN",
          text: `<@${BOT}> ship it tomorrow`,
          ts: "1700000000.000100",
          edited: { ts: "1700000009.000000" },
        },
      },
    };
    await slack.webhook!(h.ctx, await signed(edit));
    expect(h.ingested).toHaveLength(2);
    expect(h.ingested[1]!.trigger).toBe("edit");
    expect(h.ingested[1]!.eventKey).toBe(
      "C0CHAN:1700000000.000100:edit:1700000009.000000",
    );
    expect(h.ingested[1]!.content).toContain("ship it tomorrow");
  });

  it("honours the channel allowlist", async () => {
    const h = harness({ allowed_channel_ids: "C0OTHER, C0ELSE" });
    await slack.webhook!(h.ctx, await signed(messageEvent()));
    expect(h.ingested).toHaveLength(0);
  });

  it("ignores joins, topic changes, and deletions", async () => {
    const h = harness();
    for (const subtype of ["channel_join", "channel_topic", "message_deleted"]) {
      await slack.webhook!(h.ctx, await signed(messageEvent({ subtype })));
    }
    expect(h.ingested).toHaveLength(0);
  });

  it("reports attachments it will not download", async () => {
    const h = harness();
    await slack.webhook!(
      h.ctx,
      await signed(messageEvent({ subtype: "file_share", files: [{}, {}] })),
    );
    expect(h.ingested[0]!.content).toContain("[Slack attachments: 2]");
    expect(h.ingested[0]!.meta?.attachments).toBe("2");
  });
});

describe("Slack loop suppression", () => {
  it("drops anything the bot itself said", async () => {
    const h = harness();
    const cases = [
      messageEvent({ user: BOT }),
      messageEvent({ user: "U0OTHER", bot_id: "B0BOT" }),
      messageEvent({ user: "U0OTHER", subtype: "bot_message" }),
      messageEvent({ user: "U0OTHER", app_id: "A0APP" }),
      messageEvent({ user: undefined }),
    ];
    for (const payload of cases) {
      const response = await slack.webhook!(h.ctx, await signed(payload));
      expect(await response.json()).toEqual({ status: "ignored" });
    }
    expect(h.ingested).toHaveLength(0);
  });

  it("learns its own user id from authorizations when none is configured", async () => {
    const h = harness({ bot_user_id: "" });
    await slack.webhook!(h.ctx, await signed(messageEvent()));
    expect(h.storage.get("self")).toBe(BOT);
    expect(h.ingested[0]!.trigger).toBe("mention");

    // And having learned it, it now recognises its own posts.
    await slack.webhook!(h.ctx, await signed(messageEvent({ user: BOT })));
    expect(h.ingested).toHaveLength(1);
  });
});

describe("Slack text", () => {
  it("renders mentions, channels, keywords, and links as readable text", () => {
    const names = new Map([["U0HUMAN", "ada"]]);
    expect(unescapeSlack("hi <@U0HUMAN>", names)).toBe("hi @ada");
    expect(unescapeSlack("hi <@U0GHOST>", names)).toBe("hi @U0GHOST");
    expect(unescapeSlack("hi <@U0HUMAN|ada.l>", names)).toBe("hi @ada.l");
    expect(unescapeSlack("see <#C0CHAN|general>", names)).toBe("see #general");
    expect(unescapeSlack("<!here> ping", names)).toBe("@here ping");
    expect(unescapeSlack("<!subteam^S01|@platform> ping", names)).toBe("@platform ping");
    expect(unescapeSlack("<https://a.test|the docs>", names)).toBe(
      "the docs (https://a.test)",
    );
    expect(unescapeSlack("<https://a.test>", names)).toBe("https://a.test");
  });

  it("decodes entities only after the tokens are consumed", () => {
    const names = new Map<string, string>();
    expect(unescapeSlack("a &lt; b &amp;&amp; c &gt; d", names)).toBe("a < b && c > d");
    // A human who typed the literal characters must not come out as a mention.
    expect(unescapeSlack("&lt;@U0HUMAN&gt;", names)).toBe("<@U0HUMAN>");
    // `&amp;lt;` is the literal text `&lt;`, not a `<`.
    expect(unescapeSlack("&amp;lt;", names)).toBe("&lt;");
  });

  it("resolves an author's display name once and caches it", async () => {
    const h = harness();
    h.respond("users.info", {
      ok: true,
      user: { name: "ada", profile: { display_name: "Ada L" } },
    });
    await slack.webhook!(h.ctx, await signed(messageEvent({ text: `<@${BOT}> hi` })));
    expect(h.ingested[0]!.user).toBe("Ada L");
    expect(h.storage.get("user:U0HUMAN")).toBe("Ada L");

    const before = h.calls.length;
    await slack.webhook!(
      h.ctx,
      await signed(messageEvent({ ts: "1700000111.000100", text: `<@${BOT}> again` })),
    );
    expect(h.calls.length).toBe(before);
  });

  it("ingests with raw ids when Slack rate limits the name lookup", async () => {
    const h = harness();
    h.respond("users.info", {}, 429, { "retry-after": "3" });
    const response = await slack.webhook!(h.ctx, await signed(messageEvent()));
    expect(response.status).toBe(200);
    expect(h.ingested).toHaveLength(1);
    expect(h.ingested[0]!.user).toBe("U0HUMAN");
  });

  it("escapes exactly the three characters Slack reserves", () => {
    expect(escapeText("a < b && c > d")).toBe("a &lt; b &amp;&amp; c &gt; d");
    expect(escapeText("plain text")).toBe("plain text");
  });
});

describe("Slack replies", () => {
  const event: ConnectorEvent = {
    eventKey: "C0CHAN:1700000000.000100",
    conversationId: "C0CHAN:1700000000.000100",
    user: "ada",
    trigger: "mention",
    content: "Slack mention from ada in channel C0CHAN:\n\nship it",
    meta: { channel: "C0CHAN", ts: "1700000000.000100", thread_ts: "1700000000.000100" },
  };

  function reply(overrides: Record<string, unknown> = {}) {
    return {
      deliveryId: "dlv_000000000001",
      conversationId: "C0CHAN:1700000000.000100",
      agent: "alice@alpha",
      message: "done",
      event,
      ...overrides,
    } as Parameters<typeof slack.postReply>[1];
  }

  it("posts into the thread it came from, not the channel", async () => {
    const h = harness();
    h.respond("chat.postMessage", { ok: true, ts: "1700000010.000100" });
    await slack.postReply(h.ctx, reply());
    expect(JSON.parse(h.calls[0]!.body)).toEqual({
      channel: "C0CHAN",
      text: "done",
      thread_ts: "1700000000.000100",
    });
    expect(h.settled).toEqual(["C0CHAN:1700000000.000100"]);
  });

  it("drops the thread when the agent asks for root", async () => {
    const h = harness();
    h.respond("chat.postMessage", { ok: true });
    await slack.postReply(h.ctx, reply({ replyMode: "root" }));
    expect(JSON.parse(h.calls[0]!.body).thread_ts).toBeUndefined();
  });

  it("takes the reply mode from config when the agent names none", async () => {
    const h = harness({ reply_mode: "root" });
    h.respond("chat.postMessage", { ok: true });
    await slack.postReply(h.ctx, reply());
    expect(JSON.parse(h.calls[0]!.body).thread_ts).toBeUndefined();
  });

  it("escapes the outgoing message", async () => {
    const h = harness();
    h.respond("chat.postMessage", { ok: true });
    await slack.postReply(h.ctx, reply({ message: "use a < b && c > d" }));
    expect(JSON.parse(h.calls[0]!.body).text).toBe("use a &lt; b &amp;&amp; c &gt; d");
  });

  it("resumes a chunked reply instead of restarting it", async () => {
    const h = harness();
    let failures = 1;
    h.respond("chat.postMessage", { ok: true });
    const long = "x".repeat(3_600);
    const original = h.ctx.fetch;
    h.ctx.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const response = await original(input, init);
      if (h.calls.length === 2 && failures-- > 0) {
        return new Response(JSON.stringify({}), {
          status: 429,
          headers: { "retry-after": "2", "content-type": "application/json" },
        });
      }
      return response;
    }) as typeof fetch;

    await expect(slack.postReply(h.ctx, reply({ message: long }))).rejects.toThrow(
      /rate limited/u,
    );
    expect(h.storage.get("reply:dlv_000000000001:chunks")).toBe(1);
    expect(h.settled).toHaveLength(0);

    await slack.postReply(h.ctx, reply({ message: long }));
    // Three posts total: one before the 429, one that hit it, one on retry.
    expect(h.calls).toHaveLength(3);
    expect(h.storage.has("reply:dlv_000000000001:chunks")).toBe(false);
    expect(h.settled).toEqual(["C0CHAN:1700000000.000100"]);
  });

  it("treats Slack's 200-with-ok-false as the failure it is", async () => {
    const h = harness();
    h.respond("chat.postMessage", { ok: false, error: "channel_not_found" });
    await expect(slack.postReply(h.ctx, reply())).rejects.toThrow(/channel_not_found/u);
    expect(h.settled).toHaveLength(0);
  });

  it("surfaces a rate limit as connector status before it propagates", async () => {
    const h = harness();
    h.respond("chat.postMessage", {}, 429, { "retry-after": "7" });
    await expect(slack.postReply(h.ctx, reply())).rejects.toThrow(/rate limited/u);
    expect(h.statuses.at(-1)).toEqual({
      state: "error",
      detail: "rate limited; retry in 7000ms",
    });
  });
});

describe("Slack connector shape", () => {
  it("declares webhook mode and marks every token-shaped field secret", () => {
    expect(slack.mode).toBe("webhook");
    expect("poll" in slack).toBe(false);
    const byKey = new Map(slack.configFields.map((field) => [field.key, field]));
    expect(byKey.get("bot_token")?.secret).toBe(true);
    expect(byKey.get("signing_secret")?.secret).toBe(true);
    expect(byKey.get("bot_token")?.required).toBe(true);
    expect(byKey.get("signing_secret")?.required).toBe(true);
  });

  it("configures without touching the network", async () => {
    const h = harness();
    await slack.start!(h.ctx);
    expect(h.calls).toHaveLength(0);
    expect(h.statuses).toEqual([{ state: "webhook" }]);
  });

  it("splits a conversation id back into channel and thread root", () => {
    expect(decomposeConversation("C0CHAN:1700000000.000100")).toEqual({
      channel: "C0CHAN",
      threadTs: "1700000000.000100",
    });
    expect(decomposeConversation("C0CHAN")).toEqual({ channel: "C0CHAN", threadTs: "" });
  });

  it("refuses a request that is not a POST", async () => {
    const h = harness();
    const response = await slack.webhook!(
      h.ctx,
      new Request("https://transit.test/hooks/slack/int_1"),
    );
    expect(response.status).toBe(405);
  });
});

beforeEach(() => {
  vi.restoreAllMocks();
});

describe("normalize", () => {
  it("is exported for host-side reuse and returns null for a non-message", async () => {
    const h = harness();
    expect(
      await normalizeSlackEvent(h.ctx, {
        type: "event_callback",
        event: { type: "reaction_added" },
      } as never),
    ).toBeNull();
  });
});
