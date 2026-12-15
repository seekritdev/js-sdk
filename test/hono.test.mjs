// Functional tests for `@seekrit/sdk/hono`, driven through a real Hono app.
//
// `hono` is a devDependency only: the adapter declares Hono's shapes
// structurally and imports nothing from it. These tests are what prove a real
// `Context` behaves the way those declarations assume — `c.env` as the
// Worker's bindings, `c.get`, Hono's body cache — on the Hono major the
// workspace catalog pins.
// The type-level half is `test/hono.types.ts`, compiled by `npm run typecheck`.
//
// Plain script (no test-runner) so it runs identically on every runtime:
//   node test/hono.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { Hono } from "hono";

import { SeekritError } from "../dist/index.js";
import { placeholder, seekrit, seekritProxy } from "../dist/hono.js";

const here = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(readFileSync(join(here, "..", "testdata", "vectors.json"), "utf8"));

// The token tests must not pick up a developer's real token from the shell.
delete process.env.SEEKRIT_TOKEN;
delete process.env.SEEKRIT_API_URL;

let failures = 0;
async function check(name, fn) {
  try {
    await fn();
    console.log(`  ok  ${name}`);
  } catch (err) {
    failures++;
    console.error(`FAIL  ${name}\n      ${err.stack ?? err.message}`);
  }
}

const KEYS = { OPENAI_API_KEY: "sk-live-abc", STRIPE_SECRET_KEY: "sk_test_stripe" };

function fakeClient(values = KEYS) {
  return {
    calls: 0,
    resolve() {
      this.calls++;
      return Promise.resolve({ ...values });
    },
  };
}

/** A client factory that records which group overrides each resolve was for. */
function clientFactory(valuesFor) {
  const built = [];
  const factory = (withOverrides) => {
    built.push(withOverrides);
    return { resolve: () => Promise.resolve({ ...valuesFor(withOverrides) }) };
  };
  return { factory, built };
}

/** An app whose errors come back as text, so a test can read the message. */
function newApp(...args) {
  const app = new Hono(...args);
  app.onError((err, c) => c.text(`${err.name}: ${err.message}`, 500));
  return app;
}

/**
 * A network that answers `/v1/resolve` with the golden fixture (only for the
 * fixture's token) and records everything else as the upstream.
 */
function network() {
  const seen = { resolves: [], upstream: [] };
  const impl = async (input, init) => {
    const url = String(input);
    const headers = new Headers(init?.headers ?? {});
    if (new URL(url).pathname === "/v1/resolve") {
      seen.resolves.push({ url, authorization: headers.get("authorization") });
      if (headers.get("authorization") !== `Bearer ${vectors.authToken}`) {
        return Response.json({ error: { code: "unauthorized", message: "bad token" } }, { status: 401 });
      }
      return Response.json(vectors.resolve);
    }
    seen.upstream.push({
      url,
      method: (init?.method ?? "GET").toUpperCase(),
      headers: Object.fromEntries(headers.entries()),
      body: init?.body ? new TextDecoder().decode(init.body) : null,
    });
    return Response.json({ ok: true }, { headers: { "set-cookie": "upstream=1" } });
  };
  return { seen, impl };
}

// ─── middleware ──────────────────────────────────────────────────────────────

await check("reads SEEKRIT_TOKEN and SEEKRIT_API_URL from c.env and decrypts", async () => {
  const { seen, impl } = network();
  const app = newApp();
  app.use(seekrit({ fetch: impl }));
  app.get("/", async (c) => c.text(await c.var.seekrit.secret("API_KEY")));

  const response = await app.request("/", {}, {
    SEEKRIT_TOKEN: vectors.token,
    SEEKRIT_API_URL: "https://seekrit.test/",
  });
  assert.equal(await response.text(), vectors.expectedManagedValues.API_KEY);
  assert.equal(seen.resolves.length, 1);
  assert.match(seen.resolves[0].url, /^https:\/\/seekrit\.test\/v1\/resolve/);
  assert.equal(seen.resolves[0].authorization, `Bearer ${vectors.authToken}`);
});

await check("a token function reads the request's own bindings", async () => {
  const { seen, impl } = network();
  const app = newApp();
  app.use(seekrit({ token: (c) => c.env.TENANT_TOKEN, apiUrl: "https://seekrit.test", fetch: impl }));
  app.get("/", async (c) => c.text(await c.var.seekrit.secret("SHARED")));

  const response = await app.request("/", {}, { TENANT_TOKEN: vectors.token });
  assert.equal(await response.text(), vectors.expectedManagedValues.SHARED);
  assert.equal(seen.resolves.length, 1);
});

await check("resolves lazily: a route that reads no secret makes no call", async () => {
  const client = fakeClient();
  const app = newApp();
  app.use(seekrit({ client }));
  app.get("/health", (c) => c.text("ok"));

  assert.equal(await (await app.request("/health")).text(), "ok");
  assert.equal(client.calls, 0);
});

await check("a missing token surfaces only where a secret is read, and says what to bind", async () => {
  const app = newApp();
  app.use(seekrit());
  app.get("/health", (c) => c.text("ok"));
  app.get("/secret", async (c) => c.text(await c.var.seekrit.secret("API_KEY")));

  assert.equal((await app.request("/health")).status, 200);
  const response = await app.request("/secret");
  assert.equal(response.status, 500);
  const text = await response.text();
  assert.match(text, /^SeekritError: no service token/);
  assert.match(text, /SEEKRIT_TOKEN/);
});

await check("one resolve per request, and one across requests within the TTL", async () => {
  const client = fakeClient();
  const app = newApp();
  app.use(seekrit({ client }));
  app.get("/", async (c) => {
    const [a, b, all] = await Promise.all([
      c.var.seekrit.secret("OPENAI_API_KEY"),
      c.var.seekrit.optionalSecret("STRIPE_SECRET_KEY"),
      c.var.seekrit.secrets(),
    ]);
    return c.json({ a, b, count: Object.keys(all).length });
  });

  assert.deepEqual(await (await app.request("/")).json(), { a: "sk-live-abc", b: "sk_test_stripe", count: 2 });
  await app.request("/");
  await app.request("/");
  assert.equal(client.calls, 1);
});

await check("ttlSeconds 0 resolves once per request, not once per call", async () => {
  const client = fakeClient();
  const app = newApp();
  app.use(seekrit({ client, ttlSeconds: 0 }));
  app.get("/", async (c) => {
    await c.var.seekrit.secret("OPENAI_API_KEY");
    await c.var.seekrit.secret("STRIPE_SECRET_KEY");
    return c.text("ok");
  });

  await app.request("/");
  await app.request("/");
  assert.equal(client.calls, 2);
});

await check("secret() fails closed; optionalSecret() does not", async () => {
  const app = newApp();
  app.use(seekrit({ client: fakeClient() }));
  app.get("/strict", async (c) => c.text(await c.var.seekrit.secret("NOPE")));
  app.get("/loose", async (c) => c.json({ v: (await c.var.seekrit.optionalSecret("NOPE")) ?? null }));
  app.get("/proto", async (c) => c.json({ v: (await c.var.seekrit.optionalSecret("toString")) ?? null }));

  const strict = await app.request("/strict");
  assert.equal(strict.status, 500);
  assert.equal(await strict.text(), "SeekritError: secret NOPE is not available to this token");
  assert.deepEqual(await (await app.request("/loose")).json(), { v: null });
  // An inherited property is not a secret.
  assert.deepEqual(await (await app.request("/proto")).json(), { v: null });
});

await check("secrets() hands out a copy, so a handler cannot poison the shared set", async () => {
  const app = newApp();
  app.use(seekrit({ client: fakeClient() }));
  app.get("/mutate", async (c) => {
    const all = await c.var.seekrit.secrets();
    all.OPENAI_API_KEY = "attacker";
    return c.text("ok");
  });
  app.get("/read", async (c) => c.text(await c.var.seekrit.secret("OPENAI_API_KEY")));

  await app.request("/mutate");
  assert.equal(await (await app.request("/read")).text(), "sk-live-abc");
});

await check("c.var holds a reader, never the values", async () => {
  const app = newApp();
  app.use(seekrit({ client: fakeClient() }));
  app.get("/", async (c) => {
    await c.var.seekrit.secrets();
    return c.text(JSON.stringify(c.var) + String(c.var.seekrit));
  });

  const text = await (await app.request("/")).text();
  assert.ok(!text.includes("sk-live-abc"), text);
});

await check("scope reads what earlier middleware set; a call's own scope replaces it", async () => {
  const { factory, built } = clientFactory((w) => ({ WHO: w ? JSON.stringify(w) : "default" }));
  const app = newApp();
  app.use(async (c, next) => {
    c.set("tenant", c.req.header("x-test-tenant"));
    await next();
  });
  app.use(seekrit({ client: factory, scope: (c) => ({ with: { tenants: c.get("tenant") } }) }));
  app.get("/", async (c) => c.text(await c.var.seekrit.secret("WHO")));
  app.get("/override", async (c) => c.text(await c.var.seekrit.secret("WHO", { with: { tenants: "zeta" } })));

  const acme = await app.request("/", { headers: { "x-test-tenant": "acme" } });
  assert.equal(await acme.text(), '{"tenants":"acme"}');
  const zeta = await app.request("/override", { headers: { "x-test-tenant": "acme" } });
  assert.equal(await zeta.text(), '{"tenants":"zeta"}');
  assert.deepEqual(built, [{ tenants: "acme" }, { tenants: "zeta" }]);
});

await check("a single client cannot serve a scope with overrides", async () => {
  const app = newApp();
  app.use(seekrit({ client: fakeClient(), scope: () => ({ with: { tenants: "acme" } }) }));
  app.get("/", async (c) => c.text(await c.var.seekrit.secret("OPENAI_API_KEY")));

  const response = await app.request("/");
  assert.equal(response.status, 500);
  assert.match(await response.text(), /cannot reuse a single `client`/);
});

await check("a failed resolve is not cached", async () => {
  let attempt = 0;
  const flaky = {
    resolve() {
      attempt++;
      return attempt === 1 ? Promise.reject(new SeekritError("unreachable")) : Promise.resolve({ ...KEYS });
    },
  };
  const app = newApp();
  app.use(seekrit({ client: flaky }));
  app.get("/", async (c) => c.text(await c.var.seekrit.secret("OPENAI_API_KEY")));

  assert.equal((await app.request("/")).status, 500);
  assert.equal(await (await app.request("/")).text(), "sk-live-abc");
});

// ─── proxy ───────────────────────────────────────────────────────────────────

/** A proxy wired to the stub network and a stub resolve. */
function proxy(overrides = {}) {
  const { seen, impl } = network();
  const handler = seekritProxy({
    basePath: "/ai/openai",
    upstream: "https://api.openai.com",
    allow: { "api.openai.com": ["OPENAI_API_KEY"] },
    authorize: () => true,
    client: fakeClient(),
    fetch: impl,
    ...overrides,
  });
  return { handler, seen };
}

function chat(path, init = {}) {
  return [
    path,
    {
      method: "POST",
      headers: {
        authorization: `Bearer ${placeholder("OPENAI_API_KEY")}`,
        "content-type": "application/json",
        cookie: "session=mine",
        ...init.headers,
      },
      body: init.body ?? JSON.stringify({ model: "gpt-5.6-sol" }),
    },
  ];
}

await check("substitutes the placeholder and forwards the route's tail and query", async () => {
  const { handler, seen } = proxy();
  const app = newApp();
  app.all("/ai/openai/*", handler);

  const response = await app.request(...chat("/ai/openai/v1/chat/completions?stream=true"));
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("set-cookie"), null, "upstream cookies are not set on our origin");
  assert.equal(seen.upstream.length, 1);
  assert.equal(seen.upstream[0].url, "https://api.openai.com/v1/chat/completions?stream=true");
  assert.equal(seen.upstream[0].headers.authorization, "Bearer sk-live-abc");
  assert.equal(seen.upstream[0].headers.cookie, undefined, "our session never leaves");
});

await check("basePath carries the app.route() prefix and :param segments", async () => {
  const { handler, seen } = proxy({ basePath: "/v1/ai/:provider" });
  const sub = new Hono();
  sub.all("/ai/:provider/*", handler);
  const app = newApp();
  app.route("/v1", sub);

  await app.request(...chat("/v1/ai/openai/v1/models/gpt%2Fx"));
  // `%2F` stays encoded: a decoded slash would be a different path upstream.
  assert.equal(seen.upstream[0].url, "https://api.openai.com/v1/models/gpt%2Fx");
});

await check("the bare prefix maps to the upstream root", async () => {
  const { handler, seen } = proxy();
  const app = newApp();
  app.all("/ai/openai/*", handler);

  await app.request(...chat("/ai/openai"));
  assert.equal(seen.upstream[0].url, "https://api.openai.com/"); // as URL normalizes it
});

await check("a basePath that is the whole route forwards to the upstream as written", async () => {
  const { handler, seen } = proxy({
    basePath: "/api/chat",
    upstream: "https://api.openai.com/v1/chat/completions",
  });
  const app = newApp();
  app.post("/api/chat", handler);

  await app.request(...chat("/api/chat"));
  assert.equal(seen.upstream[0].url, "https://api.openai.com/v1/chat/completions");
});

await check("basePath may be written as the route pattern itself", async () => {
  const { handler, seen } = proxy({ basePath: "/ai/*" });
  const app = newApp();
  app.all("/ai/*", handler);

  await app.request(...chat("/ai/v1/embeddings"));
  assert.equal(seen.upstream[0].url, "https://api.openai.com/v1/embeddings");
});

await check("Hono's path decoding is matched: an encoded basePath segment still strips", async () => {
  const { handler, seen } = proxy();
  const app = newApp();
  app.all("/ai/openai/*", handler);

  // Hono routes /ai/open%61i/… to /ai/openai/*; a literal prefix would not strip it.
  await app.request(...chat("/ai/open%61i/v1/models"));
  assert.equal(seen.upstream[0].url, "https://api.openai.com/v1/models");
});

await check("mounted outside its basePath is an error, and nothing is forwarded", async () => {
  const { handler, seen } = proxy({ basePath: "/ai/anthropic" });
  const app = newApp();
  app.all("/ai/openai/*", handler);

  const response = await app.request(...chat("/ai/openai/v1/models"));
  assert.equal(response.status, 500);
  assert.match(await response.text(), /mounted outside its basePath "\/ai\/anthropic"/);
  assert.equal(seen.upstream.length, 0);
});

await check("authorize sees the Hono context; refusing sends nothing upstream", async () => {
  const { handler, seen } = proxy({ authorize: (c) => c.get("user") === "ava" });
  const app = newApp();
  app.use(async (c, next) => {
    c.set("user", c.req.header("x-test-user"));
    await next();
  });
  app.all("/ai/openai/*", handler);

  const denied = await app.request(...chat("/ai/openai/v1/chat/completions", { headers: { "x-test-user": "eve" } }));
  assert.equal(denied.status, 401);
  assert.equal(denied.headers.get("x-seekrit-refusal"), "unauthorized");
  assert.equal(seen.upstream.length, 0);

  const allowed = await app.request(...chat("/ai/openai/v1/chat/completions", { headers: { "x-test-user": "ava" } }));
  assert.equal(allowed.status, 200);
  assert.equal(seen.upstream.length, 1);
});

await check("every request meets the allowlist, placeholder or not", async () => {
  const { handler, seen } = proxy({
    rules: [{ host: "api.openai.com", methods: ["POST"], paths: ["/v1/chat/*"], secrets: ["OPENAI_API_KEY"] }],
    allow: undefined,
  });
  const app = newApp();
  app.all("/ai/openai/*", handler);

  const response = await app.request("/ai/openai/v1/files", { method: "DELETE" });
  assert.equal(response.status, 403);
  assert.equal(seen.upstream.length, 0);
});

await check("a body already read by earlier middleware is still forwarded and substituted", async () => {
  const { handler, seen } = proxy();
  const app = newApp();
  app.use(async (c, next) => {
    await c.req.json(); // a validator or logger
    await next();
  });
  app.all("/ai/openai/*", handler);

  const response = await app.request(
    ...chat("/ai/openai/v1/responses", { body: JSON.stringify({ key: placeholder("OPENAI_API_KEY") }) }),
  );
  assert.equal(response.status, 200);
  assert.deepEqual(JSON.parse(seen.upstream[0].body), { key: "sk-live-abc" });
});

await check("scope and upstream callbacks get the Hono context", async () => {
  const { factory, built } = clientFactory(() => KEYS);
  const { handler, seen } = proxy({
    client: factory,
    upstream: (c, path) => (c.req.header("x-region") === "eu" ? `https://eu.api.openai.com${path}` : undefined),
    allow: { "eu.api.openai.com": ["OPENAI_API_KEY"] },
    scope: (c) => ({ with: { tenants: c.req.header("x-tenant") } }),
  });
  const app = newApp();
  app.all("/ai/openai/*", handler);

  const none = await app.request(...chat("/ai/openai/v1/models"));
  assert.equal(none.status, 404);
  await app.request(...chat("/ai/openai/v1/models", { headers: { "x-region": "eu", "x-tenant": "acme" } }));
  assert.equal(seen.upstream[0].url, "https://eu.api.openai.com/v1/models");
  assert.deepEqual(built, [{ tenants: "acme" }]);
});

await check("the token comes from c.env, resolved and decrypted end to end", async () => {
  const { seen, impl } = network();
  const handler = seekritProxy({
    basePath: "/x",
    upstream: "https://api.example.com",
    allow: { "api.example.com": ["API_KEY"] },
    authorize: () => true,
    fetch: impl,
  });
  const app = newApp();
  app.all("/x/*", handler);

  const response = await app.request(
    "/x/v1/thing",
    { headers: { "x-api-key": placeholder("API_KEY") } },
    { SEEKRIT_TOKEN: vectors.token, SEEKRIT_API_URL: "https://seekrit.test" },
  );
  assert.equal(response.status, 200);
  assert.equal(seen.upstream[0].headers["x-api-key"], vectors.expectedManagedValues.API_KEY);
  assert.equal(seen.resolves.length, 1);
});

await check("refuses to build without authorize, an allowlist, or a readable basePath", () => {
  const base = { basePath: "/ai", upstream: "https://api.openai.com" };
  const allow = { "api.openai.com": ["K"] };
  assert.throws(() => seekritProxy({ ...base, allow }), /needs \{ authorize \}/);
  assert.throws(() => seekritProxy({ ...base, authorize: () => true }), /needs an allowlist/);
  assert.throws(
    () => seekritProxy({ ...base, basePath: undefined, allow, authorize: () => true }),
    /needs \{ basePath \}/,
  );
  assert.throws(
    () => seekritProxy({ ...base, basePath: "/ai/*/chat", allow, authorize: () => true }),
    /cannot read basePath/,
  );
});

if (failures) {
  console.error(`\n${failures} failing`);
  process.exit(1);
}
console.log("\nall hono tests passed");
