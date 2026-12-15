// Type-level checks for `@seekrit/sdk/hono` against the real `hono` typings.
//
// The adapter declares every Hono shape structurally, so nothing in `src/`
// proves a real `Context` satisfies it. This file does: `npm run typecheck`
// compiles it, and each `@ts-expect-error` must still be an error.
import { type Context, Hono } from "hono";

import { type SeekritVariables, seekrit, seekritProxy } from "../src/hono.js";

type User = { id: string; org: string };
type AppEnv = {
  Bindings: { SEEKRIT_TOKEN: string; TENANT_GROUP: string };
  Variables: SeekritVariables & { user?: User };
};

const app = new Hono<AppEnv>();

// The middleware fits `app.use`, with or without a path.
app.use(seekrit());
app.use("/api/*", seekrit({ ttlSeconds: 30 }));

// Inline callbacks get the structural context: `c.get` is there, as `unknown`.
app.use("/inline/*", seekrit({ scope: (c) => (c.get("user") ? { with: { tenants: "a" } } : undefined) }));

// Naming the app's Context types the callbacks fully: variables and bindings.
app.use(
  "/tenant/*",
  seekrit<Context<AppEnv>>({
    token: (c) => c.env.SEEKRIT_TOKEN,
    scope: (c) => {
      const user = c.get("user");
      return user ? { with: { [c.env.TENANT_GROUP]: user.org } } : undefined;
    },
  }),
);

// `c.var.seekrit` is typed by declaring SeekritVariables.
app.get("/api/charge", async (c) => {
  const key: string = await c.var.seekrit.secret("STRIPE_SECRET_KEY");
  const maybe: string | undefined = await c.var.seekrit.optionalSecret("SENTRY_DSN");
  const all: Record<string, string> = await c.var.seekrit.secrets({ with: { tenants: "acme" } });
  // @ts-expect-error — `secret` never resolves to undefined
  const wrong: undefined = await c.var.seekrit.secret("X");
  return c.json({ ok: Boolean(key && maybe !== null && all && wrong === undefined) });
});

// The proxy fits `app.all`; inline, `authorize` can test what middleware set.
app.all(
  "/ai/anthropic/*",
  seekritProxy({
    basePath: "/ai/anthropic",
    upstream: "https://api.anthropic.com",
    allow: { "api.anthropic.com": ["ANTHROPIC_API_KEY"] },
    authorize: (c) => c.get("user") !== undefined,
  }),
);

// …and with the app's Context named, everything is typed.
app.all(
  "/ai/openai/*",
  seekritProxy<Context<AppEnv>>({
    basePath: "/ai/openai",
    upstream: "https://api.openai.com",
    allow: { "api.openai.com": ["OPENAI_API_KEY"] },
    authorize: (c) => c.get("user")?.org === "acme",
    scope: (c) => ({ allow: c.get("user") ? ["OPENAI_API_KEY"] : [] }),
    headers: (headers, c) => {
      headers.set("openai-organization", c.env.TENANT_GROUP);
      return headers;
    },
  }),
);

// An app that declares nothing still accepts both.
const plain = new Hono();
plain.use(seekrit());
plain.post(
  "/ai/*",
  seekritProxy({
    basePath: "/ai",
    upstream: (_c, path) => `https://api.anthropic.com${path}`,
    allow: { "api.anthropic.com": ["ANTHROPIC_API_KEY"] },
    authorize: () => true,
  }),
);

// Mounted sub-apps, with `authorize` declared away from its route.
const sub = new Hono<AppEnv>();
const authorizeUser = (c: Context<AppEnv>) => c.get("user") !== undefined;
sub.all(
  "/proxy/*",
  seekritProxy({
    basePath: "/v1/proxy",
    upstream: "https://example.com",
    allow: { "example.com": ["K"] },
    authorize: authorizeUser,
  }),
);

// @ts-expect-error — inline, bindings are not typed; name the Context for that
seekritProxy({ basePath: "/x", upstream: "https://example.com", allow: { "example.com": ["K"] }, authorize: (c) => c.env.X });
app.route("/v1", sub);

// @ts-expect-error — `authorize` is required
seekritProxy({ basePath: "/x", upstream: "https://example.com", allow: { "example.com": ["K"] } });

// @ts-expect-error — `basePath` is required
seekritProxy({ upstream: "https://example.com", allow: { "example.com": ["K"] }, authorize: () => true });

export default app;
