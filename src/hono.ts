/**
 * `@seekrit/sdk/hono` — secrets in a Hono app, on any runtime Hono runs on.
 *
 *     import { Hono } from "hono";
 *     import { seekrit, seekritProxy, type SeekritVariables } from "@seekrit/sdk/hono";
 *
 *     const app = new Hono<{ Variables: SeekritVariables }>();
 *
 *     app.use("/api/*", seekrit());
 *
 *     app.post("/api/charge", async (c) => {
 *       const stripe = new Stripe(await c.var.seekrit.secret("STRIPE_SECRET_KEY"));
 *       // ...
 *     });
 *
 *     // The browser holds `{{seekrit:OPENAI_API_KEY}}`; this route holds the key.
 *     app.all("/ai/openai/*", seekritProxy({
 *       basePath: "/ai/openai",
 *       upstream: "https://api.openai.com",
 *       allow: { "api.openai.com": ["OPENAI_API_KEY"] },
 *       authorize: (c) => c.get("user") !== undefined,
 *     }));
 *
 * Two pieces, for the two ways a Hono app meets a credential:
 *
 *   - {@link seekrit} is middleware that puts a reader on `c.var.seekrit`. It
 *     resolves **lazily** — a route that never asks costs nothing — and shares
 *     one resolve across requests for `ttlSeconds` (default 60), so a busy app
 *     does not make one metered `/v1/resolve` call per request. The variable is
 *     a reader, never the values, so logging `c.var` cannot print a secret.
 *   - {@link seekritProxy} is `@seekrit/sdk/route` as a Hono handler: the client
 *     holds a `{{seekrit:NAME}}` placeholder and this handler substitutes it on
 *     the way out, behind the same default-deny allowlist as the proxy. Its
 *     callbacks take Hono's `Context`, so `authorize` can read whatever your own
 *     auth middleware set.
 *
 * **The token comes from `c.env` first.** On Cloudflare Workers there is no
 * ambient environment at module scope, so both pieces read `SEEKRIT_TOKEN` (and
 * `SEEKRIT_API_URL`) from the request's bindings, then from the process
 * environment (Node, Bun, Deno). Pass `token` to choose another source,
 * including a function of the context for a token per tenant.
 *
 * Nothing here imports `hono`: every Hono shape this file touches is declared
 * structurally below, so the SDK stays dependency-free and cannot break on a
 * Hono release. That is also why there is no `"browser"` export condition on
 * this entrypoint, unlike `route` and `react`: Wrangler resolves `"browser"`
 * when it bundles a Worker, which is where most Hono apps run. The runtime
 * guard below still refuses to load in a page.
 */
import { readEnv } from "./client.js";
import { SeekritError } from "./errors.js";
import type { SeekritFetchScope } from "./fetch.js";
import { type ClientSource, createResolver, type Resolver } from "./resolver.js";
import { type RouteHandler, type SeekritRouteOptions, seekritRoute } from "./route.js";
import { withKey } from "./scoped.js";
import { assertServerOnly } from "./server-only.js";

assertServerOnly("hono");

/** The parts of Hono's `HonoRequest` this module reads. */
export interface HonoRequestLike {
  /** The underlying web `Request`. */
  raw: Request;
  /** Hono's cached body reader, which still works after middleware read the body. */
  arrayBuffer(): Promise<ArrayBuffer>;
}

/**
 * The parts of Hono's `Context` the proxy reads. A real `Context` satisfies it;
 * so does any object with these members, which is how the tests drive it.
 */
export interface HonoContextLike {
  /** Bindings on Workers, the server/connection info elsewhere. */
  env?: unknown;
  req: HonoRequestLike;
  /** A variable your middleware set — `c.get("user")` in an `authorize`. */
  get(key: string): unknown;
}

/** What the middleware additionally needs: somewhere to put the reader. */
export interface HonoMiddlewareContextLike extends HonoContextLike {
  // A method, not a property: Hono's own `set` is generic over the app's
  // `Variables`, and method parameters are checked bivariantly, which is what
  // lets every `Context<E>` satisfy this without naming `E`.
  set(key: "seekrit", value: SecretReader): void;
}

/** Which slice of a composed group to resolve. Mirrors `SeekritOptions.with`. */
export interface SecretScope {
  /** `{ groupSlug: envSlug }` overrides — e.g. `{ tenants: "acme" }`. */
  with?: Record<string, string>;
}

/** What `c.var.seekrit` holds. Every call within one request shares a resolve. */
export interface SecretReader {
  /** Every secret in scope, as `{ NAME: value }` (a copy — mutating it changes nothing). */
  secrets(scope?: SecretScope): Promise<Record<string, string>>;
  /** One secret's value. Throws when it is not in scope — never `undefined`. */
  secret(name: string, scope?: SecretScope): Promise<string>;
  /** One secret's value, or `undefined` when it is not in scope. */
  optionalSecret(name: string, scope?: SecretScope): Promise<string | undefined>;
}

/**
 * Declare these as your app's `Variables` to type `c.var.seekrit`:
 *
 *     new Hono<{ Bindings: Env; Variables: SeekritVariables & { user: User } }>()
 */
export interface SeekritVariables {
  seekrit: SecretReader;
}

/** A value fixed at setup, or read from each request's context. */
export type PerRequest<T, C extends HonoContextLike = HonoContextLike> = T | ((c: C) => T);

/*
 * Every option type below is generic over the context `C` its callbacks
 * receive. By default that is the structural `HonoContextLike`, where
 * `c.get(key)` is `unknown` — enough for `authorize: (c) => c.get("user") !==
 * undefined`. TypeScript cannot infer the app's own `Context` through Hono's
 * overloaded `app.use` / `app.all`, so for typed variables and bindings, say
 * which: `seekritProxy<Context<AppEnv>>({ … })`.
 */

interface CredentialOptions<C extends HonoContextLike> {
  /**
   * `skt_…` service token. Defaults to `c.env.SEEKRIT_TOKEN` (a Worker secret),
   * then `$SEEKRIT_TOKEN`. A function is called per request — for a token per
   * tenant, for example.
   */
  token?: PerRequest<string | undefined, C>;
  /** API base URL. Defaults to `c.env.SEEKRIT_API_URL`, then `$SEEKRIT_API_URL`. */
  apiUrl?: PerRequest<string | undefined, C>;
  /**
   * Where resolved values come from, instead of a client built from `token`.
   * Pass a function of the group overrides when `scope` returns `with`, since a
   * single client is bound to its own overrides.
   */
  client?: ClientSource;
  /** The fetch the built client resolves with. */
  fetch?: typeof globalThis.fetch;
}

export interface SeekritMiddlewareOptions<C extends HonoContextLike = HonoMiddlewareContextLike>
  extends CredentialOptions<C> {
  /**
   * The slice this request resolves by default — typically a tenant, read from
   * what your auth middleware set. A call's own `scope` argument replaces it.
   *
   * Derive it from a verified session, not from a raw header: whoever picks the
   * scope picks whose secrets this request reads.
   */
  scope?: (c: C) => SecretScope | undefined | Promise<SecretScope | undefined>;
  /**
   * How long a resolved set is reused across requests, per scope (default 60).
   * `0` resolves once per request that asks. Values live in memory only.
   */
  ttlSeconds?: number;
}

/** Bounds the per-credential caches: a token per tenant must not grow them forever. */
const MAX_CREDENTIALS = 32;

function lru<V>(limit: number): (key: string, make: () => V) => V {
  const entries = new Map<string, V>();
  return (key, make) => {
    const hit = entries.get(key);
    if (hit !== undefined) {
      entries.delete(key); // re-insert so iteration order is least-recent-first
      entries.set(key, hit);
      return hit;
    }
    const created = make();
    entries.set(key, created);
    if (entries.size > limit) {
      const oldest = entries.keys().next();
      if (!oldest.done) entries.delete(oldest.value);
    }
    return created;
  };
}

/** A string binding from `c.env` (Workers), else the process environment. */
function fromEnv(c: HonoContextLike, name: string): string | undefined {
  const env = c.env;
  if (env && typeof env === "object") {
    const value = (env as Record<string, unknown>)[name];
    if (typeof value === "string" && value) return value;
  }
  return readEnv(name);
}

function credentialsOf<C extends HonoContextLike>(c: C, options: CredentialOptions<C>) {
  const pick = (value: PerRequest<string | undefined, C>) =>
    typeof value === "function" ? value(c) : value;
  const token = pick(options.token) ?? fromEnv(c, "SEEKRIT_TOKEN");
  const apiUrl = pick(options.apiUrl) ?? fromEnv(c, "SEEKRIT_API_URL");
  if (!token && !options.client) {
    throw new SeekritError(
      "no service token: bind SEEKRIT_TOKEN (a Worker secret, or the process environment) " +
        "or pass { token } to the seekrit Hono middleware",
    );
  }
  // The cache key never leaves this process; it only has to tell tokens apart.
  return { token, apiUrl, key: options.client ? "" : `${token}\u0000${apiUrl ?? ""}` };
}

/**
 * Middleware that puts a {@link SecretReader} on `c.var.seekrit`.
 *
 * Nothing resolves until a handler asks, and a missing token surfaces there —
 * as a `SeekritError` into your `onError` — rather than at startup, so a route
 * that reads no secrets keeps working without one.
 */
export function seekrit<C extends HonoMiddlewareContextLike = HonoMiddlewareContextLike>(
  options: SeekritMiddlewareOptions<C> = {},
): (c: C, next: () => Promise<void>) => Promise<void> {
  const resolverFor = lru<Resolver>(MAX_CREDENTIALS);

  return async function seekritMiddleware(c: C, next: () => Promise<void>): Promise<void> {
    // Per request: one resolve per scope, however many times a handler asks.
    const loads = new Map<string, Promise<Record<string, string>>>();
    let defaultScope: Promise<SecretScope | undefined> | undefined;

    async function load(scope: SecretScope | undefined): Promise<Record<string, string>> {
      const effective = scope ?? (await (defaultScope ??= Promise.resolve(options.scope?.(c))));
      const key = withKey(effective?.with);
      let pending = loads.get(key);
      if (!pending) {
        pending = (async () => {
          const credentials = credentialsOf(c, options);
          const resolve = resolverFor(credentials.key, () =>
            createResolver({
              token: credentials.token,
              apiUrl: credentials.apiUrl,
              client: options.client,
              ttlSeconds: options.ttlSeconds,
              fetch: options.fetch,
            }),
          );
          return resolve(effective?.with);
        })();
        loads.set(key, pending);
      }
      return pending;
    }

    async function optionalSecret(name: string, scope?: SecretScope): Promise<string | undefined> {
      const values = await load(scope);
      return Object.hasOwn(values, name) ? values[name] : undefined;
    }

    const reader: SecretReader = {
      // A copy: the resolved set is shared with every request in the TTL.
      secrets: async (scope) => ({ ...(await load(scope)) }),
      optionalSecret,
      async secret(name, scope) {
        const value = await optionalSecret(name, scope);
        if (value === undefined) {
          // Fail closed: an `undefined` credential authenticates as nothing,
          // several frames from the cause.
          throw new SeekritError(
            `secret ${name} is not available to this token${
              scope?.with ? ` in scope ${JSON.stringify(scope.with)}` : ""
            }`,
          );
        }
        return value;
      },
    };

    c.set("seekrit", reader);
    await next();
  };
}

export interface SeekritProxyOptions<C extends HonoContextLike = HonoContextLike>
  extends Omit<
      SeekritRouteOptions,
      | "authorize"
      | "scope"
      | "upstream"
      | "headers"
      | "token"
      | "apiUrl"
      | "client"
      | "fetch"
      | "basePath"
    >,
    CredentialOptions<C> {
  /**
   * The path this handler is mounted under; everything after it is forwarded.
   * For `app.all("/ai/openai/*", …)` that is `"/ai/openai"` (the pattern itself,
   * `"/ai/openai/*"`, is accepted too). Include any `app.route()` prefix, and
   * write a `:param` segment as it is in the route: `"/v1/ai/:provider"`.
   *
   * Required, because Hono 5 no longer exposes the matched route to code that
   * does not import `hono`. A request whose path does not start with it is a
   * misconfiguration and throws rather than forwarding the wrong path.
   */
  basePath: string;
  /**
   * Where the request goes. A base URL gets the path after `basePath`
   * appended: a request to `/ai/openai/v1/chat/completions` goes to
   * `<upstream>/v1/chat/completions`. For a fixed endpoint, make `basePath`
   * the whole route and nothing is appended.
   *
   * A function chooses per request; `undefined` answers 404, and the URL it
   * returns is still checked against the allowlist.
   */
  upstream:
    | string
    | ((c: C, path: string) => string | undefined | Promise<string | undefined>);
  /**
   * Whether this request may use the credentials. **Required**: a handler that
   * injects a key for anyone who can reach it is an open credential proxy.
   * Read what your auth middleware set (`c.get("user")`); `false` answers 401
   * and sends nothing upstream. Do not consume the body here.
   */
  authorize: (c: C) => boolean | Promise<boolean>;
  /** Narrow the resolve and the allowlist per request. Only ever intersects. */
  scope?: (c: C) => SeekritFetchScope | undefined | Promise<SeekritFetchScope | undefined>;
  /** Rewrite the headers that go upstream, after the unsafe ones are dropped. */
  headers?: (headers: Headers, c: C) => Headers;
  /** The fetch the upstream request is sent with (and the resolve, unless `client`). */
  fetch?: typeof globalThis.fetch;
}

/**
 * `basePath` as segments, checked once at setup. A literal segment must match
 * the request's; a `:param` segment matches any one.
 */
function parseBasePath(basePath: unknown): string[] {
  if (typeof basePath !== "string" || !basePath.startsWith("/")) {
    throw new SeekritError(
      'seekritProxy needs { basePath }: the path it is mounted under, e.g. "/ai/openai" for ' +
        'app.all("/ai/openai/*", …). Everything after it is forwarded to the upstream.',
    );
  }
  const segments = basePath.replace(/\/\*$/, "").split("/").filter(Boolean);
  if (segments.some((segment) => /[*{?]/.test(segment))) {
    throw new SeekritError(
      `seekritProxy cannot read basePath ${JSON.stringify(basePath)}: use literal and ":param" ` +
        "segments only — no wildcard before the end, regex or optional parameter",
    );
  }
  return segments;
}

/**
 * The path after `basePath`, as decoded segments.
 *
 * Counted segment by segment rather than stripped as a literal prefix: that is
 * what lets `basePath` carry `:param` segments, and it compares decoded
 * segments because Hono decodes a path before matching (`/ai/open%61i/…` is
 * routed to `/ai/openai/*`), which a literal prefix would miss. The tail stays
 * decoded on the way out because `seekritRoute` re-encodes catch-all params one
 * segment at a time — which is what keeps an encoded `%2F` from becoming a `/`.
 */
function tailOf(request: Request, base: string[]): string[] | "malformed" | "mismatch" {
  const raw = new URL(request.url).pathname.split("/").slice(1);
  let segments: string[];
  try {
    segments = raw.map((segment) => decodeURIComponent(segment));
  } catch {
    return "malformed";
  }
  if (segments.length < base.length) return "mismatch";
  for (let i = 0; i < base.length; i++) {
    if (!base[i].startsWith(":") && base[i] !== segments[i]) return "mismatch";
  }
  return segments.slice(base.length);
}

/**
 * A Hono handler that substitutes `{{seekrit:NAME}}` placeholders into a request
 * and forwards it — `@seekrit/sdk/route` with Hono's `Context` in its callbacks.
 *
 *     app.all("/ai/openai/*", seekritProxy({ basePath: "/ai/openai", upstream, allow, authorize }));
 *
 * Everything `seekritRoute` does, it does: every request is gated by the
 * allowlist (placeholder or not), `cookie` and any non-placeholder
 * `authorization` are dropped on the way out, `set-cookie` on the way back, and
 * bodies over `maxBodyBytes` are refused.
 */
export function seekritProxy<C extends HonoContextLike = HonoContextLike>(
  options: SeekritProxyOptions<C>,
): (c: C) => Promise<Response> {
  const {
    authorize,
    scope,
    upstream,
    headers,
    token,
    apiUrl,
    client,
    fetch: fetchImpl,
    basePath,
    ...routeOptions
  } = options;

  // Checked here as well as in `seekritRoute`, because the route is built on the
  // first request (that is when a Worker's token exists): a missing `authorize`
  // must fail at startup, not on the first caller.
  if (typeof authorize !== "function") {
    throw new SeekritError(
      "seekritProxy needs { authorize }: a handler that injects credentials for anyone who can " +
        "reach its URL is an open credential proxy. Pass a function that checks your own session.",
    );
  }
  if (!routeOptions.allow && !routeOptions.rules?.length) {
    throw new SeekritError("seekritProxy needs an allowlist: pass { allow } or { rules }");
  }
  const base = parseBasePath(basePath);

  // `seekritRoute`'s callbacks are handed the `Request`; this maps it back to
  // the Hono context it came from. Keyed weakly, so a finished request goes too.
  const contexts = new WeakMap<Request, C>();
  const contextOf = (request: Request): C => {
    const c = contexts.get(request);
    if (!c) throw new SeekritError("seekritProxy: request did not come through this handler");
    return c;
  };

  const handlerFor = lru<RouteHandler>(MAX_CREDENTIALS);
  const build = (credentials: { token?: string; apiUrl?: string }) =>
    seekritRoute({
      ...routeOptions,
      token: credentials.token,
      apiUrl: credentials.apiUrl,
      client,
      fetch: fetchImpl,
      authorize: (request) => authorize(contextOf(request)),
      scope: scope && ((request) => scope(contextOf(request))),
      upstream:
        typeof upstream === "function"
          ? (request, path) => upstream(contextOf(request), path)
          : upstream,
      headers: headers && ((outgoing, request) => headers(outgoing, contextOf(request))),
    }).handle;

  return async function seekritProxyHandler(c: C): Promise<Response> {
    const credentials = credentialsOf(c, { token, apiUrl, client });
    const handle = handlerFor(credentials.key, () => build(credentials));

    const tail = tailOf(c.req.raw, base);
    if (tail === "malformed") {
      return new Response("malformed path", {
        status: 400,
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }
    if (tail === "mismatch") {
      throw new SeekritError(
        `seekritProxy is mounted outside its basePath ${JSON.stringify(basePath)}: ` +
          `${new URL(c.req.raw.url).pathname} does not start with it`,
      );
    }

    // Earlier middleware may have read the body (a validator, a logger). Hono
    // caches what it read, so rebuild the request from that cache rather than
    // fail on a spent stream.
    let request = c.req.raw;
    if (request.bodyUsed) {
      request = new Request(request.url, {
        method: request.method,
        headers: request.headers,
        body: await c.req.arrayBuffer(),
      });
    }
    contexts.set(request, c);
    return handle(request, { params: { path: tail } });
  };
}

export { placeholder } from "./substitute.js";
export type { SeekritFetchScope } from "./fetch.js";
export type { ResolveSource, ClientSource } from "./resolver.js";
