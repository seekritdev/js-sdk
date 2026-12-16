/**
 * The egress gateway shared by the Cloudflare entry points.
 *
 * A Cloudflare sandbox — a Cloudflare Computer Workspace, or a Container with
 * outbound intercepts — hands its HTTP egress to a `fetch(request)` you supply,
 * running in *your* Worker. {@link seekritEgress} is that `fetch`: default-deny
 * on the operation, with `{{seekrit:NAME}}` placeholders swapped for real values
 * on the way out. The sandbox holds placeholders ({@link seekritEnv}); only the
 * gateway's isolate ever holds a value.
 *
 * This module is internal. It is published through
 * `@seekrit/sdk/cloudflare-computer` and `@seekrit/sdk/cloudflare-sandbox`,
 * which add only what is specific to each platform, so the two can never
 * disagree about what the gateway lets through.
 */
import { SeekritError, SeekritSubstitutionError } from "./errors.js";
import {
  type AllowRule,
  evaluate,
  type PolicyDecision,
  rulesFromAllow,
  transportOf,
} from "./policy.js";
import {
  createPolicySource,
  type PolicySource,
  type PolicySourceOptions,
} from "./policy-source.js";
import { Redactor, redactResponse, UNSCANNABLE_MESSAGE, unscannableResponse } from "./redact.js";
import { describeOperation, refusalBody, refusalResponse } from "./refusal.js";
import { type ClientSource, createResolver, type ResolveSource } from "./resolver.js";
import {
  hasPlaceholder,
  headerHasPlaceholder,
  type Lookup,
  placeholder,
  substitute,
  substituteHeader,
} from "./substitute.js";

/** `apps/proxy`'s default, and for the same reason: a body is buffered to scan it. */
const DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024;

/** The part of a Worker's execution context the gateway uses. `this.ctx` is one. */
export interface SeekritEgressContext {
  waitUntil(promise: Promise<unknown>): void;
}

/** The one method a Cloudflare egress hook needs from a gateway. */
export interface SeekritEgressGateway {
  /**
   * @param ctx The calling entrypoint's `this.ctx`. Optional, and only used
   *   with a signed `policy`: a refresh that comes due runs in the background
   *   of *this* request instead of making it wait.
   */
  fetch(request: Request, ctx?: SeekritEgressContext): Promise<Response>;
}

/** Why the gateway refused. Names and constraints only — never a value. */
export interface SeekritEgressRefusal {
  /**
   * `"operation"` — no rule permits this host, method, or path, so the request
   * was never sent. `"denied"` / `"unresolved"` — the operation was permitted
   * but a placeholder in it was not. `"bad_request"` — the request could not be
   * handled safely (an unbuffered body, or a placeholder that rewrote the host).
   * `"bad_response"` — the request *was* sent, but its response could not be
   * scanned for an echoed credential, so it was withheld.
   */
  reason: "operation" | "denied" | "unresolved" | "bad_request" | "bad_response" | "no_policy";
  host: string;
  method: string;
  path: string;
  /** Present when `reason` is `"operation"`. */
  decision?: PolicyDecision;
  /** Present when `reason` is `"denied"` or `"unresolved"`. */
  secretName?: string;
  /** The same text the sandbox receives in the 403/400/502 body. */
  message: string;
}

export interface SeekritEgressOptions {
  /** Shorthand: `{ "api.openai.com": ["OPENAI_API_KEY"] }`, any method or path. */
  allow?: Record<string, string[]>;
  /**
   * Full rules, host by host. This is the wire shape of a signed `ap1.` bundle's
   * `rules`, so a verified bundle's array can be passed straight in.
   *
   * A rule with `allow: []` is the useful special case: the sandbox may reach
   * that host, and no secret may be injected toward it. That is how you let an
   * agent `pip install` without letting it carry a credential to PyPI.
   */
  rules?: AllowRule[];
  /**
   * Take the rules from a **signed `ap1.` bundle** instead of from this file,
   * verified against signers you pin here.
   *
   * This is how a narrowing published from the dashboard reaches a deployed
   * Worker without a redeploy. It is safe for the same reason the proxy's
   * server mode is: the API stores a blob it cannot forge, and nothing is
   * enforced until the signature checks out against `policy.signers`, which
   * come from your config and not from the API.
   *
   * Mutually exclusive with `allow` / `rules`. To bound what a published bundle
   * may ever say here, set `policy.ceiling`.
   */
  policy?: PolicySourceOptions;
  /** `skt_…` service token. Defaults to `$SEEKRIT_TOKEN`. */
  token?: string;
  /** API base URL. Defaults to `$SEEKRIT_API_URL`. */
  apiUrl?: string;
  /** `{ groupSlug: envSlug }` overrides — which slice this gateway resolves. */
  with?: Record<string, string>;
  /** Where resolved values come from. Omit and one is built from `token`. */
  client?: ClientSource;
  /**
   * How long a resolved set may be reused (default 60). `0` resolves on every
   * request that carries a placeholder. Values live in memory only, in the
   * gateway isolate — never in the sandbox.
   */
  ttlSeconds?: number;
  /**
   * Also scan the request body (default `true`).
   *
   * Scanning means buffering, capped at {@link maxBodyBytes}: a body over the
   * cap is refused rather than forwarded unscanned, which is what `apps/proxy`
   * does and for the same reason — silently skipping the scan would forward a
   * literal placeholder to the upstream. Set `false` to stream every body
   * through untouched, and keep your placeholders in headers and URLs.
   */
  body?: boolean;
  /** Cap on a scanned body (default 2 MiB). Ignored when `body` is `false`. */
  maxBodyBytes?: number;
  /**
   * Replace a credential this request injected with `[redacted by seekrit]`
   * wherever the upstream echoes it back, in headers or body (default `true`).
   *
   * Providers do this routinely — an "Invalid API Key provided: sk_live_…"
   * error body is enough — and without it the sandbox reads the value the
   * placeholder exists to keep from it. Streaming is preserved, and a request
   * that injected nothing is not scanned.
   */
  redactResponses?: boolean;
  /** The fetch the gateway sends upstream with. Defaults to the global. */
  fetch?: typeof globalThis.fetch;
  /** Notified after a successful substitution. Names only — never values. */
  onInject?: (event: { host: string; method: string; path: string; names: string[] }) => void;
  /** Notified on every refusal. This is the security-significant event. */
  onRefuse?: (refusal: SeekritEgressRefusal) => void;
}

/**
 * Build the egress gateway for a sandbox: default-deny, with
 * `{{seekrit:NAME}}` substituted into whatever it lets through.
 *
 * **Build it once per isolate, at module scope** — not in a `WorkerEntrypoint`
 * field. Workers constructs an entrypoint afresh for every call, so a gateway
 * built in a class field is rebuilt for every outbound request, and its resolve
 * cache (and a signed policy's in-isolate cache) never gets a second hit:
 *
 *     let egress: SeekritEgressGateway | undefined;
 *
 *     export class Outbound extends WorkerEntrypoint<Env> {
 *       override fetch(request: Request) {
 *         egress ??= seekritEgress({ token: this.env.SEEKRIT_TOKEN, allow: { … } });
 *         return egress.fetch(request, this.ctx);
 *       }
 *     }
 *
 * Every request is checked twice. First the *operation* — host, method, path —
 * against the rules; a request no rule covers is answered 403 and never sent,
 * so the gateway is an egress firewall and not only a credential shim. Then
 * each placeholder it carries, against the same rules; a name that host may not
 * receive is answered 403 and never sent either.
 *
 * Redirects are never followed here (`redirect: "manual"`): following one would
 * carry a substituted credential to a location no rule authorised. The 3xx goes
 * back to the sandbox, and if it follows the redirect that request arrives at
 * this gateway on its own account.
 *
 * On the way back, a credential the request injected is redacted from the
 * response ({@link SeekritEgressOptions.redactResponses}).
 */
export function seekritEgress(options: SeekritEgressOptions = {}): SeekritEgressGateway {
  const staticRules: AllowRule[] = [
    ...(options.rules ?? []),
    ...(options.allow ? rulesFromAllow(options.allow) : []),
  ];
  if (options.policy && staticRules.length > 0) {
    throw new SeekritError(
      "pass either a static allowlist or { policy }, not both — to bound what a signed bundle " +
        "may say here, set policy.ceiling",
    );
  }
  if (!options.policy && staticRules.length === 0) {
    throw new SeekritError(
      "seekritEgress needs an allowlist: pass { allow }, { rules }, or { policy }",
    );
  }
  const source: PolicySource | undefined = options.policy
    ? createPolicySource(options.policy)
    : undefined;

  const scanBody = options.body ?? true;
  const maxBodyBytes = Math.max(0, options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES);
  const redactResponses = options.redactResponses ?? true;
  const plainFetch = options.fetch ?? globalThis.fetch;
  if (typeof plainFetch !== "function") {
    throw new SeekritError("no global fetch available; pass { fetch } explicitly");
  }
  const send = plainFetch.bind(globalThis);
  const resolver = createResolver({
    token: options.token,
    apiUrl: options.apiUrl,
    client: options.client,
    ttlSeconds: options.ttlSeconds,
    fetch: send,
  });

  function refuse(refusal: SeekritEgressRefusal, response: Response): Response {
    options.onRefuse?.(refusal);
    return response;
  }

  async function handle(request: Request, ctx?: SeekritEgressContext): Promise<Response> {
    const url = new URL(request.url);
    const host = url.hostname;
    const method = request.method.toUpperCase();
    const path = url.pathname;
    const where = { host, method, path };
    // The workload picks the URL, so the scheme and port it dialled are part of
    // the question, exactly as on the proxy's forward plane.
    const transport = transportOf(url);

    // 0. The rules in force. With a signed source this can fetch and verify;
    //    with none to trust, nothing is permitted — the same answer the proxy
    //    gives, rather than falling back to something more permissive.
    let rules: AllowRule[];
    if (source) {
      try {
        rules = (await source.current(ctx && ((p) => ctx.waitUntil(p)))).rules;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        return refuse(
          { reason: "no_policy", ...where, message },
          new Response(message, {
            status: 403,
            statusText: "Forbidden",
            headers: {
              "content-type": "text/plain; charset=utf-8",
              "x-seekrit-refusal": "no_policy",
            },
          }),
        );
      }
    } else {
      rules = staticRules;
    }

    // 1. The operation. Default-deny, before anything is read or resolved.
    const verdict = evaluate(rules, { ...where, transport });
    if (verdict.decision !== "allow") {
      const message = describeOperation(verdict.decision);
      return refuse(
        { reason: "operation", ...where, decision: verdict.decision, message },
        new Response(message, {
          status: 403,
          statusText: "Forbidden",
          headers: {
            "content-type": "text/plain; charset=utf-8",
            "x-seekrit-refusal": verdict.decision,
          },
        }),
      );
    }

    // 2. What this request says. A body is buffered only when it might carry a
    //    placeholder, and only up to the cap.
    const headers = new Headers(request.headers);
    let bodyBuffer: ArrayBuffer | undefined;
    let bodyText: string | undefined;

    if (scanBody && request.body !== null) {
      const buffered = await readCapped(request.body, maxBodyBytes);
      if (buffered === null) {
        const message = `could not buffer request body for substitution (limit ${maxBodyBytes} bytes)`;
        return refuse(
          { reason: "bad_request", ...where, message },
          new Response(message, {
            status: 400,
            headers: {
              "content-type": "text/plain; charset=utf-8",
              "x-seekrit-refusal": "body_too_large",
            },
          }),
        );
      }
      bodyBuffer = buffered;
      // A body that is not valid UTF-8 is binary: it cannot hold a placeholder,
      // and decoding it lossily would corrupt the upload on the way back out.
      try {
        bodyText = new TextDecoder("utf-8", { fatal: true }).decode(buffered);
      } catch {
        bodyText = undefined;
      }
    }

    // `new URL()` percent-encodes `{` and `}` in a *path* (they are in the path
    // encode set but not the query one), so a placeholder that arrived in a path
    // reaches us as `%7B%7Bseekrit:NAME%7D%7D` and would never match. Put the
    // markers back before scanning. Re-encoding on the way out is lossless, so a
    // stray encoded brace pair that is not part of a placeholder round-trips.
    const href = decodeMarkers(url.href);
    let touched = hasPlaceholder(href);
    if (!touched) {
      headers.forEach((value, name) => {
        if (!touched && headerHasPlaceholder(name, value)) touched = true;
      });
    }
    if (!touched && bodyText !== undefined) touched = hasPlaceholder(bodyText);

    // 3. Substitute, if there is anything to substitute. A request carrying no
    //    placeholder never triggers a resolve — a workspace can use this gateway
    //    as a plain allowlist and never hold a token at all.
    let outUrl = url.href;
    let outBody: BodyInit | undefined = bodyBuffer;
    let outHeaders = headers;
    let redactor: Redactor | undefined;
    if (touched) {
      const values = await resolver(options.with);
      const injected = new Set<string>();
      const lookup = (name: string): Lookup => {
        const decision = evaluate(rules, { ...where, transport, secret: name }).decision;
        if (decision !== "allow") return { kind: "denied", reason: decision };
        const value = values[name];
        if (value === undefined) return { kind: "unknown" };
        injected.add(name);
        return { kind: "value", value };
      };

      try {
        outUrl = substitute(href, lookup).text;
        // A fresh Headers rather than a mutation, so the iteration is over a list
        // nobody is editing underneath it.
        const next = new Headers();
        headers.forEach((value, name) => {
          next.set(name, substituteHeader(name, value, lookup).text);
        });
        outHeaders = next;
        if (bodyText !== undefined) {
          const rewritten = substitute(bodyText, lookup).text;
          // Re-encode only on a change, so an untouched body stays byte-for-byte.
          if (rewritten !== bodyText) outBody = new TextEncoder().encode(rewritten);
        }
      } catch (error) {
        if (error instanceof SeekritSubstitutionError) {
          return refuse(
            {
              reason: error.code === "denied" ? "denied" : "unresolved",
              ...where,
              secretName: error.secretName,
              message: refusalBody(error),
            },
            refusalResponse(error),
          );
        }
        throw error;
      }

      // Defence in depth: the operation was authorised for *this* origin, so a
      // substitution that moved the request elsewhere would hand the credential
      // to a host no rule covers. A placeholder can only sit after the authority,
      // so this should not be reachable — which is the point of checking.
      let rewritten: URL | undefined;
      try {
        rewritten = new URL(outUrl);
      } catch {
        rewritten = undefined;
      }
      if (rewritten?.protocol !== url.protocol || rewritten.host !== url.host) {
        const message =
          "a placeholder may not change the scheme, host, or port of a request";
        return refuse(
          { reason: "bad_request", ...where, message },
          new Response(message, {
            status: 400,
            headers: {
              "content-type": "text/plain; charset=utf-8",
              "x-seekrit-refusal": "url_rewritten",
            },
          }),
        );
      }

      if (injected.size > 0) {
        options.onInject?.({ ...where, names: [...injected].sort() });
      }
      if (redactResponses) redactor = Redactor.create(injected, (name) => values[name]);
      // The response has to be readable to be scanned.
      if (redactor) outHeaders.set("accept-encoding", "identity");
    }

    // Whatever the sandbox claimed, the length is ours now: substitution changes
    // it, and a stale `content-length` is a truncated request at the upstream.
    // The runtime recomputes it from the buffer we hand it.
    if (outBody !== undefined) outHeaders.delete("content-length");

    const init: RequestInit = { method, headers: outHeaders, redirect: "manual" };
    if (outBody !== undefined) {
      init.body = outBody;
    } else if (request.body !== null) {
      // Not scanning: stream it through untouched.
      init.body = request.body;
      (init as { duplex?: string }).duplex = "half";
    }
    const response = await send(outUrl, init);
    if (!redactor) return response;

    // 4. The way back: an upstream that quotes the credential in an error body
    //    or a redirect must not deliver it to the sandbox.
    return (
      redactResponse(response, redactor) ??
      refuse(
        { reason: "bad_response", ...where, message: UNSCANNABLE_MESSAGE },
        unscannableResponse(),
      )
    );
  }

  return { fetch: (request: Request, ctx?: SeekritEgressContext) => handle(request, ctx) };
}

/** Undo the URL parser's encoding of the placeholder's own delimiters. */
function decodeMarkers(href: string): string {
  return href.replace(/%7B%7Bseekrit:/gi, "{{seekrit:").replace(/%7D%7D/gi, "}}");
}

/**
 * Read a body, refusing rather than truncating past `max`. Returns `null` when
 * the cap is exceeded — fail-closed, because a half-scanned body is a body
 * whose placeholders we did not see.
 */
async function readCapped(
  body: ReadableStream<Uint8Array>,
  max: number,
): Promise<ArrayBuffer | null> {
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value === undefined) continue;
      total += value.byteLength;
      if (total > max) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const buffer = new ArrayBuffer(total);
  const out = new Uint8Array(buffer);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return buffer;
}

/** `["A", "B"]`, or `{ ENV_NAME: "SECRET_NAME" }` when the two differ. */
export type EnvNames = string[] | Record<string, string>;

function entriesOf(names: EnvNames): [string, string][] {
  return Array.isArray(names) ? names.map((name) => [name, name]) : Object.entries(names);
}

/**
 * Environment variables that are placeholders, not credentials.
 *
 *     { env: seekritEnv(["STRIPE_SECRET_KEY"]) }
 *
 * The command sees `STRIPE_SECRET_KEY={{seekrit:STRIPE_SECRET_KEY}}`. Anything
 * it sends that carries the value — a header, a query parameter, a JSON body —
 * arrives at {@link seekritEgress} with the placeholder in it, and leaves with
 * the credential. A `printenv` in the sandbox, a leaked log, or a prompt
 * injection that exfiltrates the whole environment yields markers.
 *
 * This only works for a sandbox whose egress goes through the gateway. Where it
 * does not, the placeholder reaches the upstream verbatim and the call fails —
 * loudly, which is the right way for that mistake to surface. A placeholder the
 * client base64-encodes into an `Authorization: Basic` credential (git over
 * HTTPS, with the placeholder as the password) is still seen: the gateway
 * decodes that one shape, substitutes, and re-encodes — see
 * {@link substituteHeader}. Any other encoding of a placeholder is not decoded.
 */
export function seekritEnv(names: EnvNames): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [variable, secret] of entriesOf(names)) {
    env[variable] = placeholder(secret);
  }
  return env;
}

/**
 * Environment variables that are the real values — for the other case.
 *
 *     const client = new Seekrit({ token: env.SEEKRIT_TOKEN });
 *     { env: await resolveEnv(client, ["DATABASE_URL"]) }
 *
 * Use this when the code in the sandbox is *yours* — a build, a migration, a
 * test run — and the credential is one the command must hold rather than send.
 * A `psql` connection is not an HTTP request and no egress gateway can inject
 * into it.
 *
 * Named secrets only, never the whole resolved set: a command should not get a
 * credential just because it exists. Fail-closed on a name that did not
 * resolve, because the alternative is a command that runs with the variable
 * unset and fails somewhere less obvious.
 */
export async function resolveEnv(
  source: ResolveSource,
  names: EnvNames,
): Promise<Record<string, string>> {
  const values = await source.resolve();
  const env: Record<string, string> = {};
  const missing: string[] = [];
  for (const [variable, secret] of entriesOf(names)) {
    const value = values[secret];
    if (value === undefined) missing.push(secret);
    else env[variable] = value;
  }
  if (missing.length > 0) {
    throw new SeekritError(`resolved no secret named ${missing.sort().join(", ")}`);
  }
  return env;
}

// Re-exported so a gateway Worker needs one import.
export {
  placeholder,
  hasPlaceholder,
  headerHasPlaceholder,
  substitute,
  substituteHeader,
  type Lookup,
} from "./substitute.js";
export {
  evaluate,
  rulePorts,
  rulesFromAllow,
  transportOf,
  type AllowRule,
  type PolicyDecision,
  type PolicyQuery,
  type PolicyTransport,
  type PolicyVerdict,
} from "./policy.js";
export type { ClientSource, ResolveSource } from "./resolver.js";
export {
  checkPolicyBundleContext,
  checkPolicyCeiling,
  parsePolicyBundleUnverified,
  policySignerThumbprint,
  SeekritPolicyError,
  verifyPolicyBundle,
  type PolicyBundle,
  type PolicyBundleRule,
  type PolicyCeiling,
  type PolicySignerJwk,
} from "./policy-bundle.js";
export {
  createPolicySource,
  type LoadedPolicy,
  type PolicyEvent,
  type PolicySource,
  type PolicySourceOptions,
  type PolicyStore,
} from "./policy-source.js";
export { SeekritError, SeekritSubstitutionError } from "./errors.js";
