/**
 * `seekritFetch` — hold a placeholder, not a credential.
 *
 *     import { createOpenAI } from "@ai-sdk/openai";
 *     import { seekritFetch } from "@seekrit/sdk/fetch";
 *
 *     const openai = createOpenAI({
 *       apiKey: "{{seekrit:OPENAI_API_KEY}}",
 *       fetch: seekritFetch({ allow: { "api.openai.com": ["OPENAI_API_KEY"] } }),
 *     });
 *
 * The key never exists in your source, your `.env`, or `process.env`. It is
 * resolved and decrypted here, substituted into the outbound request, and
 * nowhere else — so it cannot reach model context, a tool result, or a trace
 * exporter, which is where credentials actually leak in an agent.
 *
 * **What this is not.** It runs in your process, so it is not the trust boundary
 * `apps/proxy` is: code in this process can read the value or replace this
 * function. It is the rung of the ladder above environment variables and below
 * the proxy. Reach for the proxy when the code holding the placeholder is code
 * you do not trust.
 *
 * Only requests that *carry a placeholder* are gated. A request with no
 * placeholder passes straight through — this is a credential shim, not an egress
 * firewall, and silently blocking unrelated traffic would be a worse lie than
 * not blocking it.
 */
import { SeekritError, SeekritSubstitutionError } from "./errors.js";
import {
  type AllowRule,
  evaluate,
  OPERATOR_FIXED_DESTINATION,
  rulesFromAllow,
  transportOf,
} from "./policy.js";
import { Redactor, redactResponse, unscannableResponse } from "./redact.js";
import { refusalResponse } from "./refusal.js";
import { type ClientSource, createResolver, type ResolveSource } from "./resolver.js";
import { hasPlaceholder, headerHasPlaceholder, type Lookup, substitute, substituteHeader } from "./substitute.js";

/** Per-request narrowing, returned by {@link SeekritFetchOptions.scope}. */
export interface SeekritFetchScope {
  /** `{ groupSlug: envSlug }` overrides — resolve a different slice per request. */
  with?: Record<string, string>;
  /**
   * Narrow the allowlist for this request to these names. Intersected with the
   * static rules, never widening them. This is how per-tool scoping works: the
   * agent's rules say what the *process* may inject, the scope says what *this
   * tool call* may.
   */
  allow?: string[];
}

export interface SeekritFetchOptions {
  /** Shorthand: `{ "api.openai.com": ["OPENAI_API_KEY"] }`, any method or path. */
  allow?: Record<string, string[]>;
  /**
   * Full rules, host by host. This is the wire shape of a signed `ap1.` bundle's
   * `rules`, so a verified bundle's array can be passed straight in.
   */
  rules?: AllowRule[];
  /** `skt_…` service token. Defaults to `$SEEKRIT_TOKEN`. */
  token?: string;
  /** API base URL. Defaults to `$SEEKRIT_API_URL`. */
  apiUrl?: string;
  /**
   * Where resolved values come from.
   *
   * A single client is bound to one set of group overrides at construction, so
   * it can only serve scopes that do not re-scope: pass a **function** when
   * `scope` returns `with` overrides, and it is called with those overrides to
   * produce the right client. Omit this entirely and a client is built from
   * `token` / `$SEEKRIT_TOKEN` per scope.
   */
  client?: ClientSource;
  /** Called once per request to narrow the resolve and the allowlist. */
  scope?: () => SeekritFetchScope | undefined;
  /**
   * How long a resolved set may be reused, per scope (default 60). `0` resolves
   * on every request that carries a placeholder — correct, and one extra round
   * trip per model call. Values live in memory only.
   */
  ttlSeconds?: number;
  /**
   * Also scan the request body (default `true`). String, `URLSearchParams` and
   * byte bodies are scanned; a streamed body never is, because buffering it
   * here would break streaming uploads.
   */
  body?: boolean;
  /**
   * Replace a credential this request injected with `[redacted by seekrit]`
   * wherever the upstream echoes it back, in headers or body.
   *
   * Off by default **here**, because this function runs in your process and its
   * caller can already read the value. Turn it on when the response goes
   * somewhere that cannot: a model's context, a tool result, a trace. It is on
   * by default in `seekritRoute` and `seekritEgress`, whose callers are a
   * browser and a sandbox.
   */
  redactResponses?: boolean;
  /** The fetch to send with. Defaults to the global at construction time. */
  fetch?: typeof globalThis.fetch;
  /**
   * How a refusal reaches the caller (default `"respond"`).
   *
   * `"respond"` answers with the same **403** the proxy answers with, body and
   * all, and never sends the request. That is deliberate: a provider SDK wraps
   * anything its `fetch` throws into its own opaque connection error *and
   * retries it*, so a denied placeholder would surface as "Connection error"
   * after six attempts instead of naming the secret. A 403 is terminal in every
   * provider SDK, and it means swapping this shim for the proxy does not change
   * your error handling.
   *
   * `"throw"` raises {@link SeekritSubstitutionError} instead — right when you
   * call this function yourself rather than handing it to an SDK.
   *
   * A failure to *resolve* (the seekrit API being unreachable) always throws
   * either way: that one is genuinely transient and worth a retry.
   */
  refusal?: "respond" | "throw";
  /** Notified on every refusal, whichever way it surfaces. Names only. */
  onRefuse?: (error: SeekritSubstitutionError) => void;
  /** Notified after a successful substitution. Names only — never values. */
  onInject?: (event: { host: string; method: string; path: string; names: string[] }) => void;
}

type BodyInit_ = RequestInit["body"];

/** A body we can scan without consuming a stream. */
function readableBody(body: BodyInit_): string | undefined {
  if (typeof body === "string") return body;
  if (body instanceof URLSearchParams) return body.toString();
  if (body instanceof Uint8Array) return new TextDecoder().decode(body);
  if (body instanceof ArrayBuffer) return new TextDecoder().decode(new Uint8Array(body));
  return undefined;
}

function reencodeBody(original: BodyInit_, text: string): BodyInit_ {
  if (original instanceof URLSearchParams) return new URLSearchParams(text);
  if (original instanceof Uint8Array || original instanceof ArrayBuffer) {
    return new TextEncoder().encode(text);
  }
  return text;
}

function urlOf(input: RequestInfo | URL): string {
  if (typeof input === "string") return input;
  if (input instanceof URL) return input.href;
  return input.url;
}

function isRequestLike(input: RequestInfo | URL): input is Request {
  return typeof input === "object" && input !== null && "url" in input && "headers" in input;
}

/**
 * Build a fetch that substitutes `{{seekrit:NAME}}` placeholders in the URL,
 * the headers, and (by default) the body of every outbound request.
 */
export function seekritFetch(options: SeekritFetchOptions = {}): typeof globalThis.fetch {
  const staticRules: AllowRule[] = [
    ...(options.rules ?? []),
    ...(options.allow ? rulesFromAllow(options.allow) : []),
  ];
  if (staticRules.length === 0) {
    throw new SeekritError("seekritFetch needs an allowlist: pass { allow } or { rules }");
  }

  // Every caller of seekritFetch picks its own URL, so the port it dials is part
  // of the question — except the instance seekritRoute builds for an upstream
  // the operator configured. See OPERATOR_FIXED_DESTINATION.
  const operatorFixed =
    (options as { [OPERATOR_FIXED_DESTINATION]?: boolean })[OPERATOR_FIXED_DESTINATION] === true;

  const scanBody = options.body ?? true;
  const refusalMode = options.refusal ?? "respond";
  // Captured now, so installing this function as the global fetch cannot make
  // the resolve call recurse back into it.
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

  /** Substitute and send. Throws {@link SeekritSubstitutionError} on a refusal. */
  async function inject(
    input: RequestInfo | URL,
    init: RequestInit | undefined,
    urlString: string,
    headers: Headers,
    bodyText: string | undefined,
  ): Promise<Response> {
    const parsed = new URL(urlString);
    const method = (init?.method ?? (isRequestLike(input) ? input.method : "GET")).toUpperCase();
    const scope = options.scope?.();
    const rules = scope?.allow ? narrow(staticRules, scope.allow) : staticRules;
    const values = await resolver(scope?.with);

    const injected = new Set<string>();
    const lookup = (name: string): Lookup => {
      const verdict = evaluate(rules, {
        host: parsed.hostname,
        ...(operatorFixed ? {} : { transport: transportOf(parsed) }),
        method,
        path: parsed.pathname,
        secret: name,
      });
      if (verdict.decision !== "allow") return { kind: "denied", reason: verdict.decision };
      const value = values[name];
      if (value === undefined) return { kind: "unknown" };
      injected.add(name);
      return { kind: "value", value };
    };

    const rewrittenUrl = substitute(urlString, lookup).text;
    if (rewrittenUrl !== urlString && isRequestLike(input)) {
      throw new SeekritError(
        "a placeholder in the URL of a Request object cannot be substituted; pass the URL as a string",
      );
    }

    const nextHeaders = new Headers();
    headers.forEach((value, name) => {
      nextHeaders.set(name, substituteHeader(name, value, lookup).text);
    });

    const bodyInit = init?.body;
    let nextBody = bodyInit;
    if (bodyText !== undefined) {
      const rewritten = substitute(bodyText, lookup).text;
      if (rewritten !== bodyText) nextBody = reencodeBody(bodyInit, rewritten);
    }

    if (injected.size > 0) {
      options.onInject?.({
        host: parsed.hostname,
        method,
        path: parsed.pathname,
        names: [...injected].sort(),
      });
    }

    const redactor = options.redactResponses
      ? Redactor.create(injected, (name) => values[name])
      : undefined;
    // The response has to be readable to be scanned.
    if (redactor) nextHeaders.set("accept-encoding", "identity");

    let response: Response;
    if (isRequestLike(input)) {
      const requestInit: RequestInit = { ...init, headers: nextHeaders };
      if (nextBody !== bodyInit) requestInit.body = nextBody;
      response = await send(new Request(input, requestInit));
    } else {
      response = await send(rewrittenUrl, { ...init, headers: nextHeaders, body: nextBody });
    }
    return redactor ? (redactResponse(response, redactor) ?? unscannableResponse()) : response;
  }

  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const urlString = urlOf(input);
    const headers = new Headers(init?.headers ?? (isRequestLike(input) ? input.headers : undefined));
    const bodyText = scanBody ? readableBody(init?.body) : undefined;

    let touched = hasPlaceholder(urlString);
    if (!touched) {
      headers.forEach((value, name) => {
        if (!touched && headerHasPlaceholder(name, value)) touched = true;
      });
    }
    if (!touched && bodyText !== undefined) touched = hasPlaceholder(bodyText);
    // No placeholder: not our request. Pass it through exactly as given — this
    // is a credential shim, not an egress firewall.
    if (!touched) return send(input, init);

    try {
      return await inject(input, init, urlString, headers, bodyText);
    } catch (error) {
      if (error instanceof SeekritSubstitutionError) {
        options.onRefuse?.(error);
        if (refusalMode === "respond") return refusalResponse(error);
      }
      throw error;
    }
  };
}

/**
 * Intersect every rule's `allow` with `names` — narrowing only. A name the
 * static rules never permitted cannot be introduced by a scope.
 */
function narrow(rules: AllowRule[], names: string[]): AllowRule[] {
  const wanted = new Set(names);
  return rules.map((rule) => ({
    ...rule,
    allow: (rule.allow ?? []).filter((name) => wanted.has(name)),
  }));
}

// Re-exported for callers building their own injection path (a custom transport,
// a test double, or an allowlist derived from a verified policy bundle).
export {
  hasPlaceholder,
  headerHasPlaceholder,
  placeholder,
  substitute,
  substituteHeader,
  type Lookup,
  type SubstitutionOutcome,
} from "./substitute.js";
export type { ClientSource, ResolveSource } from "./resolver.js";
// A verified bundle's `rules` are the wire shape above, so the verifier lives
// alongside the thing that consumes it.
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
  type PolicySigner,
  type PolicySignerJwk,
} from "./policy-bundle.js";
export {
  DEFAULT_HTTPS_PORT,
  evaluate,
  matchPath,
  rulePorts,
  rulesFromAllow,
  transportOf,
  type AllowRule,
  type PolicyDecision,
  type PolicyQuery,
  type PolicyTransport,
  type PolicyVerdict,
} from "./policy.js";
export { SeekritSubstitutionError, type SubstitutionErrorCode } from "./errors.js";
