/**
 * Scrubbing an injected credential back out of the upstream's *response* — the
 * TypeScript twin of `crates/seekrit-proxy-core/src/redact.rs`.
 *
 * Substitution keeps the credential from whoever wrote the placeholder. The
 * upstream can hand it straight back: Stripe's error body is `Invalid API Key
 * provided: sk_live_…`, and an OAuth handler echoes a token into `Location:`.
 * So wherever a response crosses to a party that must not hold the value — a
 * sandbox, a browser — it is scanned for what this request injected.
 *
 * Only injected values are looked for, in the forms they come back in: exact,
 * percent-encoded (either hex case), and JSON-string-escaped. A value the
 * upstream transformed some other way (base64, a hash, a masked prefix) is not
 * caught, so this is a second layer and not a guarantee.
 *
 * Pinned by the shared vectors (`testdata/redaction-vectors.json`), which the
 * Rust scanner asserts against the same file. Change them together.
 */

/** Fixed text, not a mask: a reader can tell a redaction from an empty field. */
const DEFAULT_PLACEHOLDER = "[redacted by seekrit]";

/**
 * Values shorter than this many bytes are never scanned for. A secret whose
 * value is `8080` would otherwise rewrite every port number in every response.
 */
const DEFAULT_MIN_LENGTH = 8;

export interface RedactionConfig {
  placeholder?: string;
  minLength?: number;
  /** Also match the percent-encoded forms (default `true`). */
  percent?: boolean;
  /** Also match the JSON-string-escaped form (default `true`). */
  json?: boolean;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** One response's needles. Built per request and dropped with the response. */
export class Redactor {
  /** Names whose values are being looked for. Safe to log. */
  readonly names: readonly string[];
  readonly #needles: readonly Uint8Array[];
  readonly #placeholder: Uint8Array;
  /** 1 at index `b` when some needle starts with byte `b`: one lookup per ordinary byte. */
  readonly #first = new Uint8Array(256);

  private constructor(names: string[], needles: Uint8Array[], placeholder: string) {
    this.names = names;
    this.#needles = needles;
    this.#placeholder = encoder.encode(placeholder);
    for (const needle of needles) this.#first[needle[0] as number] = 1;
  }

  /** `undefined` when there is nothing to scan for, and the response may pass untouched. */
  static create(
    names: Iterable<string>,
    lookup: (name: string) => string | undefined,
    config: RedactionConfig = {},
  ): Redactor | undefined {
    const minLength = config.minLength ?? DEFAULT_MIN_LENGTH;
    const seen = new Set<string>();
    const matched: string[] = [];
    for (const name of names) {
      const value = lookup(name);
      if (value === undefined || encoder.encode(value).length < minLength) continue;
      const before = seen.size;
      for (const form of forms(value, config)) seen.add(form);
      if (seen.size > before) matched.push(name);
    }
    if (seen.size === 0) return undefined;
    return new Redactor(
      matched,
      [...seen].map((form) => encoder.encode(form)),
      config.placeholder ?? DEFAULT_PLACEHOLDER,
    );
  }

  scanner(): Scanner {
    return new Scanner((buf, final) => this.#scan(buf, final));
  }

  /**
   * Scrub one header value. Returns `value` itself when nothing matched, and
   * `undefined` when the result is not a legal header value (only reachable
   * through a custom placeholder): drop the header rather than forward the echo.
   */
  header(value: string): string | undefined {
    const { parts, hits } = this.#scan(encoder.encode(value), true);
    if (hits === 0) return value;
    const bytes = concat(parts);
    return bytes.every((b) => (b >= 32 && b !== 127) || b === 9) ? decoder.decode(bytes) : undefined;
  }

  /**
   * Replace every needle in `buf`. Unless `final`, stops where a needle could
   * still start and run past the end, and reports that offset as `rest`.
   */
  #scan(buf: Uint8Array, final: boolean): Scan {
    const parts: Uint8Array[] = [];
    let hits = 0;
    let from = 0;
    let at = 0;
    while (at < buf.length) {
      if (this.#first[buf[at] as number] === 0) {
        at++;
        continue;
      }
      // Longest wins, so a value that is a prefix of another cannot mask it and
      // leave the tail in the clear.
      let length = 0;
      let partial = false;
      for (const needle of this.#needles) {
        const room = buf.length - at;
        if (!startsWith(buf, at, needle, Math.min(needle.length, room))) continue;
        if (needle.length <= room) length = Math.max(length, needle.length);
        else partial = true;
      }
      if (length > 0) {
        parts.push(buf.subarray(from, at), this.#placeholder);
        hits++;
        at += length;
        from = at;
      } else if (partial && !final) {
        break;
      } else {
        at++;
      }
    }
    parts.push(buf.subarray(from, at));
    return { parts, hits, rest: at };
  }
}

interface Scan {
  parts: Uint8Array[];
  hits: number;
  /** Offset of the bytes held back; `buf.length` when none are. */
  rest: number;
}

/**
 * Incremental scanner over one body. Holds back only bytes that could still be
 * the start of a value — for ordinary text, none — so a token stream flows
 * through with no added latency.
 */
export class Scanner {
  /** How many values have been replaced so far. */
  hits = 0;
  #carry: Uint8Array = new Uint8Array();
  readonly #scan: (buf: Uint8Array, final: boolean) => Scan;

  constructor(scan: (buf: Uint8Array, final: boolean) => Scan) {
    this.#scan = scan;
  }

  /** Consume one chunk, returning the bytes that may be forwarded now. */
  push(chunk: Uint8Array): Uint8Array {
    return this.#run(this.#carry.length === 0 ? chunk : concat([this.#carry, chunk]), false);
  }

  /** Release whatever is still held. Call once, when the body ends. */
  finish(): Uint8Array {
    return this.#run(this.#carry, true);
  }

  #run(buf: Uint8Array, final: boolean): Uint8Array {
    const { parts, hits, rest } = this.#scan(buf, final);
    this.hits += hits;
    // A copy: the chunk belongs to whoever handed it over.
    this.#carry = buf.slice(rest);
    return concat(parts);
  }
}

/**
 * The content-codings every runtime this runs on decodes before we see a body.
 * Anything else would be scanned as compressed bytes, which is not a scan.
 */
const DECODED_CODINGS = new Set(["", "identity", "gzip", "x-gzip", "br"]);

/** Statuses a `Response` may not be built with a body for. */
const BODYLESS = new Set([204, 205, 304]);

/**
 * `response` with every value `redactor` knows replaced, in headers and body.
 * Streaming is preserved.
 *
 * `undefined` means the body is in a content-coding that cannot be scanned. The
 * caller must refuse it: forwarding it unscanned is the leak this exists to stop.
 *
 * A `101` is returned as it is. An upgraded connection is not a response body,
 * and its frames are not scanned — by this or by `apps/proxy`.
 */
export function redactResponse(response: Response, redactor: Redactor): Response | undefined {
  if (response.status === 101) return response;

  const coding = (response.headers.get("content-encoding") ?? "").trim().toLowerCase();
  if (response.body !== null && !DECODED_CODINGS.has(coding)) {
    void response.body.cancel().catch(() => {});
    return undefined;
  }

  const headers = new Headers();
  const append = (name: string, value: string) => {
    const scrubbed = redactor.header(value);
    if (scrubbed !== undefined) headers.append(name, scrubbed);
  };
  response.headers.forEach((value, name) => {
    // Both describe the bytes as the upstream sent them: compressed, and before
    // anything was replaced. Cookies are handled below, one at a time.
    if (name === "content-length" || name === "content-encoding" || name === "set-cookie") return;
    append(name, value);
  });
  for (const cookie of response.headers.getSetCookie()) append("set-cookie", cookie);

  const init = { status: response.status, statusText: response.statusText, headers };
  if (response.body === null || BODYLESS.has(response.status)) return new Response(null, init);

  const scanner = redactor.scanner();
  const emit = (bytes: Uint8Array, controller: TransformStreamDefaultController<Uint8Array>) => {
    if (bytes.length > 0) controller.enqueue(bytes);
  };
  const body = response.body.pipeThrough(
    new TransformStream<Uint8Array, Uint8Array>({
      transform: (chunk, controller) => emit(scanner.push(chunk), controller),
      flush: (controller) => emit(scanner.finish(), controller),
    }) as ReadableWritablePair<Uint8Array<ArrayBuffer>, Uint8Array<ArrayBuffer>>,
  );
  return new Response(body, init);
}

/** What a caller answers when {@link redactResponse} returns `undefined`. */
export const UNSCANNABLE_MESSAGE =
  "the upstream used a content-encoding that cannot be scanned for echoed credentials";

export function unscannableResponse(): Response {
  return new Response(UNSCANNABLE_MESSAGE, {
    status: 502,
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "x-seekrit-refusal": "unsupported_encoding",
    },
  });
}

/** Every form of `value` worth searching for. */
function forms(value: string, config: RedactionConfig): string[] {
  const out = [value];
  if (config.percent ?? true) out.push(percentEncode(value, true), percentEncode(value, false));
  if (config.json ?? true) out.push(JSON.stringify(value).slice(1, -1));
  return out;
}

/** Percent-encode everything outside the RFC 3986 unreserved set. */
function percentEncode(value: string, upper: boolean): string {
  let out = "";
  for (const byte of encoder.encode(value)) {
    const char = String.fromCharCode(byte);
    if (/[A-Za-z0-9\-_.~]/.test(char)) {
      out += char;
    } else {
      const hex = byte.toString(16).padStart(2, "0");
      out += `%${upper ? hex.toUpperCase() : hex}`;
    }
  }
  return out;
}

/** Whether the first `length` bytes of `needle` are at `at` in `buf`. */
function startsWith(buf: Uint8Array, at: number, needle: Uint8Array, length: number): boolean {
  for (let i = 0; i < length; i++) if (buf[at + i] !== needle[i]) return false;
  return true;
}

function concat(parts: Uint8Array[]): Uint8Array {
  if (parts.length === 1) return parts[0] as Uint8Array;
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}
