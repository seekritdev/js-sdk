// The response scanner, against the same vectors the proxy's is pinned to
// (crates/seekrit-proxy-core/testdata/redaction-vectors.json, copied here by
// sdks/sync-vectors.mjs). Each push's output is compared, not only the total:
// what is held back between chunks is what decides whether a stream still flows.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { Redactor } from "../dist/redact.js";

const { cases } = JSON.parse(
  readFileSync(new URL("../testdata/redaction-vectors.json", import.meta.url), "utf8"),
);
const encode = (text) => new TextEncoder().encode(text);
const decode = (bytes) => new TextDecoder().decode(bytes);

function redactorFor(c) {
  const { scan = "injected", placeholder, min_length, percent, json } = c.config ?? {};
  const names = scan === "all" ? Object.keys(c.secrets) : c.injected;
  return Redactor.create(names, (name) => c.secrets[name], {
    placeholder,
    minLength: min_length,
    percent,
    json,
  });
}

assert.ok(cases.length >= 18, "the fixture should not have shrunk");
for (const c of cases) {
  const redactor = redactorFor(c);
  if (c.active === false) {
    assert.equal(redactor, undefined, c.name);
    continue;
  }
  assert.ok(redactor, c.name);

  if (c.header !== undefined) {
    const got = redactor.header(c.header);
    const want = c.header_result === "dropped" ? undefined : c.expected;
    assert.equal(got, want, c.name);
    continue;
  }

  const scanner = redactor.scanner();
  const emitted = c.chunks.map((chunk) => decode(scanner.push(encode(chunk))));
  emitted.push(decode(scanner.finish()));
  assert.deepEqual(emitted, c.emitted, c.name);
  assert.equal(scanner.hits, c.hits, `${c.name}: hits`);
  assert.deepEqual([...redactor.names].sort(), c.names, `${c.name}: names`);
}
console.log(`all ${cases.length} redaction vectors passed`);
