#!/usr/bin/env node
/*
 * verify-archive.mjs - checks a secuveri archive or video export offline.
 *
 *   node verify-archive.mjs archive.zip [--jwks file-or-url] [--json]
 *
 * Checks the ZIP, the manifest signature, the hash of every file, and the
 * signed result and FINMA record. Also checks a signed AML screening export
 * (the JSON file from the dashboard's AML search). Exits 0 if everything
 * checks out, 1 if something doesn't, 2 on bad arguments. Format:
 * docs/archive-format.md.
 *
 * Required Notice: Copyright secuveri GmbH (https://secuveri.com)
 * PolyForm Shield 1.0.0, see LICENSE.
 */
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { inflateRawSync } from "node:zlib";

export const VERSION = "1.0.0";

// secuveri's public signing keys
export const PUBLISHED_JWKS_URL = "https://api-verify.secuveri.com/.well-known/jwks.json";

const MANIFEST_TYP = "secuveri-webhook+jws";
const RESULT_TYP = "secuveri-result+jwt";
const SCREENING_FORMAT = "secuveri-aml-screening-export";
const SCREENING_TYP = "secuveri-aml-screening+jwt";
// not listed in the manifest (they sign it)
const MANIFEST_FILES = new Set(["manifest.json", "manifest.jws"]);

const sha256Hex = (bytes) => createHash("sha256").update(bytes).digest("hex");
const b64url = (bytes) => Buffer.from(bytes).toString("base64url");
const fromB64url = (text) => Buffer.from(text, "base64url");
const utf8 = (bytes) => Buffer.from(bytes).toString("utf8");
const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;
const isoFromSeconds = (seconds) =>
  typeof seconds === "number" && Number.isFinite(seconds) ? new Date(seconds * 1000).toISOString() : null;

// sorted-key JSON so two objects can be compared
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

// Reads the ZIP via its central directory. Only throws if it isn't a ZIP.
export function readZip(input) {
  const buf = Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  // EOCD record is 22 bytes + up to 64k of comment
  let eocd = -1;
  for (let at = buf.length - 22; at >= Math.max(0, buf.length - 22 - 65535); at--) {
    if (buf.readUInt32LE(at) === 0x06054b50) {
      eocd = at;
      break;
    }
  }
  if (eocd < 0) throw new Error("not a ZIP file (no end of central directory record)");
  const count = buf.readUInt16LE(eocd + 10);
  const centralSize = buf.readUInt32LE(eocd + 12);
  const centralOffset = buf.readUInt32LE(eocd + 16);
  if (count === 0xffff || centralOffset === 0xffffffff) throw new Error("ZIP64 archives are not supported");
  if (centralOffset + centralSize > eocd) throw new Error("the central directory lies outside the file");

  const entries = new Map();
  const problems = [];
  let at = centralOffset;
  for (let i = 0; i < count; i++) {
    if (at + 46 > buf.length || buf.readUInt32LE(at) !== 0x02014b50) {
      problems.push(`central directory entry ${i + 1} is damaged`);
      break;
    }
    const flags = buf.readUInt16LE(at + 8);
    const method = buf.readUInt16LE(at + 10);
    const crc = buf.readUInt32LE(at + 16);
    const compressedSize = buf.readUInt32LE(at + 20);
    const size = buf.readUInt32LE(at + 24);
    const nameLength = buf.readUInt16LE(at + 28);
    const extraLength = buf.readUInt16LE(at + 30);
    const commentLength = buf.readUInt16LE(at + 32);
    const localOffset = buf.readUInt32LE(at + 42);
    const name = buf.subarray(at + 46, at + 46 + nameLength).toString("utf8");
    at += 46 + nameLength + extraLength + commentLength;

    if (entries.has(name)) {
      problems.push(`${name}: appears more than once in the ZIP`);
      continue;
    }
    if (flags & 0x1) {
      problems.push(`${name}: encrypted entries are not supported`);
      continue;
    }
    if (localOffset + 30 > buf.length || buf.readUInt32LE(localOffset) !== 0x04034b50) {
      problems.push(`${name}: local header is damaged`);
      continue;
    }
    const dataStart = localOffset + 30 + buf.readUInt16LE(localOffset + 26) + buf.readUInt16LE(localOffset + 28);
    if (dataStart + compressedSize > buf.length) {
      problems.push(`${name}: data runs past the end of the file`);
      continue;
    }
    const raw = buf.subarray(dataStart, dataStart + compressedSize);
    let data;
    try {
      if (method === 0) data = raw;
      else if (method === 8) data = inflateRawSync(raw);
      else {
        problems.push(`${name}: compression method ${method} is not supported`);
        continue;
      }
    } catch {
      problems.push(`${name}: deflate data is damaged`);
      continue;
    }
    if (data.length !== size) problems.push(`${name}: size ${data.length} does not match the ZIP header (${size})`);
    else if (crc32(data) !== crc) problems.push(`${name}: CRC-32 does not match the ZIP header`);
    entries.set(name, new Uint8Array(data));
  }
  return { entries, problems, count };
}

// RFC 7638 thumbprint, used as the kid
export function jwkThumbprint(jwk) {
  return b64url(
    createHash("sha256")
      .update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))
      .digest()
  );
}

export function parseJwks(value) {
  const problems = [];
  const keys = [];
  if (!value || typeof value !== "object" || !Array.isArray(value.keys)) {
    return { keys, problems: ["not a JWKS document (no keys array)"] };
  }
  for (const jwk of value.keys) {
    if (!jwk || jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
      problems.push(`key ${jwk?.kid ?? "(no kid)"} is not a P-256 public key; ignored`);
      continue;
    }
    if (typeof jwk.kid !== "string" || !jwk.kid) {
      problems.push("a key without kid was ignored");
      continue;
    }
    if (jwk.kid !== jwkThumbprint(jwk)) problems.push(`key ${jwk.kid}: kid is not the RFC 7638 thumbprint of the key`);
    keys.push(jwk);
  }
  return { keys, problems };
}

// Compact ES256 JWS. For a detached one, pass the signed bytes as `detached`.
export function verifyJws(jws, keys, detached) {
  const parts = String(jws).trim().split(".");
  if (parts.length !== 3) return { ok: false, error: "not a compact JWS (expected three parts)" };
  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  let header;
  try {
    header = JSON.parse(utf8(fromB64url(encodedHeader)));
  } catch {
    return { ok: false, error: "the JWS header is not JSON" };
  }
  if (detached === undefined && encodedPayload === "") return { ok: false, header, error: "the JWS has no payload" };
  if (detached !== undefined && encodedPayload !== "") {
    return { ok: false, header, error: "expected a detached JWS (empty payload part)" };
  }
  if (header.alg !== "ES256") return { ok: false, header, error: `algorithm ${header.alg} is not ES256` };
  const jwk = keys.find((key) => key.kid === header.kid);
  if (!jwk) return { ok: false, header, error: `no key with kid ${header.kid} in the key set` };
  const signed = `${encodedHeader}.${detached === undefined ? encodedPayload : b64url(detached)}`;
  let valid = false;
  try {
    const key = createPublicKey({ key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y }, format: "jwk" });
    valid = verifySignature(
      "sha256",
      Buffer.from(signed),
      { key, dsaEncoding: "ieee-p1363" },
      fromB64url(encodedSignature)
    );
  } catch (error) {
    return { ok: false, header, error: `the signature could not be checked (${error.message})` };
  }
  if (!valid) return { ok: false, header, error: "the signature does not match" };
  if (detached !== undefined) return { ok: true, header };
  try {
    return { ok: true, header, payload: JSON.parse(utf8(fromB64url(encodedPayload))) };
  } catch {
    return { ok: false, header, error: "the signature is valid but the payload is not JSON" };
  }
}

// `trusted` is a JWKS you supply; without one the archive's own jwks.json is used.
// Each check ends up as pass, fail, warn or skip.
export function verifyArchive(zipBytes, { trusted = null, trustedSource = null } = {}) {
  const checks = [];
  const add = (id, status, summary, details = []) => checks.push({ id, status, summary, details });
  const report = (extra) => ({ ok: !checks.some((check) => check.status === "fail"), checks, ...extra });

  // zip
  let zip;
  try {
    zip = readZip(zipBytes);
  } catch (error) {
    add("zip", "fail", `The file cannot be read as a ZIP: ${error.message}`);
    return report({ kind: null, manifest: null, keySource: null });
  }
  if (zip.problems.length)
    add(
      "zip",
      "fail",
      `${plural(zip.problems.length, "damaged or ambiguous ZIP entry").replace(/entrys$/, "entries")}`,
      zip.problems
    );
  else add("zip", "pass", `${zip.entries.size} entries read; sizes and CRC-32 correct`);
  const entries = zip.entries;

  // manifest
  const manifestBytes = entries.get("manifest.json");
  let manifest = null;
  if (!manifestBytes) add("manifest", "fail", "manifest.json is not in the archive");
  else {
    try {
      manifest = JSON.parse(utf8(manifestBytes));
    } catch {
      add("manifest", "fail", "manifest.json is not valid JSON");
    }
  }
  if (manifest) {
    const problems = [];
    if (manifest.version !== 1 && manifest.version !== 2) problems.push(`unknown manifest version ${manifest.version}`);
    if (!Array.isArray(manifest.files)) problems.push("files is not a list");
    if (!Array.isArray(manifest.missing)) problems.push("missing is not a list");
    if (problems.length) add("manifest", "fail", "manifest.json is not a secuveri manifest", problems);
    else
      add("manifest", "pass", `manifest version ${manifest.version}, ${plural(manifest.files.length, "file")} listed`);
  }
  const names = [...entries.keys()];
  const kind = names.some((name) => name === "audio.webm" || name.startsWith("photos/"))
    ? "video identification export"
    : "verification archive";

  // keys
  let keys = [];
  let keySource = null;
  if (trusted) {
    const parsed = parseJwks(trusted);
    keys = parsed.keys;
    keySource = trustedSource ?? "--jwks";
    const details = [...parsed.problems];
    const inside = entries.get("jwks.json");
    if (inside) {
      try {
        const zipKeys = parseJwks(JSON.parse(utf8(inside))).keys;
        for (const key of zipKeys) {
          const match = keys.find((candidate) => candidate.kid === key.kid);
          if (!match) details.push(`jwks.json in the archive has key ${key.kid}, which is not in the trusted key set`);
          else if (match.x !== key.x || match.y !== key.y) {
            details.push(`jwks.json in the archive has a different key under kid ${key.kid}`);
          }
        }
      } catch {
        details.push("jwks.json in the archive is not valid JSON");
      }
    }
    if (!keys.length) add("keys", "fail", `No usable P-256 keys in ${keySource}`, details);
    else
      add("keys", details.length ? "warn" : "pass", `${plural(keys.length, "trusted key")} from ${keySource}`, details);
  } else if (entries.has("jwks.json")) {
    keySource = "jwks.json inside the archive";
    let parsed = { keys: [], problems: ["jwks.json is not valid JSON"] };
    try {
      parsed = parseJwks(JSON.parse(utf8(entries.get("jwks.json"))));
    } catch {}
    keys = parsed.keys;
    if (!keys.length) add("keys", "fail", "No usable P-256 keys in jwks.json; pass --jwks", parsed.problems);
    else {
      add(
        "keys",
        "warn",
        `${plural(keys.length, "key")} from jwks.json inside the archive: this proves the archive is intact, not that secuveri made it`,
        [
          "Anyone who can change the archive can also replace jwks.json and sign again with their own key.",
          `To prove origin, run again with --jwks ${PUBLISHED_JWKS_URL} or with a copy of the keys you kept yourself.`,
          ...parsed.problems,
        ]
      );
    }
  } else {
    add("keys", "fail", "No keys: the archive has no jwks.json; pass --jwks <file-or-url>", [
      `secuveri publishes its keys at ${PUBLISHED_JWKS_URL}`,
    ]);
  }

  // manifest signature
  const manifestJws = entries.get("manifest.jws");
  let signedAt = null;
  if (!manifestJws) {
    add("manifest-signature", "fail", "manifest.jws is not in the archive: the archive is unsigned and proves nothing");
  } else if (!manifestBytes) {
    add("manifest-signature", "fail", "manifest.jws has no manifest.json to check");
  } else if (!keys.length) {
    add("manifest-signature", "fail", "manifest.jws cannot be checked without keys");
  } else {
    const result = verifyJws(utf8(manifestJws), keys, manifestBytes);
    const header = result.header ?? {};
    signedAt = isoFromSeconds(header.iat);
    const details = [
      `kid ${header.kid ?? "-"}`,
      `typ ${header.typ ?? "-"}`,
      `iat ${header.iat ?? "-"} (${signedAt ?? "-"})`,
    ];
    if (!result.ok) add("manifest-signature", "fail", `manifest.jws: ${result.error}`, details);
    else {
      const warnings = [];
      if (header.typ !== MANIFEST_TYP) warnings.push(`typ is ${header.typ}, expected ${MANIFEST_TYP}`);
      const generated = Date.parse(manifest?.generated_at ?? "");
      if (typeof header.iat === "number" && Number.isFinite(generated)) {
        if (Math.abs(generated / 1000 - header.iat) > 300) {
          warnings.push(`signed at ${signedAt}, but the manifest says generated_at ${manifest.generated_at}`);
        }
      }
      add(
        "manifest-signature",
        warnings.length ? "warn" : "pass",
        `manifest.jws: valid ES256 signature by key ${header.kid}, signed ${signedAt ?? "(no iat)"}`,
        [...details, ...warnings]
      );
    }
  }

  // files
  if (manifest && Array.isArray(manifest.files)) {
    const problems = [];
    const listed = new Set();
    for (const file of manifest.files) {
      const name = file?.name;
      if (typeof name !== "string") {
        problems.push("a manifest entry has no name");
        continue;
      }
      if (listed.has(name)) problems.push(`${name}: listed twice in the manifest`);
      listed.add(name);
      const data = entries.get(name);
      if (!data) {
        problems.push(`${name}: listed in the manifest but not in the ZIP`);
        continue;
      }
      if (data.length !== file.bytes) problems.push(`${name}: ${data.length} bytes, the manifest says ${file.bytes}`);
      const digest = sha256Hex(data);
      if (digest !== file.sha256) problems.push(`${name}: SHA-256 ${digest}, the manifest says ${file.sha256}`);
    }
    for (const name of names) {
      if (!listed.has(name) && !MANIFEST_FILES.has(name)) problems.push(`${name}: in the ZIP but not in the manifest`);
    }
    if (problems.length) add("files", "fail", `${plural(problems.length, "file problem")}`, problems);
    else
      add(
        "files",
        "pass",
        `${plural(listed.size, "file")} match the manifest (byte length and SHA-256); no extra files`
      );

    const missing = Array.isArray(manifest.missing) ? manifest.missing : [];
    if (missing.length) {
      add(
        "missing",
        "warn",
        `${plural(missing.length, "file")} could not be read when the archive was made and ${missing.length === 1 ? "is" : "are"} listed as missing`,
        missing.map(String)
      );
    } else add("missing", "pass", "no files listed as missing");
  }

  // result.jws
  const resultBytes = entries.get("result.jws");
  if (!resultBytes) {
    add(
      "result",
      "skip",
      manifest?.version === 2 && kind === "verification archive"
        ? "no result.jws (the verification had not finished, or result signing was off at export)"
        : "no result.jws in this kind of archive"
    );
  } else if (!keys.length) add("result", "fail", "result.jws cannot be checked without keys");
  else {
    const result = verifyJws(utf8(resultBytes), keys);
    const header = result.header ?? {};
    const payload = result.payload ?? {};
    const details = [
      `kid ${header.kid ?? "-"}`,
      `typ ${header.typ ?? "-"}`,
      `iss ${payload.iss ?? "-"}`,
      `aud ${payload.aud ?? "-"}`,
      `sub ${payload.sub ?? "-"}`,
      `iat ${payload.iat ?? "-"} (${isoFromSeconds(payload.iat) ?? "-"})`,
      `status ${payload.verification?.status ?? "-"}, verdict ${payload.verification?.verdict ?? "-"}`,
    ];
    if (!result.ok) add("result", "fail", `result.jws: ${result.error}`, details);
    else {
      const problems = [];
      if (manifest?.verification_id && payload.sub !== manifest.verification_id) {
        problems.push(`sub ${payload.sub} is not the manifest's verification ${manifest.verification_id}`);
      }
      if (manifest?.organization_id && payload.aud !== manifest.organization_id) {
        problems.push(`aud ${payload.aud} is not the manifest's organization ${manifest.organization_id}`);
      }
      if (header.typ !== RESULT_TYP) problems.push(`typ is ${header.typ}, expected ${RESULT_TYP}`);
      add(
        "result",
        problems.length ? "fail" : "pass",
        problems.length
          ? "result.jws is validly signed but belongs elsewhere"
          : `result.jws: valid signature by key ${header.kid}`,
        [...problems, ...details]
      );
    }
  }

  // finma-record.json
  const finmaBytes = entries.get("finma-record.json");
  if (!finmaBytes) {
    add(
      "finma-record",
      "skip",
      "no finma-record.json (the workflow did not use the FINMA online identification profile)"
    );
  } else {
    let finma = null;
    try {
      finma = JSON.parse(utf8(finmaBytes));
    } catch {}
    if (!finma || typeof finma !== "object" || !("record" in finma)) {
      add("finma-record", "fail", "finma-record.json is not { record, signature }");
    } else if (!finma.signature) {
      add("finma-record", "warn", "finma-record.json has no signature (result signing was off at export)");
    } else if (!keys.length) add("finma-record", "fail", "finma-record.json cannot be checked without keys");
    else {
      const result = verifyJws(finma.signature, keys);
      const header = result.header ?? {};
      const payload = result.payload ?? {};
      const details = [
        `kid ${header.kid ?? "-"}`,
        `iss ${payload.iss ?? "-"}`,
        `aud ${payload.aud ?? "-"}`,
        `signed record generated_at ${payload.record?.generated_at ?? "-"} (this signature carries no iat)`,
      ];
      if (!result.ok) add("finma-record", "fail", `finma-record.json signature: ${result.error}`, details);
      else {
        const problems = [];
        if (canonical(payload.record) !== canonical(finma.record)) {
          problems.push("the signed record differs from the record in finma-record.json");
        }
        if (manifest?.organization_id && payload.aud !== manifest.organization_id) {
          problems.push(`aud ${payload.aud} is not the manifest's organization ${manifest.organization_id}`);
        }
        add(
          "finma-record",
          problems.length ? "fail" : "pass",
          problems.length
            ? "finma-record.json does not match its signature"
            : `finma-record.json: valid signature by key ${header.kid}`,
          [...problems, ...details]
        );
      }
    }
  }

  // model-versions.json (hash already checked via the manifest)
  const models = entries.get("model-versions.json");
  if (models) {
    try {
      const parsed = JSON.parse(utf8(models));
      add(
        "model-versions",
        "pass",
        `${plural(Object.keys(parsed).length, "model checkpoint")} named`,
        Object.keys(parsed)
      );
    } catch {
      add("model-versions", "fail", "model-versions.json is not valid JSON");
    }
  }

  return report({ kind, manifest, keySource, signedAt });
}

// A signed AML screening export: one JSON file { format, content_sha256, screening, signature, jwks }.
// The JWS must sign exactly the screening beside it, for its organization.
export function isScreeningExport(bytes) {
  if (bytes[0] === 0x50 && bytes[1] === 0x4b) return false;
  try {
    return JSON.parse(utf8(bytes))?.format === SCREENING_FORMAT;
  } catch {
    return false;
  }
}

export function verifyScreeningExport(bytes, { trusted = null, trustedSource = null } = {}) {
  const checks = [];
  const add = (id, status, summary, details = []) => checks.push({ id, status, summary, details });
  let file = null;
  try {
    file = JSON.parse(utf8(bytes));
  } catch {}
  const screening = file?.screening ?? null;
  const done = (extra = {}) => ({
    ok: !checks.some((check) => check.status === "fail"),
    checks,
    kind: "AML screening export",
    manifest: null,
    screening: screening
      ? {
          id: screening.screening_id ?? null,
          organization_id: screening.organization?.id ?? null,
          state: screening.state ?? null,
          screened_at: screening.screened_at ?? null,
          exported_at: file.exported_at ?? null,
          content_sha256: file.content_sha256 ?? null,
        }
      : null,
    ...extra,
  });
  if (!file || file.format !== SCREENING_FORMAT || file.version !== 1 || !screening || typeof screening !== "object") {
    add("format", "fail", "not a version 1 secuveri AML screening export");
    return done({ keySource: null });
  }
  add("format", "pass", `AML screening export version 1, screening ${screening.screening_id ?? "-"}`);

  const hash = sha256Hex(Buffer.from(canonical(screening)));
  if (file.content_sha256 !== hash)
    add("content-hash", "fail", "content_sha256 does not match the screening", [`computed ${hash}`]);
  else add("content-hash", "pass", `content SHA-256 ${hash} (printed in the PDF report's footer)`);

  let keys = [];
  let keySource = null;
  if (trusted) {
    const parsed = parseJwks(trusted);
    keys = parsed.keys;
    keySource = trustedSource ?? "--jwks";
    const details = [...parsed.problems];
    for (const key of file.jwks ? parseJwks(file.jwks).keys : []) {
      const match = keys.find((candidate) => candidate.kid === key.kid);
      if (!match) details.push(`the export's jwks has key ${key.kid}, which is not in the trusted key set`);
      else if (match.x !== key.x || match.y !== key.y)
        details.push(`the export's jwks has a different key under kid ${key.kid}`);
    }
    if (!keys.length) add("keys", "fail", `No usable P-256 keys in ${keySource}`, details);
    else
      add("keys", details.length ? "warn" : "pass", `${plural(keys.length, "trusted key")} from ${keySource}`, details);
  } else if (file.jwks) {
    keySource = "jwks inside the export";
    const parsed = parseJwks(file.jwks);
    keys = parsed.keys;
    if (!keys.length) add("keys", "fail", "No usable P-256 keys in the export's jwks; pass --jwks", parsed.problems);
    else
      add(
        "keys",
        "warn",
        `${plural(keys.length, "key")} from the export itself: this proves the file is intact, not that secuveri made it`,
        ["Anyone who can change the file can also replace its jwks and sign again with their own key."]
      );
  } else add("keys", "fail", "The export has no keys; pass --jwks");

  if (!file.signature) add("signature", "fail", "the export is not signed (result signing was off at export)");
  else if (!keys.length) add("signature", "fail", "the signature cannot be checked without keys");
  else {
    const result = verifyJws(file.signature, keys);
    const header = result.header ?? {};
    const payload = result.payload ?? {};
    const details = [
      `kid ${header.kid ?? "-"}`,
      `iss ${payload.iss ?? "-"}`,
      `aud ${payload.aud ?? "-"}`,
      `iat ${isoFromSeconds(payload.iat) ?? "-"}`,
    ];
    if (!result.ok) add("signature", "fail", `signature: ${result.error}`, details);
    else {
      const problems = [];
      if (header.typ !== SCREENING_TYP) problems.push(`typ ${header.typ} is not ${SCREENING_TYP}`);
      if (canonical(payload.screening) !== canonical(screening))
        problems.push("the signed screening differs from the screening in the file");
      if (payload.content_sha256 !== hash) problems.push("the signed content_sha256 does not match the screening");
      if (payload.aud !== screening.organization?.id)
        problems.push(`aud ${payload.aud} is not the screening's organization`);
      if (payload.sub !== screening.screening_id) problems.push(`sub ${payload.sub} is not the screening's id`);
      add(
        "signature",
        problems.length ? "fail" : "pass",
        problems.length ? "the export does not match its signature" : `valid signature by key ${header.kid}`,
        [...problems, ...details]
      );
    }
  }
  return done({ keySource });
}

const USAGE = `secuveri archive verifier ${VERSION}

Usage: verify-archive <archive.zip | aml-screening.json> [--jwks <file-or-url>] [--json]

  --jwks <file-or-url>  The keys you trust (a JWKS file you kept, or
                        ${PUBLISHED_JWKS_URL}).
                        Without it the jwks.json inside the archive is used,
                        which proves integrity but not origin.
  --json                Print the result as JSON.
  --help                Show this help.

Exit codes: 0 passed, 1 a check failed, 2 usage error.`;

class UsageError extends Error {}

function parseArgs(argv) {
  const options = { archive: null, jwks: null, json: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--json") options.json = true;
    else if (arg === "--help" || arg === "-h") options.help = true;
    else if (arg === "--jwks") {
      options.jwks = argv[++i];
      if (!options.jwks) throw new UsageError("--jwks needs a file or URL");
    } else if (arg.startsWith("--jwks=")) options.jwks = arg.slice("--jwks=".length);
    else if (arg.startsWith("-")) throw new UsageError(`unknown option ${arg}`);
    else if (options.archive) throw new UsageError("give one archive at a time");
    else options.archive = arg;
  }
  if (!options.help && !options.archive) throw new UsageError("no archive given");
  return options;
}

async function loadJwks(source) {
  let text;
  if (/^https?:\/\//i.test(source)) {
    let response;
    try {
      response = await fetch(source, { headers: { accept: "application/json" } });
    } catch (error) {
      throw new UsageError(`cannot fetch ${source}: ${error.cause?.code ?? error.message}`);
    }
    if (!response.ok) throw new UsageError(`${source} answered HTTP ${response.status}`);
    text = await response.text();
  } else {
    try {
      text = readFileSync(source, "utf8");
    } catch (error) {
      throw new UsageError(`cannot read ${source}: ${error.code ?? error.message}`);
    }
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new UsageError(`${source} is not JSON`);
  }
}

function printHuman(path, size, result) {
  const m = result.manifest ?? {};
  const s = result.screening;
  const lines = s
    ? [
        `secuveri archive verifier ${VERSION}`,
        "",
        `File:          ${path} (${size} bytes)`,
        `Kind:          ${result.kind}`,
        `Screening:     ${s.id ?? "-"} (${s.state ?? "-"})`,
        `Organization:  ${s.organization_id ?? "-"}`,
        `Screened at:   ${s.screened_at ?? "-"}`,
        `Exported at:   ${s.exported_at ?? "-"}`,
        `Keys from:     ${result.keySource ?? "-"}`,
        "",
      ]
    : [
        `secuveri archive verifier ${VERSION}`,
        "",
        `Archive:       ${path} (${size} bytes)`,
        `Kind:          ${result.kind ?? "-"}${m.version ? ` (manifest version ${m.version})` : ""}`,
        `Verification:  ${m.verification_id ?? "-"}`,
        `Session:       ${m.session_id ?? "-"}`,
        `Organization:  ${m.organization_id ?? "-"}`,
        `Generated at:  ${m.generated_at ?? "-"}`,
        `Keys from:     ${result.keySource ?? "-"}`,
        "",
      ];
  for (const check of result.checks) {
    lines.push(`${check.status.toUpperCase().padEnd(5)} ${check.id.padEnd(19)} ${check.summary}`);
    for (const detail of check.details) lines.push(`${" ".repeat(26)}${detail}`);
  }
  const warnings = result.checks.filter((check) => check.status === "warn").length;
  const failures = result.checks.filter((check) => check.status === "fail").length;
  lines.push("");
  lines.push(
    result.ok
      ? `Result: PASS${warnings ? ` (${warnings} warning${warnings > 1 ? "s" : ""})` : ""}`
      : `Result: FAIL (${failures} failed check${failures > 1 ? "s" : ""})`
  );
  if (result.keySource === "jwks.json inside the archive" || result.keySource === "jwks inside the export") {
    lines.push(`Keys came from the archive itself. Compare them with ${PUBLISHED_JWKS_URL}`);
    lines.push("or with a copy you kept, and rerun with --jwks to prove the archive came from secuveri.");
  }
  process.stdout.write(`${lines.join("\n")}\n`);
}

export async function main(argv = process.argv.slice(2)) {
  let options;
  try {
    options = parseArgs(argv);
    if (options.help) {
      process.stdout.write(`${USAGE}\n`);
      return 0;
    }
    let bytes;
    try {
      bytes = readFileSync(options.archive);
    } catch (error) {
      throw new UsageError(`cannot read ${options.archive}: ${error.code ?? error.message}`);
    }
    const trusted = options.jwks ? await loadJwks(options.jwks) : null;
    const input = new Uint8Array(bytes);
    const result = isScreeningExport(input)
      ? verifyScreeningExport(input, { trusted, trustedSource: options.jwks })
      : verifyArchive(input, { trusted, trustedSource: options.jwks });
    if (options.json) {
      process.stdout.write(
        `${JSON.stringify({ version: VERSION, archive: options.archive, published_jwks: PUBLISHED_JWKS_URL, ...result }, null, 2)}\n`
      );
    } else printHuman(options.archive, bytes.length, result);
    return result.ok ? 0 : 1;
  } catch (error) {
    if (!(error instanceof UsageError)) throw error;
    process.stderr.write(`verify-archive: ${error.message}\n\n${USAGE}\n`);
    return 2;
  }
}

const invokedDirectly = (() => {
  try {
    return Boolean(process.argv[1]) && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (invokedDirectly) {
  main().then(
    (code) => {
      process.exitCode = code;
    },
    (error) => {
      process.stderr.write(`verify-archive: ${error?.stack ?? error}\n`);
      process.exitCode = 1;
    }
  );
}
