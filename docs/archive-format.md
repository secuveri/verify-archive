# secuveri archive format

This document describes the ZIP archives secuveri exports for record keeping
(AMLA Art. 7, FINMA Circular 2016/7) and how to verify them offline.

There are two kinds:

| Archive | Endpoint | Manifest version |
|---|---|---|
| Verification archive | `GET /v1/verifications/{id}/archive` (scope `verifications:export`) | 2 (1 before 2026-12-07) |
| Video identification export | `GET /v1/verifications/{id}/video-export` | 1 |

The reference verifier is `verify-archive.mjs`. It's a
single file with no dependencies, licensed under PolyForm Shield 1.0.0.

## Container

- Standard ZIP. Every entry is **stored** (method 0, no compression), because
  images, audio and video are already compressed. Each entry has the UTF-8 name
  flag (bit 11) set, the CRC-32 and sizes in the local header, no data
  descriptors and no extra fields. ZIP64 isn't used: an archive is capped at
  300 MB (`MAX_EXPORT_BYTES`).
- Entry timestamps are in the server's local time zone (DOS date/time). They
  carry no meaning: `generated_at` in the manifest is the authoritative time.
- Entry order: `media/*` (sorted by name), `record.json`, then `result.jws`,
  `finma-record.json`, `model-versions.json` and `jwks.json` when present, then
  `manifest.json` and finally `manifest.jws`.
- A verifier should read the central directory. It should also accept deflated
  entries, because an archive may be repacked by a tool that compresses, and
  repacking doesn't break the signature: the manifest hashes the uncompressed
  bytes.

## Files in a verification archive

| File | Content | Since |
|---|---|---|
| `media/<name>` | Every stored image and recording of the session, decrypted, byte for byte as stored. An unmasked health insurance card image is never exported. | v1 |
| `record.json` | The full verification record: identity read, checks, scores, decision, reviewer actions, audit trail. `JSON.stringify(record, null, 2)` plus a newline. | v1 |
| `result.jws` | The signed result, as `GET /v1/verifications/{id}/result` returns it: a compact ES256 JWS plus a newline. Present only when the verification had finished and result signing was configured. It is signed **at export time**, so its `iat` and `jti` are the export's. | v2 |
| `finma-record.json` | `{ "record": …, "signature": … }`, as `GET /v1/verifications/{id}/finma-record` returns it. `record` is the FINMA identification record (Circular 2016/7 Rz 31.4), built at export time. `signature` is a compact ES256 JWS, or `null` when signing was off. Present only when the workflow used the FINMA online identification profile and the verification had finished. | v2 |
| `model-versions.json` | `{ "<path in the report>": "<sha256>" }`: the checkpoint hash of each model that decided a check, e.g. `selfie.diagnostics.deepfake_checkpoint_sha256`. Left out when there are none. | v2 |
| `jwks.json` | `{ "keys": [ … ] }`: secuveri's public signing keys at export time (the active key and, during a rotation, the previous one). | v2 |
| `manifest.json` | See below. | v1 |
| `manifest.jws` | Detached ES256 JWS over `manifest.json`. Missing when the server had no signing key ("unsigned" archive). | v1 |

## Files in a video identification export

| File | Content |
|---|---|
| `audio.webm` | The audio recording of the whole interview: every recorded chunk, joined in sequence order. |
| `photos/<kind>-<n>.jpg` | Each still taken during the call, e.g. `photos/portrait-1.jpg`. |
| `record.json` | Verification id, session id, status, verdict and the video identification section (consent, agent, checklist, decision, number of recording chunks, SHA-256 and time of each photo). |
| `manifest.json`, `manifest.jws` | As in the verification archive, manifest version 1. |

The video export has **no** `jwks.json`, `result.jws`, `finma-record.json` or
`model-versions.json`. Verify it against keys you supply. Its `missing` list
holds descriptions such as `"audio chunk 3"` or `"photo portrait-2"`, not file
names.

## manifest.json

UTF-8 JSON, pretty-printed with two spaces, **no trailing newline**. The
signature covers these exact bytes, so never re-serialize the manifest before
verifying it.

```json
{
  "version": 2,
  "generated_at": "2026-12-07T08:00:00.000Z",
  "organization_id": "…",
  "verification_id": "VRF-0A1B2C3D",
  "session_id": "5b0c2a1e-…",
  "files": [
    { "name": "media/selfie.jpg", "bytes": 48213, "sha256": "9f2c…" },
    { "name": "record.json", "bytes": 10422, "sha256": "…" }
  ],
  "missing": ["document-back.jpg"],
  "signature": "manifest.jws: detached ES256 JWS over this file; the keys are in jwks.json and at /.well-known/jwks.json"
}
```

| Field | Meaning |
|---|---|
| `version` | `1` or `2`, see [Versions](#versions). |
| `generated_at` | When the archive was built (ISO 8601, UTC). |
| `organization_id` | The organization that exported it. It is also the `aud` of `result.jws` and of the FINMA record signature. |
| `verification_id`, `session_id` | The verification. `verification_id` is the `sub` of `result.jws`. |
| `files[]` | Every entry in the ZIP except `manifest.json` and `manifest.jws`, in ZIP order. `bytes` is the uncompressed length and `sha256` is the lowercase hex SHA-256 of the uncompressed bytes. |
| `missing[]` | Stored files that couldn't be read when the archive was built. They're listed here instead of being dropped silently. In a verification archive these are file names relative to `media/`. |
| `signature` | Human-readable note: where the signature is, or `"unsigned"`. Informational only. |

## Signatures

Every signature is **ES256** (ECDSA on P-256 with SHA-256, RFC 7515/7518). The
signature value is the 64-byte raw `r‖s` (IEEE P1363), base64url-encoded
without padding. Every protected header carries `alg: "ES256"` and the `kid` of
the signing key. The verifier picks the key by `kid`.

### manifest.jws (detached)

RFC 7515 appendix F: the payload part is empty.

```
<protected>..<signature>
```

- Protected header: `{"alg":"ES256","kid":"<kid>","typ":"secuveri-webhook+jws","iat":<unix seconds>}`.
  `iat` is the build time, which matches `generated_at` to the second.
- Signing input: `<protected>.<base64url(manifest.json bytes)>`.
- No trailing newline in the file. A verifier should still trim whitespace.

### result.jws

A compact JWS with an embedded payload, plus a newline in the file.

- Header: `{"alg":"ES256","kid":"<kid>","typ":"secuveri-result+jwt"}`.
- Payload: `iss` (the issuer),
  `aud` (organization id), `sub` (verification id), `iat` (export time), `jti`,
  and `verification` (status, verdict, trust level, document, checks, …).

### finma-record.json signature

A compact JWS with an embedded payload, made by the same signer and with the
same header as `result.jws` (`typ: "secuveri-result+jwt"`).

- Payload: `{ "iss": …, "aud": "<organization id>", "record": <the record> }`.
  There's no `iat`: the record's own `generated_at` dates it.
- Check that the signed `record` equals the `record` beside it, compared as
  parsed JSON (key order and whitespace don't matter).

## Keys

- secuveri publishes its keys at `https://api-verify.secuveri.com/.well-known/jwks.json`
  (also served at `https://app-api.secuveri.com/.well-known/jwks.json`).
- Each key is a P-256 public JWK:
  `{"kty":"EC","crv":"P-256","x":…,"y":…,"kid":…,"use":"sig","alg":"ES256"}`.
- The `kid` is the RFC 7638 thumbprint: base64url(SHA-256(`{"crv":"P-256","kty":"EC","x":"…","y":"…"}`)).
  A verifier can recompute it, and a person can compare it as a fingerprint.
- **Rotation.** When secuveri rotates its signing key, the old public key stays
  published: every key secuveri has signed with remains on the JWKS endpoint, so
  archives signed years ago can still be checked against it. Keeping your own
  dated copy of the JWKS with your records is still recommended.

### Integrity versus origin

The `jwks.json` inside a v2 archive lets anyone check the archive offline. On
its own, though, it only proves the archive is **intact**: someone who changes
the archive can also replace `jwks.json` and sign again with their own key. To
prove the archive came **from secuveri**, check the `kid` and key against a
trusted source: the published JWKS, or a copy the customer saved when they
downloaded the archive. Customers should store the JWKS with their records.

## How to verify

1. Read the ZIP through its central directory. Check each entry's CRC-32 and
   size, and reject duplicate names.
2. Parse `manifest.json` and keep its raw bytes.
3. Choose the key set: trusted keys if you have them, otherwise `jwks.json`
   from the archive (integrity only).
4. Verify `manifest.jws` over the raw manifest bytes, using the key whose `kid`
   is in its header.
5. For each `files[]` entry, check that the ZIP holds it with the same byte
   length and SHA-256. Then reject any ZIP entry the manifest doesn't list,
   apart from `manifest.json` and `manifest.jws`.
6. Report each name in `missing[]`.
7. If `result.jws` is present, verify it. Check that `sub` equals
   `verification_id` and `aud` equals `organization_id`.
8. If `finma-record.json` has a signature, verify it. Check that the signed
   `record` equals the stored one and `aud` equals `organization_id`.

```sh
node verify-archive.mjs archive.zip --jwks https://api-verify.secuveri.com/.well-known/jwks.json
```

Exit code 0 means every check passed, 1 means a check failed, and 2 means a
usage error.

## AML screening export

Not a ZIP: one JSON file from the dashboard's AML search. `screening` is what the reviewer saw (no
matching breakdowns or evidence weights); `content_sha256` is the SHA-256 (hex)
of its sorted-key JSON. `signature` is a compact ES256 JWS, `typ`
`secuveri-aml-screening+jwt`, payload
`{ iss, aud: organization id, sub: screening id, iat, exported_by, content_sha256, screening }`,
signed with the same key as the archive. To verify: check the JWS against the
JWKS, then that its `screening` equals the file's (sorted-key JSON), that both
hashes match and that `aud` and `sub` name the screening's organization and
id. `verify-archive` does this when given the JSON file. The printed report
carries `content_sha256` in its footer.

## Versions

| | Manifest version 1 | Manifest version 2 |
|---|---|---|
| Verification archive | Until 2026-12-07. `media/*`, `record.json`, `manifest.json`, `manifest.jws`. | Adds `result.jws`, `finma-record.json`, `model-versions.json`, `jwks.json`, all listed and hashed in the manifest. The `signature` note mentions `jwks.json`. |
| Video identification export | Current format. | Not used. |

The manifest fields are the same in both versions. A version 1 verification
archive and a video export carry no keys, so verify them against a JWKS you
supply. The two are told apart by their contents: `audio.webm` or `photos/`
mean a video export, `media/` means a verification archive.
