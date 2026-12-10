# secuveri archive verifier

Checks a secuveri verification archive offline, years after it was exported,
without trusting secuveri's servers or any third-party code.

It works on two kinds of ZIP:

- the **verification archive** from `GET /v1/verifications/{id}/archive`
- the **video identification export** from `GET /v1/verifications/{id}/video-export`

It also checks the **signed AML screening export**, the JSON file the
dashboard's AML search exports (see below).

`verify-archive.mjs` is one plain JavaScript file with **no dependencies**. It
uses only the built-in `node:crypto`, `node:zlib` and `node:fs` modules, so an
auditor can read the whole thing in one sitting and run it with Node.js 18 or
later, or with Bun.

## Running it

```sh
node verify-archive.mjs verification-VRF-0A1B2C3D.zip --jwks secuveri-jwks.json
```

| Option | Meaning |
|---|---|
| `<archive.zip>` | The archive to check. |
| `--jwks <file-or-url>` | The public keys you trust: a JWKS file you saved, or `https://api-verify.secuveri.com/.well-known/jwks.json`. |
| `--json` | Print a JSON report instead of text. |
| `--help` | Show usage. |

`bun verify-archive.mjs …` works the same way. When it's installed as a
package, the command is `secuveri-verify-archive`.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Every check passed. There may be warnings, for example files that were already missing when the archive was made, or keys taken from inside the archive. |
| `1` | At least one check failed. Don't rely on the archive. |
| `2` | Usage error: a bad option, or an archive or key file that can't be read. |

## What it checks

| Check | Passes when |
|---|---|
| `zip` | Every entry can be read (stored or deflated), its size and CRC-32 match the ZIP headers, and no name appears twice. |
| `manifest` | `manifest.json` exists and is a secuveri manifest (version 1 or 2). |
| `keys` | Usable P-256 keys were found (see below). Each `kid` should be the RFC 7638 thumbprint of its key. If it isn't, you get a warning. |
| `manifest-signature` | `manifest.jws` is a valid detached ES256 signature over the exact bytes of `manifest.json`, made with a key from the key set. The tool shows the key id (`kid`) and the signing time (`iat`). |
| `files` | Every file in the manifest is in the ZIP with the same byte length and SHA-256. The ZIP holds nothing the manifest doesn't list, apart from `manifest.json` and `manifest.jws`. |
| `missing` | Lists the files the manifest marks as `missing`: they couldn't be read when the archive was made. This is a warning, not a failure, because the archive records the gap openly. |
| `result` | `result.jws`, if present, is a valid ES256 JWS. Its `sub` is the manifest's verification and its `aud` is the manifest's organization. The tool shows `kid`, `iss`, `aud`, `iat`, status and verdict. |
| `finma-record` | The `signature` in `finma-record.json`, if present, is a valid ES256 JWS. It covers exactly the `record` beside it, and its `aud` is the manifest's organization. |
| `model-versions` | `model-versions.json`, if present, can be read. The manifest hash already protects its contents. |

All signatures are ES256 (ECDSA P-256 with SHA-256, raw `r‖s` encoding, RFC
7515/7518). The key is picked by the `kid` in the JWS header. The full format
is in [`docs/archive-format.md`](docs/archive-format.md).

## Which keys to trust

The verifier needs secuveri's public signing keys, as a JWKS (JSON Web Key
Set). It takes them from one of two places.

1. **`--jwks <file-or-url>`**: keys you chose to trust. This is the only way
   to show that **secuveri** produced the archive.
2. **`jwks.json` inside the archive**: used when you don't pass `--jwks`. Only
   verification archives with manifest version 2 contain it. These keys prove
   the archive is **intact**: nothing changed since it was signed with the key
   in that file. They don't prove **origin**, because anyone who can edit the
   archive can also swap in their own `jwks.json` and sign it again. The
   verifier warns about this every time.

How to get keys you can trust:

- secuveri publishes its current keys at
  `https://api-verify.secuveri.com/.well-known/jwks.json` (the same document is
  served at `https://app-api.secuveri.com/.well-known/jwks.json`). Compare the
  `kid`, `x` and `y` values with the `jwks.json` in your archive, or pass the
  URL to `--jwks` directly.
- **Save a copy of that JWKS when you download archives**, and keep it with
  your records. After a key rotation secuveri publishes the new key and the
  previous key only. Archives signed with older keys can then only be checked
  against a copy you kept, or against the `jwks.json` in an archive whose key
  you confirmed while it was still published.
- A `kid` is the SHA-256 thumbprint of the key (RFC 7638). That makes it a
  short fingerprint you can write down or compare over the phone.

## Examples

A clean archive checked against keys you kept:

```text
PASS  zip                 8 entries read; sizes and CRC-32 correct
PASS  manifest            manifest version 2, 6 files listed
PASS  keys                1 trusted key from secuveri-jwks.json
PASS  manifest-signature  manifest.jws: valid ES256 signature by key dWT3j6…, signed 2026-12-07T06:45:39.000Z
PASS  files               6 files match the manifest (byte length and SHA-256); no extra files
PASS  missing             no files listed as missing
PASS  result              result.jws: valid signature by key dWT3j6…
PASS  finma-record        finma-record.json: valid signature by key dWT3j6…
PASS  model-versions      1 model checkpoint named

Result: PASS
```

A video identification export has no `jwks.json`, so pass `--jwks`:

```sh
node verify-archive.mjs video-export-VRF-0A1B2C3D.zip --jwks https://api-verify.secuveri.com/.well-known/jwks.json
```

## AML screening exports

The dashboard's AML search exports a screening as one JSON file:
`format` (`secuveri-aml-screening-export`), `version` 1, `exported_at`,
`exported_by`, `content_sha256`, `screening` (query, lists searched with their
versions, hits, articles, every decision with reviewer and time, overall
state), `signature` and `jwks`.

`signature` is a compact ES256 JWS (`typ` `secuveri-aml-screening+jwt`) whose
payload is `{ iss, aud, sub, iat, exported_by, content_sha256, screening }`.
Pass the JSON file in place of a ZIP:

```sh
node verify-archive.mjs aml-screening-anna-muster-2026-12-08.json --jwks secuveri-jwks.json
```

| Check | Passes when |
|---|---|
| `format` | The file is a version 1 screening export. |
| `content-hash` | `content_sha256` is the SHA-256 of the sorted-key JSON of `screening`. The printed PDF report shows the same value in its footer. |
| `keys` | As for archives: `--jwks`, or the export's own `jwks` (integrity only). |
| `signature` | The JWS is valid, signs exactly the `screening` beside it and its hash, `aud` is the screening's organization and `sub` its id. |

## Licence

PolyForm Shield License 1.0.0, see [LICENSE](LICENSE).

Required Notice: Copyright secuveri GmbH (https://secuveri.com)
