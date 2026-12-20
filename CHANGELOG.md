# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/);
during 0.x, minor versions may change the API.

## 0.2.1 (2026-12-20)

- When you reload with `previous` and a country's list cannot be loaded (its server is down, for
  example), the list from the previous load is now kept while it is still current, instead of
  dropping out until the next reload. The failure is still reported, with `kept: true`. Before,
  this only happened for a replayed older list.
- `loadEuTrustedLists` always verifies the EU LOTL, even if a JavaScript caller passes `lotlUrl`.

## 0.2.0 (2026-12-20)

- `loadEuTrustedLists()` loads the EU trusted lists with the trust root from the Official Journal
  in one call. eudi-trust now pins the six LOTL signing certificates of notice C/2026/1944
  (`OFFICIAL_JOURNAL`) and accepts a LOTL only when one of them signs it. Pass `officialJournal`
  to use a newer notice.
- The daily check against the live EU lists also checks the pinned notice.
- There is now an MCP server, [eudi-trust-mcp](mcp), built on this release, so AI assistants and
  agents can run the same checks.

`loadTrustedLists` is unchanged.

## 0.1.2 (2026-12-19)

No code changes.

- The npm page now shows the same README as GitHub, with the npm card under the badges.

## 0.1.1 (2026-12-19)

No code changes.

- The README links to the playground at [eudi-trust.vercel.app](https://eudi-trust.vercel.app),
  which checks any certificate against the live EU trusted lists with this library.
- Releases are built by GitHub Actions and published through npm trusted publishing (OpenID
  Connect) with provenance; each version is staged and released only after a maintainer approves it
  with two-factor authentication. No npm token is stored.

## 0.1.0 (2026-12-18)

First preview.

- Load the EU List of Trusted Lists and the national trusted lists it points to (ETSI TS 119 612),
  verifying each XML signature along the chain.
- Check certificate chains against listed trust services, with service history, status, type and
  territory filters.
- XML signature checks built for hostile input: the signature value is checked before any
  reference, references are checked in linear time with a fixed set of transforms, one enveloped
  signature must cover the whole document, keys come only from expected certificates and must match
  the algorithm, no SHA-1 by default; RSA PKCS#1 v1.5, RSA-PSS and ECDSA with SHA-256, SHA-384 and
  SHA-512.
- Path building per RFC 5280: byte-identical trust anchors, CA and keyCertSign checks,
  pathLenConstraint, validity of every certificate including the anchor (can be switched off),
  refusal of SHA-1 and MD5 certificate signatures and of unknown critical extensions, backtracking
  within a fixed budget.
- Rollback protection with `previous`, `store.nextUpdate` and `store.expiredLists()`.
- Safe XML parsing and downloads: no DOCTYPE, at most 100 levels of nesting, parser warnings are
  errors, size limits, timeouts, at most five http(s) redirects.
- Every finding of the two December 2026 security reviews fixed, each with a regression test:
  bounded canonicalization cost, a strict SignedInfo shape, an allow-list of certificate signature
  algorithms, limits on issuer keys, cached signature checks, rollback marks that survive failed
  loads, identities tied to the service state in force, and stricter option checks.
