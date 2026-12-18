# eudi-trust

[![CI](https://github.com/chokonaira/eudi-trust/actions/workflows/ci.yml/badge.svg)](https://github.com/chokonaira/eudi-trust/actions/workflows/ci.yml)
[![EU lists](https://github.com/chokonaira/eudi-trust/actions/workflows/live.yml/badge.svg)](https://github.com/chokonaira/eudi-trust/actions/workflows/live.yml)
[![codecov](https://codecov.io/gh/chokonaira/eudi-trust/graph/badge.svg)](https://codecov.io/gh/chokonaira/eudi-trust)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[![npm](https://img.shields.io/npm/v/eudi-trust)](https://www.npmjs.com/package/eudi-trust)
[![Node.js](https://img.shields.io/node/v/eudi-trust)](package.json)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/chokonaira/eudi-trust/badge)](https://scorecard.dev/viewer/?uri=github.com/chokonaira/eudi-trust)
[![Socket](https://socket.dev/api/badge/npm/package/eudi-trust)](https://socket.dev/npm/package/eudi-trust)

Check EU trusted lists and certificate chains in TypeScript, for services that accept the
[EU Digital Identity Wallet](https://ec.europa.eu/digital-building-blocks/sites/display/EUDIGITALIDENTITYWALLET).

**Try it in your browser:** [eudi-trust.vercel.app](https://eudi-trust.vercel.app) checks any
certificate against the live EU trusted lists with this library ([source](playground)).

```ts
import { loadTrustedLists, SERVICE_TYPE } from 'eudi-trust';

const store = await loadTrustedLists({ lotlSigners: OFFICIAL_LOTL_CERTIFICATES });

const result = await store.verifyChain([issuerCertificate, ...intermediates], {
  serviceTypes: [SERVICE_TYPE.caQc],
});

if (result.trusted) {
  console.log(`Issued under ${result.anchor.providerName} (${result.anchor.territory})`);
} else {
  console.log(`Not trusted: ${result.reason}`);
}
```

> **Status: preview (0.x).** The code is tested hard (see [Testing](#testing)) and went through an
> internal security review in December 2026, whose every finding is fixed and pinned by a regression
> test. It has not yet been audited by an independent security firm or run against production
> wallets. Read [What is not covered yet](#what-is-not-covered-yet) before you rely on it.

## Why

From 24 December 2026 every EU country must offer its residents an EU Digital Identity Wallet, and
from 24 December 2027 private services that must use strong user authentication (banks, telecoms,
energy, health and others) must accept it
([Regulation (EU) 2024/1183](https://eur-lex.europa.eu/eli/reg/2024/1183/oj), Articles 5a and 5f).

Every service that checks a credential has to answer one question first: **is the issuer of this
credential someone the EU trust framework says I can trust?** The answer lives in signed XML files,
the EU *trusted lists*: one list of lists published by the European Commission, pointing to one
list per country. Reading them correctly means verifying XML signatures, following the chain from
the EU list to each national list, reading service histories, and building certificate paths.

Large vendors and the Commission's own Java library ([DSS](https://ec.europa.eu/digital-building-blocks/sites/display/DIGITAL/Digital+Signature+Service+-++DSS))
do this. `eudi-trust` does it for the JavaScript and TypeScript world in a small, dependency-light
package with no server to run, so a small shop, a club or a public-interest site can make the same
check as a bank.

## Install

[![eudi-trust on npm](https://nodei.co/npm/eudi-trust.png?downloads=true&stars=true)](https://www.npmjs.com/package/eudi-trust)

```sh
npm install eudi-trust
```

Node.js 22 or newer. Two runtime dependencies: [`@xmldom/xmldom`](https://github.com/xmldom/xmldom)
for parsing and [`xml-crypto`](https://github.com/node-saml/xml-crypto) for XML canonicalization. The
signature checks themselves, and certificates, use Node's built-in `crypto`.

## How it works

```
OJEU notice ──▶ LOTL signer certificates (you supply them)
                   │ verify
                   ▼
            EU List of Trusted Lists ──points to, with signer certs──▶ national trusted list (DE, FR, …)
                                                                          │ verify against those certs
                                                                          ▼
                                     trust services: type, status, history, certificates
                                                                          │
your certificate chain ──path building, signatures, validity──▶ listed certificate ─▶ trusted / not trusted
```

1. **Where trust starts.** You pass the certificates allowed to sign the EU List of Trusted Lists
   (LOTL). The Commission publishes them in the annex of its Official Journal notice *Information
   related to data on Member States' trusted lists*; the most recent update, in April 2026, also
   reset the pivot LOTL chain ([pivot LOTL explanation](https://ec.europa.eu/tools/lotl/pivot-lotl-explanation.html)).
   Never take them from the LOTL itself: a forged LOTL would name its own signer.
2. **The EU list.** `loadTrustedLists` fetches the LOTL, verifies its signature against your
   certificates, checks it is not past its `NextUpdate`, and reads its pointers.
3. **National lists.** Each XML pointer names the certificates allowed to sign that country's list.
   Each list is fetched and verified against exactly those, and its territory must match the pointer.
   A country that fails is reported in `store.failures`; the others still load.
4. **Your chain.** `verifyChain` builds a path from your certificate up to a certificate that a
   matching trust service lists, following [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280)
   section 6.1, and checks the service's status at the time you ask about (its current status or
   its history).

## API

### `loadTrustedLists(options): Promise<TrustStore>`

| Option | Default | Meaning |
| --- | --- | --- |
| `lotlSigners` | required | Certificates allowed to sign the LOTL (PEM, base64 DER, DER bytes or `X509Certificate`). |
| `lotlUrl` | `https://ec.europa.eu/tools/lotl/eu-lotl.xml` | Where to fetch the LOTL. |
| `territories` | all | Load only these countries, such as `['DE', 'FR']`. |
| `now` | current time | The time used to decide whether a list is out of date. |
| `acceptExpired` | `false` | Accept lists past their `NextUpdate`. |
| `allowSha1` | `false` | Accept SHA-1 signatures and digests. |
| `maxBytes` | 32 MiB | Largest list accepted. |
| `timeoutMs` | 30 000 | Timeout per request. |
| `concurrency` | 6 | National lists fetched at once. |
| `fetch` | global `fetch` | Your own fetch, for proxies, caching or tests. |
| `previous` | none | The store from your last load. A list older than the newest seen for its territory, or with the same sequence number but different content, is refused as `LIST_ROLLBACK`, and the newer one is kept while it is current. The newest sequence number per territory (`store.marks`) carries forward from load to load, also through loads in which a list could not be fetched. |

The LOTL must load, or the call rejects with a `TrustError`. National lists that fail are listed in
`store.failures` with a `code` and a `message`.

Lists change, so reload before `store.nextUpdate` (the earliest `NextUpdate` in the store) and pass
the old store as `previous`. `store.expiredLists(at)` names the lists that are past their
`NextUpdate`.

### `store.verifyChain(chain, options): Promise<ChainResult>`

`chain` starts with the certificate to check; any further certificates are possible intermediates, in
any order. Returns `{ trusted: true, anchor, path }` or `{ trusted: false, code, reason }`.

| Option | Default | Meaning |
| --- | --- | --- |
| `at` | now | The moment the question is about, such as a signing time. |
| `serviceTypes` | any | Service type URIs, such as `SERVICE_TYPE.caQc`. |
| `territories` | any | Countries to accept. |
| `statuses` | `[SERVICE_STATUS.granted]` | Statuses that count as trusted. |
| `maxDepth` | 8 | Most intermediates between your certificate and the listed one, from 0 to 16. |
| `checkAnchorValidity` | `true` | Require the listed certificate to be valid at `at`. Set `false` for the RFC 5280 trust-anchor model, where only its key and the service status count. |
| `allowWeakCertificateSignatures` | `false` | Accept certificate signatures outside the allow-list (such as SHA-1 or MD5), and issuer RSA keys under 2048 bits or DSA keys. |

The path is accepted only when ([RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) sections 4.2 and
6.1):

- it ends at a certificate that a matching service lists in its state at `at` (a history entry
  that lists no certificate keeps the service's other identities): either your certificate itself,
  byte for byte, or a listed CA certificate that signed the last certificate on the path;
- every issuer's name matches, its key verifies the signature, it is a CA (`cA`) allowed to sign
  certificates (`keyCertSign`), and the path stays within its `pathLenConstraint`;
- every certificate on the path is valid at `at`, and so is the listed one unless
  `checkAnchorValidity` is `false`;
- every certificate below the listed one is signed with an allow-listed algorithm (SHA-2 with RSA
  PKCS#1 v1.5, RSA-PSS with SHA-2 for both hash and MGF1, ECDSA with SHA-2, Ed25519 or Ed448), and
  every issuer key is RSA of 2048 to 8192 bits with a public exponent up to 2^32, EC or EdDSA;
- no certificate below the listed one carries a critical extension this library does not process.
  Name constraints and policy constraints are not processed, so a critical one is refused rather
  than ignored.

Intermediates may come in any order; path building tries every candidate, checks each pair of
certificates at most once and stops after 256 signature checks.
`anchor` says which territory, provider, service, status and list (`listSequenceNumber`,
`listNextUpdate`) the path ends at. When the result is not trusted, `code` is one of `CHAIN_EMPTY`,
`TOO_MANY_CERTIFICATES`, `NO_CANDIDATES`, `CERT_NOT_VALID_AT_TIME`, `ANCHOR_NOT_VALID_AT_TIME`,
`WEAK_SIGNATURE`, `UNSUPPORTED_CRITICAL_EXTENSION`, `PATH_LENGTH_EXCEEDED`, `NO_PATH` or
`PATH_TOO_LONG`.

### Other exports

- `store.services(filter)`: the services whose status at a time matches a filter.
- `verifyTrustedList(xml, signers, options)`: verify and read one list you fetched yourself.
- `parseTrustedList(xml, maxBytes)`: read a list whose signature you already verified.
- `verifyEnvelopedSignature(xml, signers, options)`: the signature check on its own; returns the
  signed content.
- `stateAt(service, at)`: a service's state at a moment, from its history.
- Constants: `EU_LOTL_URL`, `SERVICE_TYPE`, `SERVICE_STATUS`, `LIST_TYPE`, `TSL_MIME_TYPE`.

### Errors

Every failure the library reports on purpose is a `TrustError` with a stable `code`:

| Code | Meaning |
| --- | --- |
| `XML_INVALID`, `XML_FORBIDDEN`, `XML_TOO_LARGE` | Not well-formed XML, a DOCTYPE or entity declaration, or over the size limit. |
| `SIGNATURE_MISSING`, `SIGNATURE_SCOPE` | No signature, or one that does not cover exactly the whole document. |
| `SIGNATURE_INVALID` | The document changed after signing, or the signature uses an algorithm that is not allowed. |
| `SIGNATURE_UNTRUSTED` | The signature is not by any of the expected certificates. |
| `LIST_INVALID`, `LIST_EXPIRED`, `LIST_MISMATCH` | Not a valid trusted list, past its `NextUpdate`, or a different territory or type from what was expected. |
| `LIST_ROLLBACK` | Older than the list loaded before (see `previous`). |
| `FETCH_FAILED`, `CERTIFICATE_INVALID`, `OPTIONS_INVALID` | Network, certificate parsing or option problems. |

## Security model

- **Signatures.** One enveloped [XML signature](https://www.w3.org/TR/xmldsig-core1/) per list, a
  direct child of the root. The signature value over `SignedInfo` is checked against the expected
  certificates first, so unsigned input never reaches reference processing. Exactly one reference
  must cover the root; any other must point inside the signature itself (such as XAdES
  `SignedProperties`), and Ids must be unique. This blocks signature-wrapping attacks. The key comes
  only from the certificates you or the LOTL supply, never from the document's own `KeyInfo`, and
  its type must match the algorithm. Later steps read only the signed content.
- **Algorithms.** RSA PKCS#1 v1.5, RSA-PSS and ECDSA
  ([RFC 6931](https://www.rfc-editor.org/rfc/rfc6931)) with SHA-256, SHA-384 or SHA-512, and the
  same digests. SHA-1 is refused unless you allow it. References may use only the enveloped
  signature transform and Canonical XML 1.0 or Exclusive Canonical XML 1.0; anything else, such as
  XPath or XSLT transforms or Canonical XML 1.1, is refused.
- **XML.** No DOCTYPE or entity declarations, at most 100 levels of nesting, a size limit on every
  document and every download, and every parser error or warning is fatal (except the warning about
  a U+FFFD replacement character, which is legal XML). Signed content with characters XML does not
  allow, such as lone surrogates, is refused.
- **Bounded work.** Hostile input cannot tie up your server. SignedInfo must have its plain shape
  (a canonicalization method, a signature method and at most eight references) and is checked
  before anything it points to. Before anything is canonicalized, its canonical size is estimated
  in one pass and capped (256 KiB for SignedInfo, twice `maxBytes` for content), with at most 64
  namespaces in scope and 16 inclusive-namespace prefixes. Path building accepts at most 32
  certificates, makes at most 256 signature checks and refuses issuer keys built to be slow to
  verify with.
- **Network.** Only `http` and `https`, also for redirects (at most five), with timeouts. Signatures
  protect a list's integrity over plain `http`, but not its freshness: someone in the middle could
  replay an older, validly signed list until its `NextUpdate`. Prefer `https`, and pass `previous`
  when you reload. The addresses of national lists come from the signed LOTL; if your server can
  reach internal services, pass a `fetch` that refuses private addresses.
- **Qualified status.** A service listed as `CA/QC` and `granted` is what `verifyChain` checks. The
  qualification extensions of a service (ETSI TS 119 612 clause 5.5.9 and the rules of
  [ETSI TS 119 615](https://www.etsi.org/deliver/etsi_ts/119600_119699/119615/)) are not evaluated,
  so a trusted result does not by itself mean that a certificate is qualified. Each service's
  `additionalInformation` lists its AdditionalServiceInformation URIs.

Report a vulnerability privately, as described in [SECURITY.md](SECURITY.md).

## What is not covered yet

Be clear about these before you rely on the library:

- **Revocation** of the certificates on your chain (CRL, OCSP, status lists) is not checked.
- **XAdES qualifying properties** on list signatures (signing time, signing certificate reference,
  [ETSI EN 319 132](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/)) are not checked;
  the XML signature itself is.
- **Pivot LOTLs.** You supply the current LOTL signer certificates. Following the pivot chain from an
  older set ([explanation](https://ec.europa.eu/tools/lotl/pivot-lotl-explanation.html)) is not done.
- **EUDI-specific lists.** PID providers, wallet providers and access certificate authorities are
  published as *Lists of Trusted Entities* under
  [ETSI TS 119 602](https://www.etsi.org/deliver/etsi_ts/119600_119699/119602/) (v1.1.1, November
  2025). This version reads [ETSI TS 119 612](https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/)
  trusted lists, which cover qualified trust service providers, including providers of qualified
  electronic attestations of attributes. TS 119 602 support is the next milestone.
- **Name constraints, certificate policies and qualifications** are not processed (see
  [Security model](#security-model)).
- **Production wallets.** It runs against the live EU trusted lists every day (see
  [Testing](#testing)), not yet against credentials from production wallets.

## Testing

- Unit tests build real certificates and signed lists, then attack them: changed content, wrong
  signers, a signer certificate planted in `KeyInfo`, signature wrapping, partial references,
  SHA-1, DOCTYPE and entity tricks, oversized input, look-alike issuers with the right name and the
  wrong key, non-CA intermediates, expired certificates, withdrawn services and service history.
- Fuzz tests feed hundreds of random mutations of a signed list and random certificate bytes, and
  require that nothing but a `TrustError` ever escapes and that no changed list is ever accepted.
- Property-based tests with [fast-check](https://fast-check.dev) generate hundreds of arbitrary
  documents, insertions and byte strings, with the same requirements; a failure prints the seed and
  the smallest failing input.
- Regression tests reproduce every finding of the December 2026 security review: CPU exhaustion
  through stuffed or deeply nested documents, a certificate that copies a listed key, expired and
  end-entity anchors, `pathLenConstraint`, unknown critical extensions, SHA-1 certificates,
  cross-certificates, replayed lists, unsafe redirects and more.
- A [daily workflow](.github/workflows/live.yml) loads the real EU LOTL and every national list it
  points to. It fails when a downloaded list cannot be read or verified, when more than eight
  national servers cannot be reached, or when the chain checker does not confirm every CA/QC
  certificate the lists publish that is valid that day.

```sh
npm test               # unit, fuzz and property tests
npm run test:coverage  # with coverage
npm run test:live      # against the live EU lists (needs network)
npm run check          # type check, tests, build and package checks
```

## Standards and references

| Topic | Reference |
| --- | --- |
| EU Digital Identity framework | [Regulation (EU) 2024/1183 (eIDAS 2.0)](https://eur-lex.europa.eu/eli/reg/2024/1183/oj), amending [Regulation (EU) No 910/2014](https://eur-lex.europa.eu/eli/reg/2014/910/oj) |
| Trusted list format required in the EU | [Commission Implementing Decision (EU) 2015/1505](https://eur-lex.europa.eu/eli/dec_impl/2015/1505/oj), updated to ETSI TS 119 612 v2.4.1 by [Implementing Decision (EU) 2025/2164](https://eur-lex.europa.eu/eli/dec_impl/2025/2164/oj) |
| Trusted lists | [ETSI TS 119 612](https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/) |
| Lists of trusted entities (EUDI roles) | [ETSI TS 119 602](https://www.etsi.org/deliver/etsi_ts/119600_119699/119602/) |
| LOTL signer changes | [Pivot LOTL explanation](https://ec.europa.eu/tools/lotl/pivot-lotl-explanation.html), [EU LOTL](https://ec.europa.eu/tools/lotl/eu-lotl.xml) |
| XML signatures | [W3C XML Signature 1.1](https://www.w3.org/TR/xmldsig-core1/), [Exclusive XML Canonicalization](https://www.w3.org/TR/xml-exc-c14n/), [RFC 6931](https://www.rfc-editor.org/rfc/rfc6931) |
| XAdES | [ETSI EN 319 132](https://www.etsi.org/deliver/etsi_en/319100_319199/31913201/) |
| Certificates and paths | [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280) |
| EUDI Wallet architecture | [Architecture and Reference Framework](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework) |
| EUDI reference implementation | [Documentation](https://docs.eudi.dev), [roadmap](https://github.com/eu-digital-identity-wallet/eudi-wallet-reference-implementation-roadmap), [conformance](https://conformance.eudi.dev) |
| Presentation protocol | [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) |

## Related projects

- [DSS](https://ec.europa.eu/digital-building-blocks/sites/display/DIGITAL/Digital+Signature+Service+-++DSS),
  the European Commission's Java library for signatures and trusted lists.
- [eudi-lib-kmp-etsi-1196x2](https://github.com/eu-digital-identity-wallet/eudi-lib-kmp-etsi-1196x2),
  the EUDI Wallet reference implementation's Kotlin library for verifying certificate chains with
  TS 119 602 and TS 119 612 lists. `eudi-trust` does the same job for JavaScript and TypeScript.
- [OpenWallet Foundation](https://github.com/openwallet-foundation) TypeScript libraries for SD-JWT,
  OpenID4VC and DCQL, which handle credential formats and protocols; `eudi-trust` handles the trust
  decision that sits under them.

## Roadmap

1. ETSI TS 119 602 Lists of Trusted Entities (JSON in JWS, and XML), for PID providers, wallet
   providers and access certificate authorities.
2. Revocation: status lists, OCSP and CRL.
3. Pivot LOTL support and XAdES qualifying properties.
4. Adapters for the OpenWallet Foundation libraries, and a test trust setup for developers.
5. An independent security review before 1.0.

## Contributing

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Questions go to
[GitHub Discussions](https://github.com/chokonaira/eudi-trust/discussions). This project is
maintained in spare time: there is no support agreement, and answers can take a few days.

## Origin

The trust-list and certificate code started in WalletGate, an EUDI Wallet verification service its
author began building in September 2025 ([its public SDK](https://github.com/walletgate/eudi-sdk)).
When the service closed, the reusable parts were rewritten and released here.

## License

[Apache License 2.0](LICENSE). Copyright 2025-2026 Chuka Henry.
