# eudi-trust playground

A web page where anyone can paste a certificate and see whether
[eudi-trust](https://github.com/chokonaira/eudi-trust) finds it trusted under the live EU trusted lists.
It is a Next.js app that runs the published `eudi-trust` package in a Node.js function.

## How it starts trust

The page pins the SHA-256 fingerprints of the six LOTL signing certificates published in the
Official Journal, [notice C/2026/1944](https://eur-lex.europa.eu/eli/C/2026/1944/oj/eng)
(`lib/trust.ts`). It reads the LOTL, keeps only the signers whose fingerprints match, and passes
those to `loadTrustedLists`. When the Commission publishes a new notice, update the fingerprints.

The loaded store is kept in memory and reloaded after three hours, or sooner when a list reaches
its `NextUpdate`; reloads pass the previous store so rollback protection applies.

## Run it

```sh
npm install
npm run dev
```

The first request downloads and verifies every national list, which takes up to half a minute.
Without network access, set `PLAYGROUND_FIXTURE_DIR` to a folder holding `DE.pem`, `FR.pem` and
`IT.pem` CA certificates; the page then uses demo lists built from them. Never set it in production.

```sh
npm test          # input parsing
npm run typecheck
```

## Deploy

Deployed on Vercel with this folder as the project root. `vercel.json` pins the functions to
Frankfurt (`fra1`). Certificates sent to `/api/verify` are checked in memory and never stored or
logged.
