import pkg from 'eudi-trust/package.json';

/** A map of this site for language models (https://llmstxt.org). */
export const dynamic = 'force-static';

const SITE = 'https://eudi-trust.vercel.app';
const REPO = 'https://github.com/chokonaira/eudi-trust';

export function GET(): Response {
  const body = `# eudi-trust

> eudi-trust checks certificates against the EU trusted lists (eIDAS, ETSI TS 119 612), starting from the signing certificates published in the Official Journal of the EU. It is available as a TypeScript library on npm (eudi-trust, version ${pkg.version}) and as an MCP server (eudi-trust-mcp), hosted at ${SITE}/mcp.

A trusted result means the certificate chain leads to a trust service that an EU country lists as granted at the time asked about. Revocation (CRL, OCSP) and document signatures are not checked.

## Docs

- [Documentation](${SITE}/docs): install, how it works, API, security model and limits
- [Full documentation as Markdown](${SITE}/llms-full.txt)
- [MCP server](${REPO}/tree/main/mcp): connecting, tools, and how certificate text is handled

## MCP server

- Hosted: ${SITE}/mcp (Streamable HTTP, MCP 2026-07-28, no sessions; clients on the 2025 versions also work)
- Local: npx -y eudi-trust-mcp (stdio, Node.js 22 or newer)
- Tools: verify_certificate, find_trust_services, get_trusted_list_status (all read-only)
- MCP Registry name: io.github.chokonaira/eudi-trust

## Code

- [eudi-trust on npm](https://www.npmjs.com/package/eudi-trust)
- [eudi-trust-mcp on npm](https://www.npmjs.com/package/eudi-trust-mcp)
- [Source on GitHub](${REPO})

## Optional

- [Playground](${SITE}): check a certificate against the live EU lists in the browser
- [Changelog](${REPO}/blob/main/CHANGELOG.md)
`;
  return new Response(body, { headers: { 'content-type': 'text/plain; charset=utf-8' } });
}
