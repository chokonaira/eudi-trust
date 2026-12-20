import type { Metadata } from 'next';
import pkg from 'eudi-trust/package.json';
import { loadDocs, REPO, type TocEntry } from '../../lib/docs';
import { SiteHeader } from '../site-header';
import { CopyLine, DocsEnhancer } from './enhance';

const MCP_URL = 'https://eudi-trust.vercel.app/mcp';

export const dynamic = 'force-static';

export const metadata: Metadata = {
  title: 'Docs: eudi-trust, EU trusted lists for TypeScript and AI agents',
  description:
    'Use eudi-trust from TypeScript or from an AI agent over MCP: load the EU trusted lists, verify certificate chains for the EU Digital Identity Wallet, and read the security model and API.',
  alternates: { canonical: '/docs' },
};

function Contents({ toc }: { toc: TocEntry[] }) {
  return (
    <ul>
      {toc.map((entry) => (
        <li key={entry.id} className={entry.depth === 3 ? 'toc-sub' : undefined}>
          <a href={`#${entry.id}`}>{entry.text}</a>
        </li>
      ))}
    </ul>
  );
}

export default async function DocsPage() {
  const { html, toc } = await loadDocs();

  return (
    <>
      <SiteHeader active="docs" />

      <main className="docs">
        <nav className="toc toc-side" aria-label="On this page">
          <p className="toc-title">On this page</p>
          <Contents toc={toc} />
        </nav>

        <article className="docs-body">
          <header className="docs-head">
            <h1>eudi-trust</h1>
            <p className="docs-lead">
              Check certificates against the EU trusted lists from your TypeScript code, or let an AI assistant do it through the MCP
              server. These docs cover version {pkg.version}.
            </p>

            <div className="connect">
              <section aria-labelledby="connect-agent">
                <h2 id="connect-agent">For AI agents</h2>
                <p>Add the hosted MCP server to your client:</p>
                <CopyLine text={MCP_URL} />
                <p className="connect-note">
                  It also runs on your own machine with <code>npx -y eudi-trust-mcp</code>. <a href="#mcp">How to connect</a>
                </p>
              </section>
              <section aria-labelledby="connect-code">
                <h2 id="connect-code">In your code</h2>
                <p>Install the library (Node.js 22 or newer):</p>
                <CopyLine text="npm install eudi-trust" />
                <p className="connect-note">
                  <a href="#install">Install</a> and <a href="#api">API</a>
                </p>
              </section>
            </div>

            <div className="docs-actions">
              <a className="button-primary" href="/">
                Try it in the playground
              </a>
              <a className="button-secondary" href={REPO}>
                View on GitHub
              </a>
            </div>
          </header>

          <details className="toc toc-inline">
            <summary>On this page</summary>
            <Contents toc={toc} />
          </details>

          <div className="prose" dangerouslySetInnerHTML={{ __html: html }} />

          <p className="docs-edit">
            These docs come from the README of eudi-trust {pkg.version}.{' '}
            <a href={`${REPO}/blob/main/README.md`}>Suggest a change on GitHub</a>.
          </p>
        </article>
      </main>

      <footer className="foot">
        <p>
          eudi-trust is open source under Apache-2.0. This site&rsquo;s code is in the <a href={`${REPO}/tree/main/playground`}>playground folder</a>.
        </p>
      </footer>

      <DocsEnhancer />
    </>
  );
}
