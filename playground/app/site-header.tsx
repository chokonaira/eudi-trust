import { REPO } from '../lib/site';

export function SiteHeader({ active }: { active: 'playground' | 'docs' }) {
  return (
    <header className="bar">
      <a className="wordmark" href="/" aria-current={active === 'playground' ? 'page' : undefined}>
        eudi-trust <span>playground</span>
      </a>
      <nav aria-label="Site">
        <a href="/docs" aria-current={active === 'docs' ? 'page' : undefined}>
          Docs
        </a>
        <a href="/docs#mcp">MCP</a>
        <a href="https://www.npmjs.com/package/eudi-trust">npm</a>
        <a href={REPO}>GitHub</a>
      </nav>
    </header>
  );
}
