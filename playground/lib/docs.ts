import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { Marked, Renderer, type Tokens } from 'marked';
import { createHighlighter } from 'shiki';

import { REPO } from './site';

export { REPO };

/** README sections that are about the project's history rather than how to use it. */
const SKIPPED_SECTIONS = new Set(['Origin']);

export interface TocEntry {
  depth: 2 | 3;
  id: string;
  text: string;
}

export interface Docs {
  html: string;
  toc: TocEntry[];
}

/** The same anchors GitHub gives README headings, so links to sections work in both places. */
export function slugify(text: string): string {
  return text
    .toLowerCase()
    .trim()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-');
}

function escapeHtml(text: string): string {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

/** Rewrites links to files in the repository so they open on GitHub instead of 404ing here. */
function absoluteLink(target: string): string {
  if (/^(https?:|mailto:|#)/.test(target)) return target;
  const clean = target.replace(/^\.\//, '');
  return clean === 'playground' || clean === 'mcp' || clean === 'skills' ? `${REPO}/tree/main/${clean}` : `${REPO}/blob/main/${clean}`;
}

/** Turns the package README into the body of the docs page. */
export function prepare(markdown: string): string {
  const sections = markdown.split(/^(?=## )/m);
  const [head, ...rest] = sections;

  const intro = (head ?? '')
    .split(/\n{2,}/)
    .filter((block) => {
      const text = block.trim();
      if (!text) return false;
      if (text.startsWith('# ')) return false; // the title, shown by the page itself
      if (text.startsWith('[![')) return false; // badges
      if (text.startsWith('**Try it in your browser:**')) return false; // this page is the browser
      if (text.startsWith('Check EU trusted lists and certificate chains')) return false; // the page lead says it
      if (text.startsWith('**Use it from an AI agent:**')) return false; // the connect panel says it
      return true;
    })
    .join('\n\n');

  const body = rest.filter((section) => !SKIPPED_SECTIONS.has(section.slice(3).split('\n', 1)[0].trim()));

  return [intro, ...body].join('\n\n').replace(/\]\(([^)\s]+)\)/g, (_, target: string) => `](${absoluteLink(target)})`);
}

async function readReadme(): Promise<string> {
  // The README of the installed release, so the docs always match the version this site runs.
  // The page is rendered at build time, from the playground folder.
  return readFile(path.join(process.cwd(), 'node_modules', 'eudi-trust', 'README.md'), 'utf8');
}

let cached: Promise<Docs> | undefined;

export function loadDocs(): Promise<Docs> {
  cached ??= render();
  return cached;
}

async function render(): Promise<Docs> {
  const highlighter = await createHighlighter({ themes: ['dark-plus'], langs: ['ts', 'sh', 'json', 'jsonc'] });
  const base = new Renderer();
  const toc: TocEntry[] = [];
  const seen = new Map<string, number>();

  const marked = new Marked({ gfm: true });
  marked.use({
    renderer: {
      heading(this: Renderer, token: Tokens.Heading) {
        const label = token.text.replace(/`/g, '');
        let id = slugify(label);
        const count = seen.get(id) ?? 0;
        seen.set(id, count + 1);
        if (count) id = `${id}-${count}`;
        // API headings are signatures; the contents list shows just the name.
        if (token.depth === 2 || token.depth === 3) toc.push({ depth: token.depth, id, text: token.depth === 3 ? label.replace(/\(.*$/s, '') : label });
        const inner = this.parser.parseInline(token.tokens);
        // A short anchor for the agents section, used in links from the site and the MCP server.
        const alias = id === 'use-it-from-ai-agents-mcp' ? '<span id="mcp" class="alias"></span>' : '';
        return `${alias}<h${token.depth} id="${id}"><a class="anchor" href="#${id}" aria-label="Link to ${escapeHtml(label)}">#</a>${inner}</h${token.depth}>\n`;
      },
      code(token: Tokens.Code) {
        const lang = (token.lang ?? '').split(/\s/)[0];
        const pre =
          ['ts', 'sh', 'json', 'jsonc'].includes(lang)
            ? highlighter.codeToHtml(token.text, { lang, theme: 'dark-plus' })
            : `<pre class="shiki plain"><code>${escapeHtml(token.text)}</code></pre>`;
        return `<div class="code" data-lang="${lang || 'text'}">${pre}</div>\n`;
      },
      table(this: Renderer, token: Tokens.Table) {
        return `<div class="table-wrap">${base.table.call(this, token)}</div>\n`;
      },
      link(this: Renderer, token: Tokens.Link) {
        const html = base.link.call(this, token);
        return /^https?:/.test(token.href) ? html.replace('<a ', '<a rel="noopener" ') : html;
      },
    },
  });

  const html = await marked.parse(prepare(await readReadme()));
  return { html, toc };
}
