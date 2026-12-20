import { readFile } from 'node:fs/promises';
import path from 'node:path';

/** The library and MCP server READMEs as one Markdown file, for language models. */
export const dynamic = 'force-static';

const readme = (pkg: string) => readFile(path.join(process.cwd(), 'node_modules', pkg, 'README.md'), 'utf8');

export async function GET(): Promise<Response> {
  const [library, mcp] = await Promise.all([readme('eudi-trust'), readme('eudi-trust-mcp')]);
  const body = `${library.trim()}\n\n---\n\n${mcp.trim()}\n`;
  return new Response(body, { headers: { 'content-type': 'text/markdown; charset=utf-8' } });
}
