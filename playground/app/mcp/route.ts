import { after } from 'next/server';
import { createMcpHandler } from '@modelcontextprotocol/server';
import { createEudiTrustServer, type GetLists } from 'eudi-trust-mcp';
import { getStore } from '../../lib/trust';

/**
 * The remote eudi-trust MCP server: Streamable HTTP, stateless, protocol revision 2026-07-28 with a
 * stateless fallback for 2025-era clients. Public and read-only: nothing a client sends is stored or
 * logged. It shares the playground's in-memory copy of the EU trusted lists.
 */

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';
export const maxDuration = 60;

const getLists: GetLists = async () => {
  const { loaded, refresh } = await getStore();
  if (refresh) after(refresh);
  return loaded;
};

const handler = createMcpHandler(() => createEudiTrustServer({ getLists }), {
  onerror: (error) => console.error('MCP:', error.message),
});

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'POST, GET, DELETE, OPTIONS',
  'access-control-allow-headers': 'content-type, accept, mcp-protocol-version, mcp-method, mcp-name, mcp-session-id, last-event-id',
  'access-control-expose-headers': 'mcp-protocol-version, mcp-session-id',
  'access-control-max-age': '86400',
};

async function serve(request: Request): Promise<Response> {
  const response = await handler.fetch(request);
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(CORS)) headers.set(key, value);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

export const POST = serve;
export const DELETE = serve;

export async function GET(request: Request): Promise<Response> {
  // A person opening the URL in a browser gets the docs; MCP clients get the protocol answer.
  const accept = request.headers.get('accept') ?? '';
  if (accept.includes('text/html') && !accept.includes('text/event-stream')) {
    return Response.redirect(new URL('/docs#mcp', request.url), 307);
  }
  return serve(request);
}

export function OPTIONS(): Response {
  return new Response(null, { status: 204, headers: CORS });
}
