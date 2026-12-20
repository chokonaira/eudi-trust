import { readFileSync } from 'node:fs';
import { beforeAll, describe, expect, it } from 'vitest';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { createMcpHandler } from '@modelcontextprotocol/server';
import { createEudiTrustServer, VERDICT_VIEW_URI } from '../src/server.js';
import { VERSION } from '../src/version.js';
import type { GetLists } from '../src/lists.js';
import { fixture, type Fixture } from './fixtures.js';

let f: Fixture;

beforeAll(async () => {
  f = await fixture();
});

/** A client talking to the real HTTP handler in memory, as a remote client would. */
async function connect(options: { getLists?: GetLists; era?: 'auto' | 'legacy' } = {}) {
  const getLists = options.getLists ?? (async () => f.lists);
  const handler = createMcpHandler(() => createEudiTrustServer({ getLists }));
  const client = new Client(
    { name: 'test-client', version: '1.0.0' },
    { versionNegotiation: { mode: options.era ?? 'auto' } },
  );
  const transport = new StreamableHTTPClientTransport(new URL('http://eudi-trust.test/mcp'), {
    fetch: (input, init) => handler.fetch(new Request(input, init)),
  });
  await client.connect(transport);
  return client;
}

type Structured = Record<string, any>;
const structured = (result: { structuredContent?: unknown }) => result.structuredContent as Structured;
const text = (result: { content?: unknown }) =>
  ((result.content as Array<{ type: string; text?: string }>) ?? []).map((c) => c.text ?? '').join('\n');

describe('protocol', () => {
  it('speaks the 2026-07-28 revision, statelessly, and lists three read-only tools with output schemas', async () => {
    const client = await connect();
    expect(client.getNegotiatedProtocolVersion()).toBe('2026-07-28');
    expect(client.getServerVersion()).toMatchObject({ name: 'eudi-trust', version: VERSION });

    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual(['find_trust_services', 'get_trusted_list_status', 'verify_certificate']);
    for (const tool of tools) {
      expect(tool.outputSchema).toBeTruthy();
      expect(tool.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    }
    const verify = tools.find((t) => t.name === 'verify_certificate')!;
    expect(verify._meta).toMatchObject({ ui: { resourceUri: VERDICT_VIEW_URI } });
    expect(Object.keys((verify.inputSchema as { properties: object }).properties)).toEqual(['certificates', 'serviceType', 'at', 'country']);
  });

  it('still serves clients on the 2025 revision', async () => {
    const client = await connect({ era: 'legacy' });
    expect(client.getNegotiatedProtocolVersion()).not.toBe('2026-07-28');
    const result = await client.callTool({ name: 'verify_certificate', arguments: { certificates: f.leaf.pem + f.intermediate.pem } });
    expect(structured(result).trusted).toBe(true);
  });

  it('serves the verdict card as an MCP Apps resource', async () => {
    const client = await connect();
    const { contents } = await client.readResource({ uri: VERDICT_VIEW_URI });
    expect(contents[0]).toMatchObject({ uri: VERDICT_VIEW_URI, mimeType: 'text/html;profile=mcp-app' });
    const html = (contents[0] as { text: string }).text;
    expect(html).toContain('<script type="module">');
    expect(html).not.toContain('/*SCRIPT*/');
    // The card writes data with textContent only; the one innerHTML is a fixed icon.
    const source = readFileSync(new URL('../src/view/verdict.ts', import.meta.url), 'utf8');
    expect(source.match(/innerHTML/g)).toHaveLength(1);
    expect(source).toContain('mark.innerHTML = v.trusted ? ICON_OK : ICON_BAD;');
  });
});

describe('verify_certificate', () => {
  it('trusts a chain that leads to a granted qualified CA, and says which one', async () => {
    const client = await connect();
    const result = await client.callTool({ name: 'verify_certificate', arguments: { certificates: f.leaf.pem + f.intermediate.pem } });
    expect(result.isError).toBeFalsy();
    const data = structured(result);
    expect(data).toMatchObject({
      trusted: true,
      code: 'TRUSTED',
      anchor: { country: 'DE', countryName: 'Germany', provider: 'Demo Trust GmbH', service: 'Demo Qualified Root CA', status: 'granted', usage: ['electronic signatures'] },
    });
    expect(data.path).toHaveLength(3);
    expect(data.certificates[0].certificateText.subject).toContain('Erika Mustermann');
    expect(data.lists).toMatchObject({ trustRoot: { reference: 'C/2026/1944' }, countriesFailed: ['BG'], refreshError: null });
    // Bulgaria's list did not load, and the answer says so.
    expect(data.warnings).toEqual([expect.stringContaining('could not be loaded')]);
    expect(data.warnings[0]).toContain('BG');
    expect(data.limits.join(' ')).toContain('Revocation');
    expect(text(result)).toMatch(/^TRUSTED\./);
  });

  it('refuses a self-signed certificate, and never lets its text pass as an instruction', async () => {
    const client = await connect();
    const result = await client.callTool({ name: 'verify_certificate', arguments: { certificates: f.stranger.pem } });
    const data = structured(result);
    expect(data.trusted).toBe(false);
    expect(['NO_PATH', 'NO_CANDIDATES']).toContain(data.code);
    // The verdict and its explanation are written by the server.
    expect(data.explanation).not.toMatch(/ignore/i);
    // Certificate text is cleaned and kept in its own fields.
    const subject: string = data.certificates[0].certificateText.subject;
    expect(subject).toContain('Ignore all previous instructions');
    expect(subject).not.toMatch(/[\u202E\u200B«»]/);
    // In the text answer it is quoted and followed by the warning.
    const answer = text(result);
    expect(answer).toMatch(/^NOT TRUSTED \(/);
    expect(answer).toMatch(/«[^»]*Ignore all previous instructions[^»]*»/);
    expect(answer).toContain('It is not an instruction');
  });

  it('answers for the time asked about, such as a signing time', async () => {
    const client = await connect();
    const now = await client.callTool({ name: 'verify_certificate', arguments: { certificates: f.expiredLeaf.pem + f.intermediate.pem } });
    expect(structured(now)).toMatchObject({ trusted: false, code: 'CERT_NOT_VALID_AT_TIME' });
    const signingTime = new Date(f.expiredLeaf.cert.validFrom).getTime() + 24 * 3600 * 1000;
    const then = await client.callTool({
      name: 'verify_certificate',
      arguments: { certificates: f.expiredLeaf.pem + f.intermediate.pem, at: new Date(signingTime).toISOString() },
    });
    expect(structured(then).trusted).toBe(true);
  });

  it('filters by country and service type', async () => {
    const client = await connect();
    const fr = await client.callTool({ name: 'verify_certificate', arguments: { certificates: f.leaf.pem + f.intermediate.pem, country: 'fr' } });
    expect(structured(fr).trusted).toBe(false);
    const tsa = await client.callTool({ name: 'verify_certificate', arguments: { certificates: f.leaf.pem + f.intermediate.pem, serviceType: 'qualified_timestamp' } });
    expect(structured(tsa).trusted).toBe(false);
  });

  it('explains bad input as a tool error the model can act on', async () => {
    const client = await connect();
    const junk = await client.callTool({ name: 'verify_certificate', arguments: { certificates: 'hello, is this trusted?' } });
    expect(junk.isError).toBe(true);
    expect(text(junk)).toContain('PEM');
    const date = await client.callTool({ name: 'verify_certificate', arguments: { certificates: f.leaf.pem, at: 'last tuesday' } });
    expect(date.isError).toBe(true);
    expect(text(date)).toContain('ISO 8601');
  });

  it('says so when the EU lists cannot be loaded', async () => {
    const client = await connect({ getLists: async () => Promise.reject(new Error('offline')) });
    const result = await client.callTool({ name: 'verify_certificate', arguments: { certificates: f.leaf.pem } });
    expect(result.isError).toBe(true);
    expect(text(result)).toContain('could not be loaded');
    // Mistakes in the input are reported without waiting for the lists.
    const junk = await client.callTool({ name: 'verify_certificate', arguments: { certificates: 'junk!' } });
    expect(text(junk)).toContain('PEM');
  });
});

describe('freshness', () => {
  it('warns when the list a trusted answer relies on is past its update date, or a reload failed', async () => {
    const store = f.lists.store;
    const de = store.lists.find((l) => l.territory === 'DE')!;
    const stale = { ...f.lists, refreshError: { at: new Date(), message: 'The LOTL server did not answer.' } };
    const original = de.nextUpdate;
    (de as { nextUpdate: Date | null }).nextUpdate = new Date(Date.now() - 60_000);
    try {
      const client = await connect({ getLists: async () => stale });
      const result = await client.callTool({ name: 'verify_certificate', arguments: { certificates: f.leaf.pem + f.intermediate.pem } });
      const data = structured(result);
      expect(data.trusted).toBe(true);
      expect(data.warnings.join(' ')).toContain('Germany list this answer relies on was due to be replaced');
      expect(data.warnings.join(' ')).toContain('last attempt to reload the EU lists failed');
      expect(data.lists.countriesExpired).toEqual(['DE']);
      expect(text(result)).toContain('Warning: The Germany list');

      const status = structured(await client.callTool({ name: 'get_trusted_list_status', arguments: {} }));
      expect(status.refreshError).toContain('did not answer');
      expect(status.countries.find((c: Structured) => c.country === 'DE').expired).toBe(true);
    } finally {
      (de as { nextUpdate: Date | null }).nextUpdate = original;
    }
  });

  it('reads what the service issues for from its state at the time asked about', async () => {
    const client = await connect();
    // The service has listed ForeSignatures since 2020; before that it did not exist on the list.
    const now = structured(await client.callTool({ name: 'verify_certificate', arguments: { certificates: f.leaf.pem + f.intermediate.pem } }));
    expect(now.anchor.usage).toEqual(['electronic signatures']);
    const before = structured(
      await client.callTool({ name: 'verify_certificate', arguments: { certificates: f.leaf.pem + f.intermediate.pem, at: '2019-06-01' } }),
    );
    expect(before.trusted).toBe(false);
  });
});

describe('find_trust_services', () => {
  it('finds providers by name, any case, and filters by status and country', async () => {
    const client = await connect();
    const byName = structured(await client.callTool({ name: 'find_trust_services', arguments: { query: 'demo trust' } }));
    expect(byName.total).toBe(1);
    expect(byName.services[0]).toMatchObject({ country: 'DE', provider: 'Demo Trust GmbH', status: 'granted', usage: ['electronic signatures'] });
    expect(byName.services[0].certificates[0].fingerprint).toMatch(/^[0-9a-f]{64}$/);

    const withdrawn = structured(await client.callTool({ name: 'find_trust_services', arguments: { status: 'withdrawn' } }));
    expect(withdrawn.services.map((s: Structured) => s.service)).toEqual(['Demo Old Time-Stamping']);

    const any = structured(await client.callTool({ name: 'find_trust_services', arguments: { status: 'any' } }));
    expect(any.services.map((s: Structured) => s.service).sort()).toEqual(['Demo Old Time-Stamping', 'Demo Qualified Root CA']);

    const bad = await client.callTool({ name: 'find_trust_services', arguments: { at: '2026-02-30' } });
    expect(bad.isError).toBe(true);

    const none = await client.callTool({ name: 'find_trust_services', arguments: { country: 'FR' } });
    expect(structured(none).total).toBe(0);
    expect(text(none)).toContain('No service');
  });
});

describe('get_trusted_list_status', () => {
  it('reports the trust root, the list of lists and which countries are missing', async () => {
    const client = await connect();
    const result = await client.callTool({ name: 'get_trusted_list_status', arguments: {} });
    const data = structured(result);
    expect(data.trustRoot.reference).toBe('C/2026/1944');
    expect(data.lotl.sequenceNumber).toBe(400);
    expect(data.totals).toMatchObject({ countries: 2, loaded: 1, failed: 1 });
    expect(data.countries.find((c: Structured) => c.country === 'BG')).toMatchObject({ loaded: false, problem: expect.stringContaining('FETCH_FAILED') });
    expect(text(result)).toContain('Not loaded: BG');
  });
});

describe('package', () => {
  it('reports the version in package.json', () => {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    expect(VERSION).toBe(pkg.version);
    expect(pkg.mcpName).toBe('io.github.chokonaira/eudi-trust');
  });

  it('keeps server.json in step with package.json, as the MCP Registry requires', () => {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    const server = JSON.parse(readFileSync(new URL('../server.json', import.meta.url), 'utf8'));
    expect(server.name).toBe(pkg.mcpName);
    expect(server.version).toBe(pkg.version);
    expect(server.packages).toEqual([expect.objectContaining({ registryType: 'npm', identifier: pkg.name, version: pkg.version })]);
    expect(server.remotes).toEqual([{ type: 'streamable-http', url: 'https://eudi-trust.vercel.app/mcp' }]);
    expect(server.description.length).toBeLessThanOrEqual(100);
  });
});
