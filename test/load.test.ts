import { beforeAll, describe, expect, it } from 'vitest';
import { fetchText, loadTrustedLists } from '../src/load.js';
import { EU_LOTL_URL } from '../src/constants.js';
import { TrustError } from '../src/errors.js';
import { NOW, fakeFetch, identity, listXml, sign, type Identity } from './helpers.js';

let lotlSigner: Identity;
let deSigner: Identity;
let frSigner: Identity;
let stranger: Identity;
let ca: Identity;

const DE = 'https://tl.example.test/de.xml';
const FR = 'https://tl.example.test/fr.xml';
const AT = 'https://tl.example.test/at.xml';

beforeAll(async () => {
  lotlSigner = await identity({ subject: 'CN=EU LOTL signer', kind: 'rsa' });
  deSigner = await identity({ subject: 'CN=DE signer' });
  frSigner = await identity({ subject: 'CN=FR signer' });
  stranger = await identity({ subject: 'CN=Stranger' });
  ca = await identity({ subject: 'CN=DE QC CA', ca: true });
});

function lotl(extra: { nextUpdate?: string } = {}) {
  return sign(
    listXml({
      territory: 'EU',
      type: 'http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists',
      nextUpdate: extra.nextUpdate,
      pointers: [
        { location: EU_LOTL_URL, territory: 'EU', type: 'http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists', signers: [lotlSigner.certB64] },
        { location: DE, territory: 'DE', signers: [deSigner.certB64] },
        { location: 'https://tl.example.test/de.pdf', territory: 'DE', mimeType: 'application/pdf', signers: [deSigner.certB64] },
        { location: FR, territory: 'FR', signers: [frSigner.certB64] },
        { location: AT, territory: 'AT', signers: [] },
      ],
    }),
    lotlSigner,
  );
}

const de = () => sign(listXml({ territory: 'DE', providers: [{ name: 'DE Trust', services: [{ certs: [ca.certB64] }] }] }), deSigner);

describe('loadTrustedLists', () => {
  it('loads the LOTL and every XML list it points to, verifying each against its own signers', async () => {
    const calls: string[] = [];
    const store = await loadTrustedLists({
      lotlSigners: [lotlSigner.certPem],
      fetch: fakeFetch({ [EU_LOTL_URL]: lotl(), [DE]: de(), [FR]: sign(listXml({ territory: 'FR' }), frSigner) }, calls),
      now: NOW,
    });
    expect(store.lotl?.territory).toBe('EU');
    expect(store.lists.map((l) => l.territory).sort()).toEqual(['DE', 'FR']);
    expect(store.allServices()).toHaveLength(1);
    // PDF copies and the LOTL's pointer to itself are not fetched.
    expect(calls).not.toContain('https://tl.example.test/de.pdf');
    expect(calls.filter((c) => c === EU_LOTL_URL)).toHaveLength(1);
    // AT has no signer certificate in the LOTL, so it is refused without being fetched.
    expect(calls).not.toContain(AT);
    expect(store.failures).toEqual([expect.objectContaining({ territory: 'AT', code: 'SIGNATURE_UNTRUSTED' })]);
  });

  it('loads only the territories asked for', async () => {
    const calls: string[] = [];
    const store = await loadTrustedLists({
      lotlSigners: [lotlSigner.certPem],
      fetch: fakeFetch({ [EU_LOTL_URL]: lotl(), [DE]: de() }, calls),
      territories: ['de'],
      now: NOW,
    });
    expect(store.lists.map((l) => l.territory)).toEqual(['DE']);
    expect(store.failures).toEqual([]);
    expect(calls).toEqual([EU_LOTL_URL, DE]);
  });

  it('records a national list signed by the wrong key as a failure and keeps the others', async () => {
    const store = await loadTrustedLists({
      lotlSigners: [lotlSigner.certPem],
      fetch: fakeFetch({ [EU_LOTL_URL]: lotl(), [DE]: de(), [FR]: sign(listXml({ territory: 'FR' }), stranger) }),
      territories: ['DE', 'FR'],
      now: NOW,
    });
    expect(store.lists.map((l) => l.territory)).toEqual(['DE']);
    expect(store.failures).toEqual([expect.objectContaining({ territory: 'FR', code: 'SIGNATURE_UNTRUSTED' })]);
  });

  it('refuses a national list that claims another territory', async () => {
    const store = await loadTrustedLists({
      lotlSigners: [lotlSigner.certPem],
      fetch: fakeFetch({ [EU_LOTL_URL]: lotl(), [FR]: sign(listXml({ territory: 'DE' }), frSigner) }),
      territories: ['FR'],
      now: NOW,
    });
    expect(store.failures).toEqual([expect.objectContaining({ territory: 'FR', code: 'LIST_MISMATCH' })]);
  });

  it('records an unreachable or expired national list', async () => {
    const store = await loadTrustedLists({
      lotlSigners: [lotlSigner.certPem],
      fetch: fakeFetch({ [EU_LOTL_URL]: lotl(), [DE]: sign(listXml({ territory: 'DE', nextUpdate: '2026-01-01T00:00:00Z' }), deSigner) }),
      territories: ['DE', 'FR'],
      now: NOW,
    });
    const codes = Object.fromEntries(store.failures.map((f) => [f.territory, f.code]));
    expect(codes).toEqual({ DE: 'LIST_EXPIRED', FR: 'FETCH_FAILED' });
  });

  it('fails as a whole when the LOTL cannot be trusted, fetched or is out of date', async () => {
    await expect(
      loadTrustedLists({ lotlSigners: [stranger.certPem], fetch: fakeFetch({ [EU_LOTL_URL]: lotl() }), now: NOW }),
    ).rejects.toMatchObject({ code: 'SIGNATURE_UNTRUSTED' });
    await expect(loadTrustedLists({ lotlSigners: [lotlSigner.certPem], fetch: fakeFetch({}), now: NOW })).rejects.toMatchObject({
      code: 'FETCH_FAILED',
    });
    await expect(
      loadTrustedLists({
        lotlSigners: [lotlSigner.certPem],
        fetch: fakeFetch({ [EU_LOTL_URL]: lotl({ nextUpdate: '2026-11-01T00:00:00Z' }) }),
        now: NOW,
      }),
    ).rejects.toMatchObject({ code: 'LIST_EXPIRED' });
  });

  it('requires the LOTL signer certificates', async () => {
    await expect(loadTrustedLists({ lotlSigners: [] })).rejects.toMatchObject({ code: 'OPTIONS_INVALID' });
    await expect(loadTrustedLists(undefined as never)).rejects.toMatchObject({ code: 'OPTIONS_INVALID' });
  });
});

describe('fetchText', () => {
  const ok = (body: string, headers: Record<string, string> = {}) => async () => new Response(body, { status: 200, headers });

  it('returns the body', async () => {
    expect(await fetchText('https://x.test/a', ok('hello'), 1000, 100)).toBe('hello');
  });

  it('refuses other schemes and bad URLs', async () => {
    await expect(fetchText('file:///etc/passwd', ok('x'), 1000, 100)).rejects.toMatchObject({ code: 'FETCH_FAILED' });
    await expect(fetchText('not a url', ok('x'), 1000, 100)).rejects.toMatchObject({ code: 'FETCH_FAILED' });
  });

  it('stops reading past the size limit, with or without a Content-Length', async () => {
    await expect(fetchText('https://x.test/a', ok('x'.repeat(200)), 1000, 100)).rejects.toMatchObject({ code: 'XML_TOO_LARGE' });
    await expect(fetchText('https://x.test/a', ok('x', { 'content-length': '5000' }), 1000, 100)).rejects.toMatchObject({
      code: 'XML_TOO_LARGE',
    });
  });

  it('reports HTTP errors, network errors and timeouts as FETCH_FAILED', async () => {
    await expect(fetchText('https://x.test/a', async () => new Response('', { status: 500 }), 1000, 100)).rejects.toMatchObject({
      code: 'FETCH_FAILED',
    });
    const failing = async () => {
      throw new TypeError('network down');
    };
    await expect(fetchText('https://x.test/a', failing, 1000, 100)).rejects.toBeInstanceOf(TrustError);
    await expect(fetchText('https://x.test/a', failing, 1000, 100)).rejects.toThrow(/network down/);
    const refused = async () => {
      throw new TypeError('fetch failed', { cause: Object.assign(new Error('connect ECONNREFUSED'), { code: 'ECONNREFUSED' }) });
    };
    await expect(fetchText('https://x.test/a', refused, 1000, 100)).rejects.toThrow(/ECONNREFUSED/);
    const slow = (_url: string, init?: { signal?: AbortSignal }) =>
      new Promise<Response>((_resolve, reject) => init?.signal?.addEventListener('abort', () => reject(init.signal?.reason)));
    await expect(fetchText('https://x.test/a', slow, 20, 100)).rejects.toMatchObject({ code: 'FETCH_FAILED' });
    await expect(fetchText('https://x.test/a', slow, 20, 100)).rejects.toThrow(/no response within 20 ms/);
  });
});
