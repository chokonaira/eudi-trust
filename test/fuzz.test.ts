import { beforeAll, describe, expect, it } from 'vitest';
import { verifyTrustedList } from '../src/load.js';
import { parseCertificate } from '../src/certificates.js';
import { TrustError } from '../src/errors.js';
import { NOW, identity, listXml, sign, type Identity } from './helpers.js';

/** A small deterministic random generator, so a failure can be replayed. */
function random(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

let signer: Identity;
let signed: string;

beforeAll(async () => {
  signer = await identity({ subject: 'CN=Fuzz signer' });
  signed = sign(listXml({ providers: [{ name: 'P', services: [{ certs: [signer.certB64] }] }] }), signer);
});

function mutate(input: string, next: () => number): string {
  const pick = (n: number) => Math.floor(next() * n);
  const at = pick(input.length);
  switch (pick(5)) {
    case 0:
      return input.slice(0, at) + String.fromCharCode(32 + pick(95)) + input.slice(at + 1);
    case 1:
      return input.slice(0, at) + input.slice(at + 1 + pick(20));
    case 2:
      return input.slice(0, at) + ['<', '>', '&', '"', '<!--', ']]>', '\u0000', '<x>'][pick(8)] + input.slice(at);
    case 3:
      return input.slice(0, at);
    default: {
      const from = pick(input.length);
      return input.slice(0, at) + input.slice(from, from + pick(200)) + input.slice(at);
    }
  }
}

describe('fuzzing', () => {
  it('never accepts a changed list, and fails only with TrustError', () => {
    const next = random(20261218);
    const original = verifyTrustedList(signed, [signer.cert], { now: NOW });
    for (let i = 0; i < 400; i++) {
      const input = mutate(signed, next);
      try {
        const list = verifyTrustedList(input, [signer.cert], { now: NOW });
        // A change can only pass if it did not touch what was signed (such as whitespace
        // outside the root element); the content read must then be identical.
        expect(list).toEqual(original);
      } catch (error) {
        if (!(error instanceof TrustError)) throw new Error(`Iteration ${i} threw a non-TrustError: ${String(error)}`);
      }
    }
  });

  it('parseCertificate fails only with TrustError on random input', () => {
    const next = random(7);
    for (let i = 0; i < 300; i++) {
      const length = Math.floor(next() * 400);
      const bytes = Uint8Array.from({ length }, () => Math.floor(next() * 256));
      for (const input of [bytes, Buffer.from(bytes).toString('base64'), `-----BEGIN CERTIFICATE-----\n${Buffer.from(bytes).toString('base64')}\n-----END CERTIFICATE-----`]) {
        try {
          parseCertificate(input);
        } catch (error) {
          expect(error).toBeInstanceOf(TrustError);
        }
      }
    }
  });
});
