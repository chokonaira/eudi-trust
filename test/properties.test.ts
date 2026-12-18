import { beforeAll, describe, expect, it } from 'vitest';
import * as fc from 'fast-check';
import { verifyTrustedList } from '../src/load.js';
import { verifyEnvelopedSignature } from '../src/signature.js';
import { parseCertificate } from '../src/certificates.js';
import { TrustError } from '../src/errors.js';
import { DEFAULTS } from '../src/constants.js';
import { NOW, identity, listXml, sign, type Identity } from './helpers.js';

// Property-based tests: fast-check generates many inputs, and on a failure it prints the seed
// and the smallest input that still fails, so the case can be replayed.

let signer: Identity;
let signed: string;

beforeAll(async () => {
  signer = await identity({ subject: 'CN=Property signer' });
  signed = sign(listXml({ providers: [{ name: 'P', services: [{ certs: [signer.certB64] }] }] }), signer);
});

function failsWithTrustError(run: () => unknown): boolean {
  try {
    run();
    return false;
  } catch (error) {
    return error instanceof TrustError;
  }
}

describe('properties', () => {
  it('rejects any string that is not a signed list, always with a TrustError', () => {
    fc.assert(
      fc.property(fc.string({ maxLength: 2000 }), (input) => {
        expect(failsWithTrustError(() => verifyEnvelopedSignature(input, [signer.cert], { maxBytes: DEFAULTS.maxBytes, allowSha1: false }))).toBe(true);
      }),
      { numRuns: 300 },
    );
  });

  it('never accepts a list with text inserted into it unless the signed content is unchanged', () => {
    const original = verifyTrustedList(signed, [signer.cert], { now: NOW });
    fc.assert(
      fc.property(fc.nat({ max: signed.length }), fc.string({ minLength: 1, maxLength: 40 }), (at, text) => {
        const input = signed.slice(0, at) + text + signed.slice(at);
        try {
          expect(verifyTrustedList(input, [signer.cert], { now: NOW })).toEqual(original);
        } catch (error) {
          if (!(error instanceof TrustError)) throw error;
        }
      }),
      { numRuns: 300 },
    );
  });

  it('turns any bytes or text that are not a certificate into CERTIFICATE_INVALID', () => {
    fc.assert(
      fc.property(fc.oneof(fc.uint8Array({ maxLength: 1500 }), fc.string({ maxLength: 1500 })), (input) => {
        try {
          parseCertificate(input);
          return false;
        } catch (error) {
          return error instanceof TrustError && error.code === 'CERTIFICATE_INVALID';
        }
      }),
      { numRuns: 300 },
    );
  });
});
