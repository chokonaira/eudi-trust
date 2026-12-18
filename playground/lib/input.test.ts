import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { InputError, MAX_CERTIFICATES, oneLine, shortName, splitCertificates } from './input.ts';

const block = (body: string) => `-----BEGIN CERTIFICATE-----\n${body}\n-----END CERTIFICATE-----`;

test('splits PEM blocks in order and ignores text around them', () => {
  const text = `subject=leaf\n${block('AAAA')}\nissuer=ca\n${block('BBBB')}\n`;
  assert.deepEqual(splitCertificates(text), [block('AAAA'), block('BBBB')]);
});

test('accepts one bare base64 certificate', () => {
  assert.deepEqual(splitCertificates('  MIIB\nAAAA  '), ['MIIBAAAA']);
});

test('rejects empty, non-certificate, oversized and overlong input with a message', () => {
  assert.throws(() => splitCertificates('   '), InputError);
  assert.throws(() => splitCertificates('<script>alert(1)</script>'), InputError);
  assert.throws(() => splitCertificates('A'.repeat(70 * 1024)), InputError);
  assert.throws(() => splitCertificates(Array.from({ length: MAX_CERTIFICATES + 1 }, () => block('AAAA')).join('\n')), InputError);
});

test('formats distinguished names', () => {
  const dn = 'C=DE\nO=Example GmbH\nCN=Example CA';
  assert.equal(oneLine(dn), 'C=DE, O=Example GmbH, CN=Example CA');
  assert.equal(shortName(dn), 'Example CA');
  assert.equal(shortName('C=DE\nO=Example GmbH'), 'Example GmbH');
});
