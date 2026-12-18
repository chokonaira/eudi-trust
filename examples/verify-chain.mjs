// Run: node examples/verify-chain.mjs lotl-signer.pem leaf.pem [intermediate.pem ...]
// lotl-signer.pem: a LOTL signing certificate from the Official Journal notice.
import { readFileSync } from 'node:fs';
import { loadTrustedLists } from 'eudi-trust';

const [signerFile, ...chainFiles] = process.argv.slice(2);
if (!signerFile || chainFiles.length === 0) {
  console.error('Usage: node examples/verify-chain.mjs lotl-signer.pem leaf.pem [intermediate.pem ...]');
  process.exit(2);
}

const store = await loadTrustedLists({ lotlSigners: [readFileSync(signerFile, 'utf8')] });
console.log(`Loaded ${store.lists.length} national lists; ${store.failures.length} failed.`);

const result = await store.verifyChain(chainFiles.map((file) => readFileSync(file, 'utf8')));
console.log(result.trusted ? `Trusted: ${result.anchor.providerName} (${result.anchor.territory})` : `Not trusted: ${result.reason}`);
