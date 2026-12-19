import pkg from 'eudi-trust/package.json';
import { OFFICIAL_JOURNAL } from '../lib/trust';
import { Playground } from './playground';

const REPO = 'https://github.com/chokonaira/eudi-trust';

export default function Page() {
  return (
    <>
      <header className="bar">
        <a className="wordmark" href={REPO}>
          eudi-trust <span>playground</span>
        </a>
        <nav aria-label="Project">
          <a href={`${REPO}#install`}>Docs</a>
          <a href="https://www.npmjs.com/package/eudi-trust">npm</a>
          <a href={REPO}>GitHub</a>
        </nav>
      </header>

      <main>
        <section className="intro">
          <h1>Is this certificate trusted in the EU?</h1>
          <p>
            Paste a certificate and this page checks it with <a href={REPO}>eudi-trust</a> against the trusted lists every EU and EEA country
            publishes, downloaded and verified live, the way a relying party for the EU Digital Identity Wallet would.
          </p>
        </section>

        <Playground version={pkg.version} />

        <section className="how" aria-labelledby="how-heading">
          <h2 id="how-heading">How this page decides</h2>
          <ol>
            <li>
              Trust starts from the six certificates the European Commission published in the Official Journal,{' '}
              <a href={OFFICIAL_JOURNAL.url}>notice {OFFICIAL_JOURNAL.reference}</a>. The EU list of trusted lists must be signed by one of them,
              or nothing loads.
            </li>
            <li>
              That list names each country&rsquo;s trusted list and the certificates allowed to sign it. Each national list is downloaded and its
              signature checked against exactly those certificates. A country that fails is shown greyed out; the others still work.
            </li>
            <li>
              Your chain is built and checked up to a certificate a matching trust service lists, following RFC 5280: signatures, validity
              dates, CA constraints, path length and algorithm strength. The service&rsquo;s status is taken at the date you ask about.
            </li>
            <li>
              Revocation (CRL and OCSP) is not checked yet, and neither are wallet credentials themselves. The{' '}
              <a href={`${REPO}#what-is-not-covered-yet`}>README lists what is not covered</a>.
            </li>
          </ol>
        </section>
      </main>

      <footer className="foot">
        <p>
          eudi-trust is open source under Apache-2.0. This page&rsquo;s code is in the <a href={`${REPO}/tree/main/playground`}>playground folder</a>
          . Certificates you paste are checked in memory and never stored or logged.
        </p>
      </footer>
    </>
  );
}
