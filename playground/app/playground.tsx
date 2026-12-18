'use client';

import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from 'react';
import type { StatusResponse } from './api/status/route';
import type { VerifyResponse } from './api/verify/route';
import type { CertificateSummary } from '../lib/input';
import { highlightJson, highlightTs } from '../lib/highlight';
import { FAILURE_HELP, countryName, serviceTypeName, statusName } from '../lib/labels';

type ServiceTypeKey = 'caQc' | 'caPkc' | 'tsaQtst' | 'any';
type Tab = 'result' | 'json' | 'code';

const SERVICE_TYPE_OPTIONS: Array<{ key: ServiceTypeKey; label: string; constant: string }> = [
  { key: 'caQc', label: 'Qualified CA (CA/QC)', constant: 'SERVICE_TYPE.caQc' },
  { key: 'caPkc', label: 'Non-qualified CA (CA/PKC)', constant: 'SERVICE_TYPE.caPkc' },
  { key: 'tsaQtst', label: 'Time-stamping (TSA/QTST)', constant: 'SERVICE_TYPE.tsaQtst' },
  { key: 'any', label: 'Any service type', constant: '' },
];

const TABS: Array<{ id: Tab; label: string }> = [
  { id: 'result', label: 'Result' },
  { id: 'json', label: 'Response' },
  { id: 'code', label: 'verify.ts' },
];

/** A self-signed CA made for this page: on no EU list, so it is never trusted. */
const SELF_SIGNED = `-----BEGIN CERTIFICATE-----
MIICAzCCAamgAwIBAgIUDilILpykeihBN3IMO8msiAf2ybEwCgYIKoZIzj0EAwIw
TzELMAkGA1UEBhMCREUxGjAYBgNVBAoMEUV4YW1wbGUgU2hvcCBHbWJIMSQwIgYD
VQQDDBtFeGFtcGxlIFNob3Agc2VsZi1zaWduZWQgQ0EwHhcNMjYxMjE4MjI0OTM2
WhcNMzYxMjE1MjI0OTM2WjBPMQswCQYDVQQGEwJERTEaMBgGA1UECgwRRXhhbXBs
ZSBTaG9wIEdtYkgxJDAiBgNVBAMMG0V4YW1wbGUgU2hvcCBzZWxmLXNpZ25lZCBD
QTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCbVD0qHgQAM6x5KuFvrveAeFWfh
ROQYtmaFzuQDzytvR8Wc1AHCSkdPxM5l94YaPwUSOcy/uDmnzGCdAdghyRmjYzBh
MB0GA1UdDgQWBBSLfdV+45ozqDJ0oVzvvy/GvRqieDAfBgNVHSMEGDAWgBSLfdV+
45ozqDJ0oVzvvy/GvRqieDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIB
BjAKBggqhkjOPQQDAgNIADBFAiAB97bOu1I+rakwuZxPDNHuSBNLVhTqDwq0R3jk
4x/u0QIhAOHsvXF6TC3pd0jfvfg/P5oSr4MxSnN71f/E39GopDJ4
-----END CERTIFICATE-----`;

const dateFormat = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
const timeFormat = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' });

function day(iso: string | null): string {
  return iso ? dateFormat.format(new Date(iso)) : 'not set';
}

function toPem(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  const base64 = btoa(binary).replace(/(.{64})/g, '$1\n');
  return `-----BEGIN CERTIFICATE-----\n${base64.trimEnd()}\n-----END CERTIFICATE-----`;
}

function lineCount(text: string): number {
  return Math.max(1, text.split('\n').length);
}

export function Playground({ version }: { version: string }) {
  const [status, setStatus] = useState<StatusResponse | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);

  const [pem, setPem] = useState('');
  const [serviceType, setServiceType] = useState<ServiceTypeKey>('caQc');
  const [at, setAt] = useState('');
  const [checking, setChecking] = useState(false);
  const [result, setResult] = useState<VerifyResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>('result');
  const [mac, setMac] = useState(false);

  const outputRef = useRef<HTMLDivElement>(null);
  const outputScrollRef = useRef<HTMLDivElement>(null);
  const gutterRef = useRef<HTMLDivElement>(null);
  const tabRefs = useRef<Record<Tab, HTMLButtonElement | null>>({ result: null, json: null, code: null });

  const loadStatus = useCallback(async () => {
    setStatusError(null);
    try {
      const response = await fetch('/api/status');
      const body = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(body.message ?? 'The EU lists could not be loaded right now.');
      setStatus(body);
    } catch (e) {
      setStatusError(e instanceof Error ? e.message : 'The EU lists could not be loaded right now.');
    }
  }, []);

  useEffect(() => {
    void loadStatus();
    setMac(/Mac|iPhone|iPad/.test(navigator.platform));
  }, [loadStatus]);

  const check = useCallback(
    async (text: string, type: ServiceTypeKey = serviceType, when: string = at) => {
      if (text.trim() === '') return;
      setChecking(true);
      setError(null);
      setResult(null);
      try {
        const response = await fetch('/api/verify', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ pem: text, serviceType: type, at: when || undefined }),
        });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(body.message ?? 'The check failed. Try again.');
        setResult(body);
        if (outputScrollRef.current) outputScrollRef.current.scrollTop = 0;
      } catch (e) {
        setError(e instanceof Error && e.message !== 'Failed to fetch' ? e.message : 'The check could not reach the server. Try again.');
      } finally {
        setChecking(false);
        requestAnimationFrame(() => {
          if (window.matchMedia('(max-width: 1023px)').matches) {
            outputRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
          }
        });
      }
    },
    [serviceType, at],
  );

  const loadExample = (text: string) => {
    setPem(text);
    setServiceType('caQc');
    setAt('');
    setTab('result');
    if (gutterRef.current) gutterRef.current.scrollTop = 0;
    void check(text, 'caQc', '');
  };

  const readFile = async (file: File) => {
    if (file.size > 64 * 1024) {
      setError('That file is over 64 KB. A certificate is usually 1 to 3 KB.');
      return;
    }
    const bytes = new Uint8Array(await file.arrayBuffer());
    const text = new TextDecoder().decode(bytes);
    setPem(text.includes('-----BEGIN') ? text : toPem(bytes));
    setResult(null);
    setError(null);
  };

  const onEditorKey = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      void check(pem);
    }
  };

  const onTabKey = (e: KeyboardEvent<HTMLButtonElement>) => {
    const i = TABS.findIndex((t) => t.id === tab);
    let next = -1;
    if (e.key === 'ArrowRight') next = (i + 1) % TABS.length;
    if (e.key === 'ArrowLeft') next = (i - 1 + TABS.length) % TABS.length;
    if (e.key === 'Home') next = 0;
    if (e.key === 'End') next = TABS.length - 1;
    if (next >= 0) {
      e.preventDefault();
      setTab(TABS[next].id);
      tabRefs.current[TABS[next].id]?.focus();
    }
  };

  const verified = status?.countries.filter((c) => c.ok).length ?? 0;
  const selectedCountry = status?.countries.find((c) => c.territory === selected) ?? null;
  const option = SERVICE_TYPE_OPTIONS.find((o) => o.key === serviceType)!;

  const code = useMemo(() => {
    const options: string[] = [];
    if (option.constant) options.push(`  serviceTypes: [${option.constant}],`);
    if (at) options.push(`  at: new Date('${at}T12:00:00Z'),`);
    const call = options.length ? `const result = await store.verifyChain(chain, {\n${options.join('\n')}\n});` : 'const result = await store.verifyChain(chain);';
    return `import { loadTrustedLists, SERVICE_TYPE } from 'eudi-trust';

// The six LOTL signing certificates from the Official Journal, notice ${status?.trustRoot.reference ?? 'C/2026/1944'}
const store = await loadTrustedLists({ lotlSigners: OFFICIAL_JOURNAL_CERTIFICATES });

// chain: your certificate first, then any intermediate CAs (PEM, DER or X509Certificate)
${call}

if (result.trusted) {
  console.log(result.anchor.territory, result.anchor.providerName);
} else {
  console.log(result.code, result.reason);
}`;
  }, [option, at, status]);

  const json = useMemo(() => (result ? highlightJson(result) : null), [result]);

  return (
    <>
      <section className="lists" aria-labelledby="lists-heading">
        <h2 id="lists-heading" className="visually-hidden">
          National trusted lists, live
        </h2>
        <ul
          className="countries"
          aria-busy={!status && !statusError}
          style={{ '--half': Math.ceil((status?.countries.length ?? 30) / 2) } as CSSProperties}
        >
          {status
            ? status.countries.map((c) => (
                <li key={c.territory}>
                  <button
                    type="button"
                    className={`country ${c.ok ? 'ok' : 'failed'}`}
                    aria-pressed={selected === c.territory}
                    aria-label={`${countryName(c.territory)}, ${c.ok ? 'list verified' : 'list not loaded'}`}
                    title={countryName(c.territory)}
                    onClick={() => setSelected(selected === c.territory ? null : c.territory)}
                  >
                    {c.territory}
                  </button>
                </li>
              ))
            : Array.from({ length: 30 }, (_, i) => (
                <li key={i}>
                  <span className="country pending" aria-hidden="true" />
                </li>
              ))}
        </ul>
        <p className="lists-summary" aria-live="polite">
          {status ? (
            selectedCountry ? (
              selectedCountry.ok ? (
                <>
                  <strong>{countryName(selectedCountry.territory)}.</strong> List number {selectedCountry.sequenceNumber}, issued{' '}
                  {day(selectedCountry.issued)}, next update due by {day(selectedCountry.nextUpdate)}. {selectedCountry.services} trust
                  services, run by {selectedCountry.operator}.
                </>
              ) : (
                <>
                  <strong>{countryName(selectedCountry.territory)}.</strong> Not loaded this time ({selectedCountry.code}): {selectedCountry.message}{' '}
                  Every other country still works.
                </>
              )
            ) : (
              <>
                <strong>
                  {verified} of {status.countries.length} national lists
                </strong>{' '}
                downloaded and their signatures verified at {timeFormat.format(new Date(status.loadedAt))} UTC, with{' '}
                {status.services.toLocaleString('en-GB')} trust services. Tap a country to see its list.
              </>
            )
          ) : statusError ? (
            <>
              {statusError}{' '}
              <button type="button" className="text-button" onClick={() => void loadStatus()}>
                Try again
              </button>
            </>
          ) : (
            <span className="loading">Downloading the EU list of trusted lists and every national list, then verifying their signatures. The first load takes up to half a minute.</span>
          )}
        </p>
      </section>

      <section className="ide" aria-label="Sandbox">
        <div className="examples">
          <span className="examples-label" id="examples-label">
            Examples
          </span>
          <ul aria-labelledby="examples-label">
            {status
              ? status.samples.map((s) => (
                  <li key={s.territory}>
                    <button type="button" onClick={() => loadExample(s.pem)} disabled={checking}>
                      <span className="flag">{s.territory}</span>
                      {s.provider}
                    </button>
                  </li>
                ))
              : [0, 1, 2].map((i) => (
                  <li key={i}>
                    <span className="example-placeholder" aria-hidden="true" />
                  </li>
                ))}
            <li>
              <button type="button" onClick={() => loadExample(SELF_SIGNED)} disabled={checking}>
                <span className="flag none">–</span>
                Self-signed, on no list
              </button>
            </li>
          </ul>
        </div>

        <div className="panes">
          <form
            className="pane editor-pane"
            onSubmit={(e) => {
              e.preventDefault();
              void check(pem);
            }}
          >
            <div className="tabbar">
              <span className="tab active">
                <span className="file-dot pem" aria-hidden="true" />
                chain.pem
              </span>
              <label className="open-file">
                <input
                  type="file"
                  accept=".pem,.crt,.cer,.der,application/x-x509-ca-cert,application/pkix-cert"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (file) void readFile(file);
                    e.target.value = '';
                  }}
                />
                Open file
              </label>
            </div>
            <div className="editor">
              <div className="gutter" ref={gutterRef} aria-hidden="true">
                {Array.from({ length: lineCount(pem) }, (_, i) => (
                  <span key={i}>{i + 1}</span>
                ))}
              </div>
              <label htmlFor="pem" className="visually-hidden">
                Certificate chain, PEM or base64, your certificate first
              </label>
              <textarea
                id="pem"
                value={pem}
                onChange={(e) => setPem(e.target.value)}
                onScroll={(e) => {
                  if (gutterRef.current) gutterRef.current.scrollTop = e.currentTarget.scrollTop;
                }}
                onKeyDown={onEditorKey}
                onDragOver={(e) => e.preventDefault()}
                onDrop={(e) => {
                  e.preventDefault();
                  const file = e.dataTransfer.files[0];
                  if (file) void readFile(file);
                }}
                placeholder={'Paste your certificate here,\nthen any intermediate CAs.\n\n-----BEGIN CERTIFICATE-----\nMIIF…\n-----END CERTIFICATE-----\n\nOr open or drop a file,\nor pick an example above.'}
                spellCheck={false}
                autoCapitalize="off"
                autoCorrect="off"
                autoComplete="off"
                wrap="off"
              />
            </div>
            <div className="controls">
              <div className="control">
                <label htmlFor="type">Trust service type</label>
                <select id="type" value={serviceType} onChange={(e) => setServiceType(e.target.value as ServiceTypeKey)}>
                  {SERVICE_TYPE_OPTIONS.map((o) => (
                    <option key={o.key} value={o.key}>
                      {o.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="control">
                <label htmlFor="at">Check at</label>
                <div className="date">
                  <input id="at" type="date" value={at} min="2000-01-01" max="2099-12-31" onChange={(e) => setAt(e.target.value)} />
                  {at ? (
                    <button type="button" className="text-button" onClick={() => setAt('')}>
                      Now
                    </button>
                  ) : null}
                </div>
              </div>
              <button type="submit" className="run" disabled={checking || pem.trim() === ''}>
                <svg viewBox="0 0 16 16" aria-hidden="true">
                  <path d="M4 2.5v11l9-5.5z" />
                </svg>
                {checking ? 'Checking…' : 'Run check'}
                <kbd className="shortcut">{mac ? '⌘ Enter' : 'Ctrl Enter'}</kbd>
              </button>
            </div>
          </form>

          <div className="pane output-pane" ref={outputRef}>
            <div className="tabbar" role="tablist" aria-label="Output">
              {TABS.map((t) => (
                <button
                  key={t.id}
                  ref={(el) => {
                    tabRefs.current[t.id] = el;
                  }}
                  type="button"
                  role="tab"
                  id={`tab-${t.id}`}
                  aria-selected={tab === t.id}
                  aria-controls={`panel-${t.id}`}
                  tabIndex={tab === t.id ? 0 : -1}
                  className={`tab ${tab === t.id ? 'active' : ''}`}
                  onClick={() => setTab(t.id)}
                  onKeyDown={onTabKey}
                >
                  <span className={`file-dot ${t.id}`} aria-hidden="true" />
                  {t.label}
                </button>
              ))}
            </div>
            <div className="output" ref={outputScrollRef} role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`} aria-live="polite" aria-busy={checking}>
              {tab === 'result' ? (
                error ? (
                  <Verdict kind="error" title="Could not check">
                    <p className="lead">{error}</p>
                  </Verdict>
                ) : result ? (
                  <ResultView result={result} />
                ) : (
                  <Empty checking={checking} loadingLists={!status && !statusError} />
                )
              ) : tab === 'json' ? (
                json ? (
                  <CodeView text={json.text} nodes={json.nodes} label="Response JSON" />
                ) : (
                  <p className="muted pad">Run a check to see the JSON the API returns.</p>
                )
              ) : (
                <CodeView text={code} nodes={highlightTs(code)} label="TypeScript" />
              )}
            </div>
          </div>
        </div>

        <div className="statusbar">
          <span>eudi-trust {version}</span>
          <span>{status ? `${verified}/${status.countries.length} lists verified` : statusError ? 'Lists unavailable' : 'Loading lists…'}</span>
          {status?.lotl ? <span className="wide-only">LOTL #{status.lotl.sequenceNumber}</span> : null}
          <span className="push">{checking ? 'Running…' : result ? `Checked in ${result.ms < 1 ? 'under 1' : result.ms} ms` : 'Ready'}</span>
        </div>
      </section>
    </>
  );
}

function Empty({ checking, loadingLists }: { checking: boolean; loadingLists: boolean }) {
  if (checking) {
    return <p className="muted pad loading">{loadingLists ? 'Waiting for the EU lists to finish loading…' : 'Checking…'}</p>;
  }
  return (
    <div className="empty">
      <p>Run a check and the answer appears here.</p>
      <ul>
        <li>Trusted: the country, trust service provider and service your certificate chains up to, its status, and the full path.</li>
        <li>Not trusted: the reason code your own code would get, and what it means.</li>
      </ul>
    </div>
  );
}

function Verdict({ kind, title, children }: { kind: 'trusted' | 'refused' | 'error'; title: string; children: ReactNode }) {
  return (
    <div className={`verdict ${kind}`}>
      <div className="verdict-head">
        <svg className="mark" viewBox="0 0 40 40" aria-hidden="true">
          {kind === 'trusted' ? (
            <>
              <rect width="40" height="40" rx="8" fill="#003399" />
              <path d="M11 20.5l6 6 12-13" fill="none" stroke="#FFCC00" strokeWidth="4" strokeLinecap="round" strokeLinejoin="round" />
            </>
          ) : (
            <>
              <rect width="40" height="40" rx="8" fill={kind === 'refused' ? '#C72E2E' : '#5A5A5A'} />
              <path d="M14 14l12 12M26 14L14 26" fill="none" stroke="#fff" strokeWidth="4" strokeLinecap="round" />
            </>
          )}
        </svg>
        <h2>{title}</h2>
      </div>
      {children}
    </div>
  );
}

function Facts({ rows }: { rows: Array<[string, ReactNode, string?]> }) {
  return (
    <dl className="facts">
      {rows.map(([label, value, cls]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd className={cls}>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Path({ certificates, roles }: { certificates: CertificateSummary[]; roles?: string[] }) {
  return (
    <ol className="path">
      {certificates.map((c, i) => (
        <li key={c.fingerprint + i} className={roles && i === certificates.length - 1 ? 'anchor' : undefined}>
          {roles ? <p className="role">{roles[i]}</p> : null}
          <p className="subject">{c.name}</p>
          <p className="detail dn">{c.subject}</p>
          <p className="detail">Issued by {c.issuerName}</p>
          <p className="detail">
            Valid {day(c.validFrom)} to {day(c.validTo)}
          </p>
          <p className="detail mono" title={c.fingerprint}>
            SHA-256 {c.fingerprint.slice(0, 20)}…
          </p>
        </li>
      ))}
    </ol>
  );
}

function ResultView({ result }: { result: VerifyResponse }) {
  if (result.trusted) {
    const a = result.anchor;
    const roles = result.path.map((_, i) =>
      i === result.path.length - 1 ? `Listed by ${countryName(a.territory)}` : i === 0 ? 'Your certificate' : 'Intermediate CA',
    );
    return (
      <Verdict kind="trusted" title="Trusted">
        <p className="lead">
          It chains up to a certificate that {countryName(a.territory)} lists for {a.providerName}, with status {statusName(a.status).toLowerCase()} on{' '}
          {day(result.checkedAt)}.
        </p>
        <Facts
          rows={[
            ['Country', countryName(a.territory)],
            ['Provider', a.providerName],
            ['Service', a.serviceName],
            ['Type', serviceTypeName(a.serviceType)],
            ['Status', statusName(a.status)],
            ['Trusted list', `Number ${a.listSequenceNumber}, next update due by ${day(a.listNextUpdate)}`],
          ]}
        />
        <h3>Path</h3>
        <Path certificates={result.path} roles={roles} />
      </Verdict>
    );
  }
  return (
    <Verdict kind="refused" title="Not trusted">
      <p className="lead">{FAILURE_HELP[result.code] ?? result.reason}</p>
      <Facts
        rows={[
          ['Code', result.code, 'mono code-value'],
          ['Reason', result.reason],
          ['Checked at', day(result.checkedAt)],
        ]}
      />
      <h3>What you pasted</h3>
      <Path certificates={result.certificates} />
    </Verdict>
  );
}

function CodeView({ text, nodes, label }: { text: string; nodes: ReactNode[]; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="codeview">
      <button
        type="button"
        className="copy"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(text);
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
          } catch {
            setCopied(false);
          }
        }}
        aria-label={`Copy ${label}`}
      >
        {copied ? 'Copied' : 'Copy'}
      </button>
      <div className="code-scroll">
        <div className="gutter static" aria-hidden="true">
          {Array.from({ length: lineCount(text) }, (_, i) => (
            <span key={i}>{i + 1}</span>
          ))}
        </div>
        <pre>
          <code>{nodes}</code>
        </pre>
      </div>
    </div>
  );
}
