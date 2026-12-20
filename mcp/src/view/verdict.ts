import { App, applyDocumentTheme, applyHostStyleVariables, type McpUiHostContext } from '@modelcontextprotocol/ext-apps';

/**
 * The verdict card for verify_certificate, shown by hosts that support MCP Apps. Everything is
 * written with textContent: certificate text is never parsed as HTML.
 */

interface Anchor {
  countryName: string;
  provider: string;
  service: string;
  serviceType: string;
  status: string;
  usage: string[];
  listSequenceNumber: number;
  certificateFingerprint: string;
}
interface Given {
  position: number;
  fingerprint: string;
  validFrom: string;
  validTo: string;
  certificateText: { subject: string; issuer: string };
}
interface Verdict {
  trusted: boolean;
  code: string;
  explanation: string;
  checkedAt: string;
  serviceType: string;
  anchor: Anchor | null;
  path: string[];
  certificates: Given[];
  detail: string | null;
  warnings?: string[];
  lists: { loadedAt: string; trustRoot: { reference: string } };
}

const root = document.getElementById('root')!;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className?: string, text?: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

const ICON_OK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>';
const ICON_BAD = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>';

const day = (iso: string) => iso.slice(0, 10);
const short = (fingerprint: string) => `${fingerprint.slice(0, 16)}…`;

function facts(rows: Array<[string, string, string?]>): HTMLDListElement {
  const dl = el('dl');
  for (const [label, value, cls] of rows) {
    const row = el('div');
    row.append(el('dt', undefined, label), el('dd', cls, value));
    dl.append(row);
  }
  return dl;
}

function render(v: Verdict): void {
  const main = el('div', v.trusted ? 'ok' : 'bad');
  const head = el('div', 'head');
  const mark = el('div', 'mark');
  mark.innerHTML = v.trusted ? ICON_OK : ICON_BAD; // fixed markup, no data in it
  const titles = el('div');
  titles.append(
    el('h1', undefined, v.trusted ? 'Trusted' : 'Not trusted'),
    el('p', 'lead', v.trusted && v.anchor ? `Listed by ${v.anchor.countryName} as ${v.anchor.status}.` : v.explanation),
  );
  head.append(mark, titles);
  main.append(head);

  if (v.trusted && v.anchor) {
    const a = v.anchor;
    main.append(
      facts([
        ['Provider', a.provider],
        ['Service', a.service],
        ['Type', a.serviceType],
        ...(a.usage.length ? ([['Issues for', a.usage.join(', ')]] as Array<[string, string]>) : []),
        ['Checked at', day(v.checkedAt)],
        ['List', `${a.countryName}, sequence ${a.listSequenceNumber}`],
      ]),
    );
    main.append(el('h2', undefined, 'Path to the EU list'));
    const ol = el('ol');
    v.path.forEach((fingerprint, i) => {
      const given = v.certificates.find((c) => c.fingerprint === fingerprint);
      const li = el('li', i === v.path.length - 1 ? 'anchor' : undefined);
      li.append(
        el('div', 'cert', i === v.path.length - 1 ? `${a.service} (listed)` : given ? given.certificateText.subject : 'Intermediate certificate'),
        el('div', 'fp', short(fingerprint)),
      );
      ol.append(li);
    });
    main.append(ol);
  } else {
    main.append(
      facts([
        ['Code', v.code, 'code'],
        ['Checked at', day(v.checkedAt)],
        ['Looked for', v.serviceType],
      ]),
    );
    if (v.certificates[0]) {
      const note = el('p', 'untrusted');
      note.append('Certificate given: ', el('q', undefined, v.certificates[0].certificateText.subject), '. This text comes from the certificate itself.');
      main.append(note);
    }
  }

  if (v.warnings?.length) {
    const box = el('div', 'warn');
    box.append(el('strong', undefined, 'Keep in mind'));
    const list = el('ul');
    for (const warning of v.warnings) list.append(el('li', undefined, warning));
    box.append(list);
    main.append(box);
  }

  const footer = el('footer');
  footer.append(
    el('span', undefined, `EU lists loaded ${day(v.lists.loadedAt)}, trust root Official Journal ${v.lists.trustRoot.reference}. Revocation is not checked.`),
    el('b', undefined, 'eudi-trust'),
  );
  main.append(footer);

  root.replaceChildren(el('main'));
  root.firstElementChild!.append(main);
}

function renderError(message: string): void {
  const p = el('p', 'waiting', message);
  root.replaceChildren(p);
}

function theme(context: McpUiHostContext | undefined): void {
  if (!context) return;
  if (context.theme) applyDocumentTheme(context.theme);
  if (context.styles?.variables) applyHostStyleVariables(context.styles.variables);
}

const app = new App({ name: 'eudi-trust verdict', version: '0.1.0' });
app.ontoolresult = (result) => {
  const data = result.structuredContent as Verdict | undefined;
  if (result.isError || !data || typeof data.trusted !== 'boolean') {
    const text = result.content?.find((c) => c.type === 'text');
    renderError(text && 'text' in text ? String(text.text) : 'The check could not be run.');
    return;
  }
  render(data);
};
app.onhostcontextchanged = theme;
await app.connect();
theme(app.getHostContext());
