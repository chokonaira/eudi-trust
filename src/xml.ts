import { DOMParser, type Document, type Element, type Node } from '@xmldom/xmldom';
import { TrustError } from './errors.js';

/** Deepest element nesting accepted. Trusted lists nest about 15 levels; this leaves ample room. */
export const MAX_XML_DEPTH = 100;

/** Remove a leading byte order mark, as left by `readFileSync(path, 'utf8')`. */
export function stripBom(xml: string): string {
  return typeof xml === 'string' && xml.charCodeAt(0) === 0xfeff ? xml.slice(1) : xml;
}

/**
 * True when the prolog (before the root element) declares a document type. A DOCTYPE can only
 * appear there, so text that merely mentions one later, for example inside a comment, is fine.
 */
function prologHasDoctype(xml: string): boolean {
  let at = 0;
  for (;;) {
    while (at < xml.length && /\s/.test(xml[at]!)) at++;
    if (xml.startsWith('<?', at)) {
      const end = xml.indexOf('?>', at + 2);
      if (end < 0) return false;
      at = end + 2;
    } else if (xml.startsWith('<!--', at)) {
      const end = xml.indexOf('-->', at + 4);
      if (end < 0) return false;
      at = end + 3;
    } else {
      return /^<!DOCTYPE/i.test(xml.slice(at, at + 9));
    }
  }
}

/** Fail when elements nest deeper than the limit. Iterative, so a hostile document cannot exhaust the stack. */
function checkDepth(doc: Document): void {
  const stack: Array<[Node, number]> = [];
  if (doc.documentElement) stack.push([doc.documentElement, 1]);
  while (stack.length > 0) {
    const [node, depth] = stack.pop()!;
    if (depth > MAX_XML_DEPTH) {
      throw new TrustError('XML_INVALID', `The XML document nests elements more than ${MAX_XML_DEPTH} levels deep.`);
    }
    for (let next = node.firstChild; next; next = next.nextSibling) {
      if (next.nodeType === 1) stack.push([next, depth + 1]);
    }
  }
}

/**
 * Parse XML safely: a size limit in bytes, no DOCTYPE (so no entity expansion), a nesting limit,
 * and every parser error or warning is fatal rather than silently "repaired".
 */
export function parseXml(input: string, maxBytes: number): Document {
  if (typeof input !== 'string') {
    throw new TrustError('XML_INVALID', 'Expected the XML document as a string.');
  }
  const xml = stripBom(input);
  if (Buffer.byteLength(xml, 'utf8') > maxBytes) {
    throw new TrustError('XML_TOO_LARGE', `The XML document is larger than the limit of ${maxBytes} bytes.`);
  }
  if (prologHasDoctype(xml)) {
    throw new TrustError('XML_FORBIDDEN', 'XML with a DOCTYPE or entity declarations is not accepted.');
  }
  const problems: string[] = [];
  let doc: Document;
  try {
    doc = new DOMParser({
      onError: (level, message) => {
        // A replacement character (U+FFFD) is legal XML text; xmldom only warns that the source
        // encoding may have been wrong. Every other warning means malformed markup.
        if (level === 'warning' && message.startsWith('Unicode replacement character')) return;
        problems.push(message);
      },
    }).parseFromString(xml, 'application/xml');
  } catch (error) {
    throw new TrustError('XML_INVALID', 'The XML document could not be parsed.', { cause: error });
  }
  if (problems.length > 0 || !doc.documentElement) {
    throw new TrustError('XML_INVALID', `The XML document could not be parsed: ${problems[0] ?? 'no root element'}.`);
  }
  if (doc.doctype) {
    throw new TrustError('XML_FORBIDDEN', 'XML with a DOCTYPE or entity declarations is not accepted.');
  }
  checkDepth(doc);
  return doc;
}

function isElement(node: Node | null): node is Element {
  return node !== null && node.nodeType === 1;
}

/** The direct child elements of `parent` with this namespace and local name. */
export function children(parent: Element, ns: string, localName: string): Element[] {
  const found: Element[] = [];
  for (let node = parent.firstChild; node; node = node.nextSibling) {
    if (isElement(node) && node.namespaceURI === ns && node.localName === localName) found.push(node);
  }
  return found;
}

export function child(parent: Element, ns: string, localName: string): Element | undefined {
  return children(parent, ns, localName)[0];
}

/** The trimmed text content of an element, or '' when there is none. */
export function text(element: Element | undefined): string {
  return (element?.textContent ?? '').trim();
}

export type { Document, Element };
export type XmlNode = Node;
