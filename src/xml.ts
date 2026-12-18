import { DOMParser, type Document, type Element, type Node } from '@xmldom/xmldom';
import { TrustError } from './errors.js';

/**
 * Parse XML safely: a size limit, no DOCTYPE (so no entity expansion), and any
 * parser error is fatal rather than silently "repaired".
 */
export function parseXml(xml: string, maxBytes: number): Document {
  if (typeof xml !== 'string') {
    throw new TrustError('XML_INVALID', 'Expected the XML document as a string.');
  }
  if (Buffer.byteLength(xml, 'utf8') > maxBytes) {
    throw new TrustError('XML_TOO_LARGE', `The XML document is larger than the limit of ${maxBytes} bytes.`);
  }
  if (/<!DOCTYPE/i.test(xml) || /<!ENTITY/i.test(xml)) {
    throw new TrustError('XML_FORBIDDEN', 'XML with a DOCTYPE or entity declarations is not accepted.');
  }
  const problems: string[] = [];
  let doc: Document;
  try {
    doc = new DOMParser({
      onError: (level, message) => {
        if (level !== 'warning') problems.push(message);
      },
    }).parseFromString(xml, 'application/xml');
  } catch (error) {
    throw new TrustError('XML_INVALID', 'The XML document could not be parsed.', { cause: error });
  }
  if (problems.length > 0 || !doc.documentElement) {
    throw new TrustError('XML_INVALID', `The XML document could not be parsed: ${problems[0] ?? 'no root element'}.`);
  }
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
