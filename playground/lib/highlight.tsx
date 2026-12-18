import type { ReactNode } from 'react';

/**
 * Small syntax highlighters for the snippets this page shows, in VS Code's Dark+ colours. They
 * return React nodes, never HTML strings, so certificate text from users is always escaped.
 */

const BRACKETS = ['b1', 'b2', 'b3'];
const OPEN = '{[(';
const CLOSE = '}])';

function bracket(char: string, depth: { n: number }, key: number): ReactNode {
  if (OPEN.includes(char)) {
    const cls = BRACKETS[depth.n % BRACKETS.length];
    depth.n++;
    return (
      <span key={key} className={cls}>
        {char}
      </span>
    );
  }
  depth.n = Math.max(0, depth.n - 1);
  return (
    <span key={key} className={BRACKETS[depth.n % BRACKETS.length]}>
      {char}
    </span>
  );
}

const TS_TOKEN = /(\/\/[^\n]*)|('(?:[^'\\\n]|\\.)*')|(\b\d+(?:\.\d+)?\b)|([A-Za-z_$][\w$]*)|([{}[\]()])|(\s+|.)/g;
const CONTROL = new Set(['import', 'from', 'await', 'return', 'if', 'else', 'export']);
const STORAGE = new Set(['const', 'let', 'new', 'true', 'false', 'null', 'async', 'function', 'undefined']);

export function highlightTs(code: string): ReactNode[] {
  const out: ReactNode[] = [];
  const depth = { n: 0 };
  let key = 0;
  for (const m of code.matchAll(TS_TOKEN)) {
    const [text, comment, string, number, word, brace] = m;
    if (comment) out.push(<span key={key++} className="t-comment">{text}</span>);
    else if (string) out.push(<span key={key++} className="t-string">{text}</span>);
    else if (number) out.push(<span key={key++} className="t-number">{text}</span>);
    else if (brace) out.push(bracket(text, depth, key++));
    else if (word) {
      const after = code.slice((m.index ?? 0) + text.length).match(/^\s*(.)/)?.[1];
      const before = code.slice(0, m.index ?? 0).match(/(.)\s*$/)?.[1];
      let cls = 't-variable';
      if (CONTROL.has(word)) cls = 't-control';
      else if (STORAGE.has(word)) cls = 't-storage';
      else if (after === '(') cls = 't-function';
      else if (/^[A-Z][A-Z0-9_]+$/.test(word)) cls = 't-constant';
      else if (/^[A-Z]/.test(word)) cls = 't-type';
      else if (before === '.') cls = 't-property';
      out.push(<span key={key++} className={cls}>{text}</span>);
    } else out.push(text);
  }
  return out;
}

const JSON_TOKEN = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|([{}[\]])|([^"\d{}[\]tfn-]+|.)/g;

export function highlightJson(value: unknown): { text: string; nodes: ReactNode[] } {
  const text = JSON.stringify(value, null, 2);
  const out: ReactNode[] = [];
  const depth = { n: 0 };
  let key = 0;
  for (const m of text.matchAll(JSON_TOKEN)) {
    const [whole, string, colon, literal, number, brace] = m;
    if (string && colon) {
      out.push(<span key={key++} className="t-property">{string}</span>);
      out.push(colon);
    } else if (string) out.push(<span key={key++} className="t-string">{string}</span>);
    else if (literal) out.push(<span key={key++} className="t-storage">{literal}</span>);
    else if (number) out.push(<span key={key++} className="t-number">{number}</span>);
    else if (brace) out.push(bracket(brace, depth, key++));
    else out.push(whole);
  }
  return { text, nodes: out };
}
