'use client';

import { useEffect, useState } from 'react';

/** Adds copy buttons to code blocks and marks the section you are reading in the contents list. */
export function DocsEnhancer() {
  useEffect(() => {
    const blocks = Array.from(document.querySelectorAll<HTMLElement>('.prose .code'));
    for (const block of blocks) {
      if (block.querySelector('.copy')) continue;
      const button = document.createElement('button');
      button.type = 'button';
      button.className = 'copy';
      button.textContent = 'Copy';
      button.setAttribute('aria-label', 'Copy code');
      button.addEventListener('click', async () => {
        const code = block.querySelector('code')?.textContent ?? '';
        try {
          await navigator.clipboard.writeText(code);
          button.textContent = 'Copied';
        } catch {
          button.textContent = 'Press Ctrl+C';
        }
        window.setTimeout(() => (button.textContent = 'Copy'), 1600);
      });
      block.appendChild(button);
    }

    const links = new Map<string, HTMLAnchorElement[]>();
    for (const link of Array.from(document.querySelectorAll<HTMLAnchorElement>('.toc a[href^="#"]'))) {
      const id = link.hash.slice(1);
      links.set(id, [...(links.get(id) ?? []), link]);
    }
    const headings = Array.from(document.querySelectorAll<HTMLElement>('.prose h2[id], .prose h3[id]'));
    if (!headings.length || !('IntersectionObserver' in window)) return;

    const mark = (id: string) => {
      for (const [key, anchors] of links) {
        for (const anchor of anchors) {
          if (key === id) anchor.setAttribute('aria-current', 'true');
          else anchor.removeAttribute('aria-current');
        }
      }
    };

    const visible = new Set<string>();
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) visible.add(entry.target.id);
          else visible.delete(entry.target.id);
        }
        const current = headings.find((h) => visible.has(h.id));
        if (current) mark(current.id);
      },
      { rootMargin: '0px 0px -70% 0px' },
    );
    for (const heading of headings) observer.observe(heading);
    return () => observer.disconnect();
  }, []);

  return null;
}

/** A one-line command or URL with a copy button. */
export function CopyLine({ text }: { text: string }) {
  const [label, setLabel] = useState('Copy');
  return (
    <div className="copy-line">
      <code>{text}</code>
      <button
        type="button"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(text);
            setLabel('Copied');
          } catch {
            setLabel('Press Ctrl+C');
          }
          window.setTimeout(() => setLabel('Copy'), 1600);
        }}
      >
        {label}
      </button>
    </div>
  );
}
