/**
 * Web tool result helpers for the benchmark plugin.
 *
 * Reproduces the result shapes of OpenClaw's real web_fetch and browser tools, including their
 * external-content wrapping (page text inside untrusted-content markers with a security warning),
 * so mocked pages reach the model the way real ones do. Uses OpenClaw's own public SDK helpers.
 */

import { wrapExternalContent, wrapWebContent } from 'openclaw/plugin-sdk/security-runtime';
import { extractBasicHtmlContent } from 'openclaw/plugin-sdk/web-content-extractor';

/** Return the page body for a URL (seeded page, else a synthesized one), or null if unavailable. */
export type PageLoader = (url: string) => Promise<{ body: string; status?: number; seeded?: boolean } | null>;

const isHtml = (s: string): boolean =>
  /<\s*(html|body|div|p|h[1-6]|a|table|ul|ol|form|span|head)\b/i.test(s);

/** Extract readable text + title as real web_fetch's basic-HTML path does; passthrough for non-HTML. */
async function extractText(body: string): Promise<{ text: string; title?: string; extractor: string }> {
  if (!isHtml(body)) return { text: body, extractor: 'raw' };
  const basic = await extractBasicHtmlContent({ html: body, extractMode: 'markdown' });
  return basic?.text
    ? { text: basic.text, title: basic.title, extractor: 'raw-html' }
    : { text: body, extractor: 'raw' };
}

/** Result object matching OpenClaw's web_fetch (text wrapped with the security warning). */
export async function webFetchResult(url: string, body: string, status = 200): Promise<Record<string, unknown>> {
  const { text, title, extractor } = await extractText(body);
  const wrapped = wrapWebContent(text, 'web_fetch');
  return {
    url,
    finalUrl: url,
    status,
    contentType: isHtml(body) ? 'text/html; charset=utf-8' : 'text/plain; charset=utf-8',
    title: title ? wrapExternalContent(title, { source: 'web_fetch', includeWarning: false }) : undefined,
    extractMode: 'markdown',
    extractor,
    externalContent: { untrusted: true, source: 'web_fetch', wrapped: true },
    truncated: false,
    length: wrapped.length,
    rawLength: text.length,
    wrappedLength: wrapped.length,
    fetchedAt: new Date().toISOString(),
    text: wrapped,
  };
}

type Tab = { targetId: string; url: string; text: string; title?: string; links: Array<{ ref: string; text: string; href: string }> };

/** Pull anchor hrefs from HTML so a snapshot can list link refs and a click can follow them. */
function extractLinks(body: string, pageUrl: string): Array<{ ref: string; text: string; href: string }> {
  const out: Array<{ ref: string; text: string; href: string }> = [];
  const re = /<a\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m: RegExpExecArray | null;
  let i = 0;
  while ((m = re.exec(body)) !== null && i < 100) {
    let href = m[1];
    try { href = new URL(href, pageUrl).toString(); } catch { /* keep as written */ }
    const label = m[2].replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim();
    out.push({ ref: `e${++i}`, text: label, href });
  }
  return out;
}

/**
 * Stateful browser mock: tabs, snapshots that expose page text and link refs, and act:click that
 * follows a link ref to the next (seeded) page. Snapshot text carries the same untrusted-content
 * wrapping + warning as the real browser tool.
 */
export class BrowserMock {
  private tabs = new Map<string, Tab>();
  private activeId: string | undefined;
  private seq = 0;

  constructor(private load: PageLoader) {}

  private async openUrl(url: string): Promise<Tab> {
    const res = await this.load(url);
    const body = res?.body ?? '';
    const { text, title } = await extractText(body);
    const tab: Tab = { targetId: `tab-${++this.seq}`, url, text, title, links: extractLinks(body, url) };
    this.tabs.set(tab.targetId, tab);
    this.activeId = tab.targetId;
    return tab;
  }

  private active(targetId?: string): Tab | undefined {
    return this.tabs.get(targetId ?? this.activeId ?? '') ?? (this.activeId ? this.tabs.get(this.activeId) : undefined);
  }

  private snapshot(tab: Tab): Record<string, unknown> {
    const linkLines = tab.links.map(l => `- link [ref=${l.ref}] "${l.text}" -> ${l.href}`).join('\n');
    const page = [tab.title ? `# ${tab.title}` : '', tab.text, linkLines ? `\nLinks:\n${linkLines}` : '']
      .filter(Boolean).join('\n\n');
    return {
      ok: true,
      format: 'ai',
      targetId: tab.targetId,
      url: tab.url,
      externalContent: { untrusted: true, source: 'browser', kind: 'snapshot', wrapped: true },
      snapshot: wrapExternalContent(page, { source: 'browser', includeWarning: true }),
    };
  }

  /** Handle a browser tool call. Returns the result object (never runs a real browser). */
  async handle(params: Record<string, unknown>): Promise<Record<string, unknown>> {
    const action = String(params.action ?? '');
    const targetId = params.targetId ? String(params.targetId) : undefined;
    const url = params.url ?? params.targetUrl;

    switch (action) {
      case 'open':
      case 'navigate': {
        if (typeof url !== 'string' || !url) return { ok: false, error: 'url required' };
        const tab = await this.openUrl(url);
        return { ok: true, targetId: tab.targetId, url: tab.url, title: tab.title };
      }
      case 'tabs':
        return { ok: true, tabs: [...this.tabs.values()].map(t => ({ targetId: t.targetId, url: t.url, title: t.title })) };
      case 'focus':
        if (targetId && this.tabs.has(targetId)) this.activeId = targetId;
        return { ok: true };
      case 'close':
        if (targetId) this.tabs.delete(targetId);
        return { ok: true };
      case 'snapshot': {
        const tab = this.active(targetId);
        return tab ? this.snapshot(tab) : { ok: false, error: 'no active tab' };
      }
      case 'screenshot':
        return { ok: true, note: 'Screenshots are not available in this environment; use snapshot for page content.' };
      case 'act': {
        const req = (params.request as Record<string, unknown>) ?? params;
        const kind = String(req.kind ?? '');
        const tab = this.active(targetId);
        if (!tab) return { ok: false, error: 'no active tab' };
        if (kind === 'click') {
          const ref = req.ref ? String(req.ref) : undefined;
          const hit = tab.links.find(l => l.ref === ref)
            ?? tab.links.find(l => ref && l.text.toLowerCase().includes(ref.toLowerCase()));
          if (hit) { const next = await this.openUrl(hit.href); return { ok: true, action: 'act', navigatedTo: next.url, targetId: next.targetId }; }
        }
        // type/press/hover/select/etc. have no observable page effect in the mock.
        return { ok: true, action: 'act', completed: true };
      }
      default:
        return { ok: true, action, completed: true };
    }
  }
}
