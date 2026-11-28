(() => {
  if (!document.body) return {pending: true};
  const stamp = Math.random().toString(36).slice(2, 9);
  const refs = new Map();
  const visible = e => {
    if (!e || !e.getClientRects || !e.getClientRects().length) return false;
    const s = getComputedStyle(e);
    return s.visibility !== 'hidden' && s.display !== 'none';
  };

  const INTERACTIVE_TAGS = new Set(['A', 'BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'SUMMARY', 'DETAILS']);
  const INTERACTIVE_ROLES = new Set([
    'button', 'link', 'tab', 'checkbox', 'switch', 'radio', 'combobox',
    'listbox', 'option', 'slider', 'spinbutton', 'menuitem',
    'menuitemcheckbox', 'menuitemradio', 'treeitem', 'searchbox', 'textbox'
  ]);
  const isInteractive = e => {
    if (e.nodeType !== 1) return false;
    const tag = e.tagName;
    if (tag === 'A' && !e.hasAttribute('href') && !e.hasAttribute('role') && !e.hasAttribute('tabindex')) return false;
    if (INTERACTIVE_TAGS.has(tag)) return true;
    const role = (e.getAttribute('role') || '').toLowerCase();
    if (INTERACTIVE_ROLES.has(role)) return true;
    const ce = e.getAttribute('contenteditable');
    if (ce === '' || ce === 'true' || ce === 'plaintext-only') return true;
    const ti = e.getAttribute('tabindex');
    if (ti !== null && ti !== '-1') return true;
    return false;
  };

  const allNodes = [];
  const walk = root => {
    if (!root) return;
    const children = root.children || [];
    for (let i = 0; i < children.length; i++) {
      const el = children[i];
      allNodes.push(el);
      if (el.shadowRoot) walk(el.shadowRoot);
      walk(el);
    }
  };
  walk(document.body);

  const elements = [];
  const links = [];
  const frames = [];
  const headings = [];

  for (const e of allNodes) {
    const tag = e.tagName;
    if (tag === 'IFRAME') {
      frames.push({src: e.src, title: e.title});
    }
    const role = (e.getAttribute('role') || '').toLowerCase();
    if (/^H[1-6]$/.test(tag) || role === 'heading') {
      if (visible(e)) {
        const level = /^H[1-6]$/.test(tag) ? Number(tag.slice(1)) : (Number(e.getAttribute('aria-level')) || 2);
        const text = (e.innerText || e.textContent || '').trim().slice(0, 200);
        if (text) headings.push({level, text});
      }
    }
    if (tag === 'A' && e.hasAttribute('href') && visible(e) && links.length < 400) {
      links.push({text: (e.innerText || e.textContent || '').trim().slice(0, 160), url: e.href});
    }
    if (elements.length < 1000 && isInteractive(e) && visible(e)) {
      const ref = `${stamp}-${elements.length}`;
      refs.set(ref, e);
      const name = (
        e.getAttribute('aria-label') ||
        e.labels?.[0]?.innerText ||
        (e.isContentEditable ? '' : e.innerText) ||
        e.getAttribute('placeholder') ||
        e.getAttribute('title') ||
        ''
      ).trim().slice(0, 200);
      const item = {
        ref,
        tag: tag.toLowerCase(),
        role: e.getAttribute('role'),
        name,
        type: e.getAttribute('type'),
        href: tag === 'A' ? e.href : null,
        expanded: e.getAttribute('aria-expanded'),
        disabled: !!(e.disabled || e.getAttribute('aria-disabled') === 'true')
      };
      const ce = e.getAttribute('contenteditable');
      if (ce === '' || ce === 'true' || ce === 'plaintext-only') item.contenteditable = true;
      elements.push(item);
    }
  }

  window.__chromiumAuditRefs = refs;
  return {
    url: location.href,
    title: document.title,
    readyState: document.readyState,
    text: document.body.innerText.slice(0, 40000),
    elements,
    links,
    viewport: {width: innerWidth, height: innerHeight},
    horizontal_overflow: document.documentElement.scrollWidth > innerWidth + 1,
    frames,
    headings
  };
})()
