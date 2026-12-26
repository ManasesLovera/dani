---
name: xss
description: Reflected, stored and DOM XSS: contexts, sinks, sanitizers, CSP and proof
category: vuln
tags: xss, cross-site-scripting, dom-xss, csp, sanitizer, owasp-a03
triggers: xss, cross-site scripting, script injection, dom, innerhtml, sanitizer, csp, javascript
---

# Cross-site scripting

Goal: show untrusted input reaches a browser as executable script or markup.

Checklist:
- Map contexts: HTML body, attribute value, URL attribute (`href`/`src`), JavaScript string, CSS, SVG/MathML, JSON embedded in HTML.
- Source: grep for raw sinks (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, `setTimeout` with string, `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`, `{{{ }}}` unescaped templates).
- Check sanitizers and allowlists: DOMPurify config, URL scheme checks (`javascript:`, `data:`, `vbscript:`), attribute names, template-engine escaping, React/Angular/Vue escape flags (`bypassSecurityTrustHtml`).
- Framework pitfalls: server-side rendering hydration mismatches, client-side routers taking `location.hash` into HTML, markdown rendering with raw HTML enabled.
- Test with unique inert markers first (a string that changes DOM), then a benign alert/console marker or a fetch to your listener. Never use payloads that steal cookies or data from real users.
- Stored XSS: inject into profile/comment/support fields, log viewers and admin dashboards; check whether the value is sanitized on input, storage or render.
- CSP is mitigation, not a fix: note if inline scripts are blocked and whether JSONP/uploaded JS angle-brackets are allowed.

Evidence:
- Positive: a screenshot/DOM snapshot or response showing unescaped executable markup, with the exact input field and URL; browser console marker is enough.
- Negative control: HTML-escaped or attribute-encoded input stays text, and a sanitized safe subset renders without executing.
- Record authentication/role needed, whether input persists, and CSP/header context.

Common false positives:
- Input reflected with full HTML encoding; verify the browser executes it, not just that the server echoes it.
- A payload executed only in a dev console or via a browser extension.
- Content-Type `text/plain` or CSP blocking; report the exec condition honestly.

Severity: stored XSS in an admin or multi-user flow is high; self-reflected XSS requiring a victim to click a crafted link is medium; DOM XSS depends on reachability. State prerequisites.
