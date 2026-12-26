---
name: injection-template
description: Server-side template and expression-language injection (SSTI/EL/SpEL/OGNL)
category: vuln
tags: injection, ssti, template-injection, el-injection, expression, owasp-a03
triggers: template injection, ssti, jinja, handlebars, twig, freemarker, sprig, el, spel, ognl
---

# Template and expression injection

Goal: show user input is evaluated by a template engine or expression language.

Checklist:
- Identify the engine and version: Jinja2, Twig, Mako, Freemarker, Velocity, Pebble, Handlebars, EJS, Pug, Thymeleaf/SpEL, OGNL, MVEL, JSP EL, Razor, Go templates.
- Source: search for user input concatenated into templates (`render_template_string`, `from_string`, `compile`, `Template(...)`, `render` with request fields), or user-controlled templates.
- Probe with arithmetic or string markers appropriate to the engine (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, `*{7*7}`), then engine-specific syntax to identify it.
- Stay non-destructive: evaluate arithmetic, read a harmless value such as a config key or the engine name, or write a temp marker file only if needed to prove code execution. Never read credentials or run shells unless the engagement explicitly asks for maximum impact.
- Evaluate sandbox escape claims in source; many engines restrict dangerous classes. Verify the actual restricted mode.
- Distinguish client-side template rendering (Angular/Vue/React) from server-side; client-side is evaluated in a victim browser.

Evidence:
- Positive: input produces the computed result (e.g. `49`) or a rendered server-only value, repeatable and context-specific.
- Negative control: literal text is escaped/rendered as data and an inert engine delimiter does not evaluate.
- Save the payload, engine identification steps and exact affected parameter.

Common false positives:
- Client-side reactivity that computes the expression in the responder's browser; that is DOM XSS territory.
- Placeholder substitution that never evaluates expressions; verify with engine-specific operators.
- A literal `7*7` echoed back; show computed output or a side effect.

Severity: SSTI with code execution is critical; engine expression evaluation that reflects environment data is high; engine identification alone is informational until impact is shown.
