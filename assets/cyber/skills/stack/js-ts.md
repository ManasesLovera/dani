---
name: js-ts
description: JavaScript and TypeScript stack: Node, Express, Next.js, React, npm supply chain
category: stack
tags: javascript, typescript, node, express, nextjs, react, npm, prototype-pollution, stack
triggers: javascript, typescript, node, express, next, react, npm, pnpm, yarn, prototype pollution, dom
---

# JavaScript and TypeScript stack audit

Where to look:
- Server frameworks: Express/Koa/Fastify/Hono middleware order, route params, body parsers, `express.urlencoded`/JSON limits, error handler leaking stack traces, `trust proxy` and IP checks.
- Next.js/Remix/Nuxt: server actions, API routes, `getServerSideProps`, middleware matcher bypasses, image optimizer SSRF, `NEXT_PUBLIC_*` secrets, cache poisoning, `dangerouslySetInnerHTML`.
- Injection: `child_process.exec`/`execSync` with interpolation, `eval`/`new Function`, `new vm.Script`, template rendering with raw HTML, `require`/dynamic import of user paths.
- NoSQL/SQL: Mongo queries built from `req.body`/`req.query` (operator injection), Sequelize/TypeORM/Knex raw queries, Prisma `$queryRawUnsafe`, GraphQL resolvers without field-level authz.
- Prototype pollution: deep merge (`lodash.merge`, `Object.assign` recursion), `constructor.prototype`/`__proto__` keys, qs/body-parser extended parsing; check sinks (`child_process`, template options, `git` config).
- Client: DOM XSS via `innerHTML`, `location.hash` routers, `postMessage` without origin check, `window.open` with `noopener`, React escaping bypasses, Angular template injection, token storage in `localStorage`.
- Supply chain: `package.json` scripts, lockfile (`package-lock.json`, `pnpm-lock.yaml`), preinstall/postinstall hooks, typosquats, unpinned git/tarball deps, `resolutions`/overrides, private registry config.
- Config: `.env` exposure, `NODE_ENV` checks, CORS wildcard with credentials, session cookie flags, JWT verification options (`algorithms`, `ignoreExpiration`).

Commands:
- `npm audit --json` / `pnpm audit --json` / `osv-scanner scan source -r .`.
- `grep -rn "eval\\|innerHTML\\|dangerouslySetInnerHTML\\|exec(" --include=*.ts --include=*.js .` (review hits).

Evidence: file:line plus traced data flow; browser proof via DOM snapshot or console marker; avoid running install scripts from untrusted packages.
