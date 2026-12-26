---
name: python
description: Python stack: Django, Flask, FastAPI, serialization, templating, pip supply chain
category: stack
tags: python, django, flask, fastapi, pip, pickle, jinja, stack
triggers: python, django, flask, fastapi, pip, poetry, uv, pickle, yaml, jinja, sqlalchemy
---

# Python stack audit

Where to look:
- Frameworks: Django views/forms/DRF serializers and permissions, Flask/FastAPI routes and dependencies, middleware, debug mode (`DEBUG=True`), `ALLOWED_HOSTS`, CORS and CSRF configuration, session cookie flags, SECRET_KEY leakage.
- Injection: raw SQL (`cursor.execute(f...)`, `.raw`, `.extra`), shell (`os.system`, `subprocess.*(shell=True)`, `commands`), `eval`/`exec`, `compile`, dynamic import.
- Serialization: `pickle`, `cPickle`, `marshal`, `shelve`, `dill`, `yaml.load` without `SafeLoader`, `jsonpickle`, `jsonpickle`/`pandas.read_pickle`; XML `lxml`/`ElementTree` XXE, `tarfile.extractall`/`zipfile.extractall` traversal (Python version dependent).
- Templates: Jinja2 `render_template_string`, `autoescape=False`, Django `|safe`/`mark_safe`, Mako, user-controlled template paths.
- Files: `os.path.join` with absolute second arg, `send_file`/`FileResponse` traversal, `open()` with user path, upload filenames, temp file permissions.
- Auth/crypto: `hashlib.md5/sha1` for passwords, `random` for tokens (use `secrets`), JWT `algorithms` not pinned, `requests` certificate verification disabled, SSRF via `requests.get(user_url)`.
- Supply chain: `requirements.txt` without pins/hashes, `pyproject.toml`, `setup.py` install hooks, `pip`/`poetry`/`uv` lockfiles, `pip-audit`/`osv-scanner`.

Commands:
- `pip-audit -r requirements.txt` or `osv-scanner scan source -r .`; `semgrep` with Django/Flask rules if local.
- `grep -rn "shell=True\\|yaml.load\\|pickle.loads\\|eval(\\|exec(" --include=*.py .`.

Checklist: check middleware and dependency injection for auth on every route; verify ORM used parameterized; review settings for debug and exposed SECRET_KEY; check DEBUG error pages for stack traces and SQL.
