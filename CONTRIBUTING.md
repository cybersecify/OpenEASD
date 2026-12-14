# Contributing to OpenEASD

Thanks for thinking about contributing. OpenEASD is built by a small team
and we genuinely want help. This doc covers how to get in.

## Quickest contribution path: add a new tool

This is the easiest way to make a meaningful PR. The workflow runner is
plugin-based — tools self-register via their Django `AppConfig.tool_meta`
and the registry auto-discovers them. **No core *code* changes** when you
add one (settings + a workflow migration are still needed — see below).

```python
# apps/my_tool/apps.py
from django.apps import AppConfig

class MyToolConfig(AppConfig):
    name = "apps.my_tool"
    label = "my_tool"
    verbose_name = "My Tool"
    tool_meta = {
        "label": "My Tool",
        "runner": "apps.my_tool.scanner.run_my_tool",
        "phase": 8,
        "phase_group": "Network Exposure",
        "requires": ["naabu"],          # tools that must run before yours
        "produces_findings": True,      # False = produces assets, not findings
        "active": True,                 # False only if it never contacts the target (passive)
    }
```

Then drop in `models.py` (empty), `collector.py` (run the binary / make
the probe), `analyzer.py` (parse results → build Finding or asset rows),
and `scanner.py` (thin orchestrator: `collect → analyze → save`). Add `"apps.my_tool"` to `INSTALLED_APPS` in `openeasd/settings/base.py`; the
tool then appears in the workflow editor. To make it run in the default Full
Scan, add a data migration under `apps/core/engine/workflows/migrations/`
(`tests/unit/test_default_workflow.py` fails CI otherwise). Also update
README.md and CHANGELOG.md. Set `"active"` correctly: passive tools use only
public/third-party data and need no `DomainAuthorization`.

Look at `apps/web_checker/` or `apps/ssh_checker/` for working examples
of the five-file pattern (`apps.py`, `models.py`, `collector.py`,
`analyzer.py`, `scanner.py` — plus the standard `__init__.py` Python
package marker; `apps/web_checker/` also shows the optional `verify.py`). `apps/subfinder/` is a good asset-producing example
(`produces_findings: False`).

### Phase numbers

Phases are sequential integers 1–13 matching the pipeline order in `CLAUDE.md`. Pick the phase that correctly places your tool relative to its dependencies. Tools with the same phase number run in parallel. Do **not** use fractional phases (e.g. `3.5`) — use the next integer and renumber if needed.

The `requires` list is advisory — it documents which earlier-phase tools
your tool depends on (e.g. `["subfinder"]` if you read `Subdomain`
rows). Use the tool's `label` value from its `AppConfig`, not the app
path.

### Writing good findings

Every finding your tool emits should be actionable by a security
engineer who has never seen your tool before. Three things matter:

**Severity calibration**

| Severity | When to use |
|---|---|
| `critical` | Immediate exploitation possible with no preconditions (unauthenticated RCE, full data exposure) |
| `high` | High-impact, straightforward to exploit (subdomain takeover, valid CVE with public PoC, expired TLS) |
| `medium` | Meaningful risk but requires additional conditions (weak cipher suites, missing HSTS, DMARC not enforced) |
| `low` | Defence-in-depth issue, low direct exploitability (informational header leak, SPF ~all vs -all) |
| `info` | Observation only, no exploitability (banner version, open port with no known CVEs) |

When in doubt, go one severity lower rather than one higher — alert
fatigue from over-reported highs is worse than under-reporting a medium.

**Description**

Explain *why this is a problem* for this specific target. Avoid generic
CVE copy-paste. One or two sentences is enough:

```
# Good
"blog.example.com resolves to an unclaimed Heroku dyno. An attacker who
registers that dyno name can serve arbitrary content under your subdomain,
including credential phishing pages that inherit its TLS certificate."

# Too generic
"Subdomain takeover vulnerabilities allow attackers to take control of subdomains."
```

**Remediation**

Tell the operator exactly what to do, not just that something is wrong:

```
# Good
"Remove the CNAME record for blog.example.com or reclaim the Heroku dyno
at old-app.herokuapp.com. Verify by running: dig CNAME blog.example.com"

# Too vague
"Fix the subdomain configuration."
```

Store tool-specific data (CVE IDs, cipher names, service fingerprints,
raw tool output) in the `extra` JSONField — not in the description text.
This keeps the description human-readable and makes the raw data
queryable.

**Common field mistakes to avoid**

- `extra=` not `extras=` — the JSONField is named `extra` (no `s`)
- `port=` takes a `Port` FK instance, not an integer — store the integer in `extra["port_number"]` (`Finding.port_number` is a read-only property over it)
- `url=` takes a `URL` FK instance from `apps.core.data.web_assets`

### Required tests for new tool PRs

Every tool app needs a `tests/unit/test_<tool>.py`. PRs without tests
will be asked to add them before merge. Cover at minimum:

**Collector**
- Empty input returns `[]`
- Binary tools: missing binary raises `ToolBinaryMissing`, timeout raises `ToolTimeout`
  (the runner records a failed step and the scan completes as `partial`)
- Passive / HTTP / DNS tools: network errors, timeouts and bad JSON return `[]` and never raise
- Non-zero exit code is logged and output is still parsed
- Happy path: valid output returns parsed records

**Analyzer**
- Empty records returns `[]`
- Record that should not produce a finding (e.g. `vulnerable=False`) is skipped
- Happy path: correct finding fields (`source`, `check_type`, `severity`, `title`, `extra`)
- Deduplication works if your tool can emit duplicate records

**Scanner**
- No assets to scan returns `[]` without calling the binary
- Happy path: findings are persisted to DB and returned

Use `@pytest.mark.django_db` for tests that touch the database.
See `tests/unit/test_ssh_checker.py` or
`tests/unit/test_takeover_check.py` as reference.

## Other ways to help

- **Bug reports.** Open an issue using the "Bug report" template — exact
  reproducer + version (image tag or git SHA) + what you ran.
- **Feature requests.** Use the "Feature request" template. Tell us the
  problem first, the solution second.
- **Docs.** README/CHANGELOG/CLAUDE.md fixes are welcome PRs. Typo fixes
  go straight in; structural rewrites — open an issue first so we can
  agree on direction before you write.
- **UI tweaks.** The UI is server-rendered Django in `apps/mvp` (plain views +
  templates + HTMX partials, vendored Bulma/HTMX, session auth). There is no
  Node/npm toolchain or build step. Add a view test in `tests/unit/test_mvp_views.py`.
- **Tests.** See `uv run pytest tests/ --ignore=tests/unit/test_domain_security.py`
  for the current count; raising it always helps. `tests/unit/test_<thing>.py` matches the app it
  tests.

## What to grep first (avoid re-discovery)

- `CLAUDE.md` — project conventions, architecture rules, gotchas. Read
  this before opening a non-trivial PR.
- `CHANGELOG.md` — explains *why* recent changes were made, not just what.
- `apps/core/engine/workflows/registry.py` — the auto-registration plumbing.
- `apps/core/data/findings/models.py` — the unified Finding model every
  tool writes to.
- `docs/06-coding.md` — coding conventions; `apps/mvp/views.py` — the UI.

## What to expect from us

OpenEASD is free, MIT licensed, and maintained on a best effort basis around
client work. That means triage and review run in bursts, not continuously. A
few days of silence on an issue or a PR is normal and is not a signal that
nobody wants your work.

Two practical consequences worth knowing before you invest time:

- **Ask before starting on anything large.** Comment on the issue and say what
  you plan to do. We will tell you if it is still wanted. Issues can go stale
  when the code underneath them changes, and we would rather catch that in a
  comment than after you have written the patch.
- **There are no deadlines here, in either direction.** Take the time you need.
  Equally, do not expect a same day review.

If an issue has been quiet for a while and you want to know whether it is still
live, just ask in the thread. That is always a welcome question.

## Fork and contribute

OpenEASD uses a fork-based workflow for external contributors — you won't
have write access to the main repo, so work happens in your fork.

```bash
# 1. Fork the repo on GitHub (click "Fork" top-right)

# 2. Clone your fork
git clone https://github.com/<your-username>/OpenEASD.git
cd OpenEASD

# 3. Add the upstream remote so you can stay in sync
git remote add upstream https://github.com/cybersecify/OpenEASD.git

# 4. Before starting work, sync your fork's main with upstream
git fetch upstream
git checkout main
git merge upstream/main

# 5. Create a branch
git checkout -b feat/my-feature   # or fix/my-fix

# 6. Push to your fork and open a PR against cybersecify/OpenEASD main
git push origin feat/my-feature
```

Maintainers with write access can branch directly on the main repo — same
branch naming rules apply. Branch from `main` per CLAUDE.md; never commit to `main`.

## Development setup

OpenEASD runs on **PostgreSQL** (SQLite is no longer supported — the DBOS
durable-execution engine keeps its checkpoint tables in a `dbos` schema in
the same database). Start a local Postgres first, e.g.:

```bash
docker run -d --name openeasd-db -p 5432:5432 \
  -e POSTGRES_DB=openeasd -e POSTGRES_USER=openeasd -e POSTGRES_PASSWORD=openeasd \
  postgres:17-alpine
# then point the app at it (or set DATABASE_URL):
export DB_HOST=localhost DB_PORT=5432 DB_NAME=openeasd DB_USER=openeasd DB_PASSWORD=openeasd
```

```bash
# Install Python deps (uv handles the lockfile)
uv sync --group dev

# Run migrations
uv run manage.py migrate

# Quickest: Django (:8001) + DBOS worker together (`just dev` is identical)
make dev

# Or manually in two terminals:
# Terminal 1 — Django (serves the UI)
uv run manage.py runserver 8001

# Terminal 2 — DBOS worker (required for scans to execute; needs PostgreSQL running)
uv run manage.py dbos_worker
```

The app runs at `http://localhost:8001`. There is no frontend build step or
Node dependency. A fresh local DB has no user — create one with `make createsuperuser`
(the `admin` / `admin` bootstrap account with a forced password change exists
only in the Docker entrypoints).

External tools (`subfinder`, `dnsx`, `naabu`, `httpx`, `katana`, `nuclei`,
`amass`, `nmap`) need to be on `PATH`. Easiest install is the
ProjectDiscovery `pdtm` (`pdtm -i subfinder,dnsx,naabu,httpx,katana,nuclei`)
plus `brew install nmap` and `go install github.com/owasp-amass/amass/v4/...@master`.
See CLAUDE.md "External binary tools" for the full list; `uv run manage.py verify_tools`
checks what is installed.

## Tests before you push

```bash
# Fast suite (excludes slow real-network DNS tests)
uv run pytest tests/ --ignore=tests/unit/test_domain_security.py

# Or the whole CI gate locally: ruff + pytest (80% coverage) + bandit + pip-audit
just ci
```

CI runs the same checks (ruff, pytest with an 80% coverage gate against a
Postgres service, bandit, pip-audit); a PR blocks if any fail. If your change
touches a tool collector, add or update `tests/unit/test_<tool>.py`. If it
touches a UI view, add a case to `tests/unit/test_mvp_views.py`.

## Commit messages

Use the most specific prefix that fits:

| Prefix | When to use |
|---|---|
| `feat:` | New user-facing feature |
| `fix:` | Bug fix |
| `docs:` | Documentation only (README, CHANGELOG, CONTRIBUTING) |
| `ci:` | GitHub Actions, CI config, Dockerfile, dependabot |
| `chore:` | Deps, tooling, config — no behavior change |
| `test:` | Tests only — no production code change |

Examples:

```
feat: add nuclei_network tool for non-web protocol vuln scanning
fix: findings_count no longer counts asset rows as findings
docs: update CONTRIBUTING with fork workflow
ci: pin actions/setup-python to v6
chore: bump django 5.2.16 → 5.2.17
test: add missing collector timeout case to test_ssh_checker
```

Body explains the *why*, not just the what — see existing commits for
the format. Scope is optional: `fix(runner): ...` is fine if it helps
locate the change.

### DCO — sign off your commits

OpenEASD uses the [Developer Certificate of Origin (DCO)](https://developercertificate.org/)
to confirm you have the right to submit your contribution under the
MIT License. Add a `Signed-off-by` line to every commit:

```bash
git commit -s -m "fix: correct TLS severity mapping"
# produces: Signed-off-by: Your Name <you@example.com>
```

If you forgot to sign off past commits before opening the PR, fix them with:

```bash
git rebase HEAD~<n> --signoff
git push --force-with-lease
```

Maintainers will ask you to add sign-offs before merging if they're missing.

## Code style

- Python: follow what's there. We use Django 5.2 LTS idioms. **`ruff check` runs
  in CI** (config in `pyproject.toml [tool.ruff]`, rules E/F/W with line-length
  deferred) — run `uv run ruff check apps/ openeasd/ tests/` before pushing, or
  `uv run ruff check --fix` to auto-fix. No line-reflow formatter is enforced
  yet, so please don't reformat unrelated lines in your PR.
- Templates: Django templates + HTMX partials, vendored Bulma; no Node/JS
  build, so keep JS to the vendored HTMX plus minimal inline.
- Comments: only when the *why* is non-obvious. Don't restate the code.
- Don't introduce new dependencies in a small PR — flag it in the
  description and we'll talk through it.

## Security issues

**Do not open a public issue for security vulnerabilities.** See
[SECURITY.md](SECURITY.md) for the private reporting channel (GitHub
PVR preferred, `contact@cybersecify.com` as fallback).

## License

By contributing, you agree your contribution is licensed under the
[MIT License](LICENSE) — same as the rest of the project.

## Code of Conduct

Be reasonable. Don't be a jerk in issues, PRs, or discussions. We'll
adopt the Contributor Covenant 2.1 if anything needs formal arbitration
— for now, common sense.
