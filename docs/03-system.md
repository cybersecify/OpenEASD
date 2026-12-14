# OpenEASD — Architecture & Design

> **Audience:** engineers. For product requirements see [01-prd.md](01-prd.md).
> For the domain model in DDD terms (ubiquitous language, aggregates, events)
> see [02-domain.md](02-domain.md) — this doc is its structural/implementation counterpart.
> For engineering decisions see [DECISIONS.md](DECISIONS.md).
> Reading order + full doc index: [CLAUDE.md](../CLAUDE.md).
> **`CLAUDE.md` (repo root) is the authoritative, exhaustive reference** —
> full tool/endpoint/test tables live there. This doc is the standalone
> architecture overview; where it abbreviates, CLAUDE.md is the source of truth.

---

## North star (D-017)

OpenEASD is a **domain-centric, API-driven EASM backend with DBOS-based durable
orchestration, a configurable security pipeline, normalized tool outputs, and a
UI-agnostic data model.** Governing rule: **the backend stores facts,
relationships, execution state, and normalized results; the UI decides how those
facts are presented.**

- **Entities are independent, joined by a relationship graph — not nested:**
  `Scan discovers Asset` · `Scan generates Finding` · `Finding affects Asset` ·
  `Tool produces Finding` · `Finding promoted to Issue`. No fixed
  `Scan→Finding→Asset` (or `Asset→Finding→Scan`) hierarchy — that would bake one UI
  perspective into the schema.
- **Two layers:** a **raw, scan-scoped** layer (`ScanSession`, per-scan assets +
  findings) = execution state/provenance, prunable + idempotent; and a
  **persistent, domain-centric fact** layer (`asset_inventory.Asset`, `Issue`) =
  the canonical cross-scan truth + the relationship graph. Raw rows feed the
  persistent layer at finalize.
- **Execution structured separately:** `UI/service layer ↕ DBOS workflow → pipeline → tools →
  normalized data`.
- **UI perspectives** (scan-/asset-/finding-/issue-centric) are views over the
  same backend and free to change. One backend already serves three of them.

Full rationale + the dev order (entities → pipeline → API+DBOS → normalize →
vertical slices → UI last) in [DECISIONS.md §D-017](DECISIONS.md#d-017--architecture-north-star-domain-centric-api-driven-ui-agnostic).

### Flow

How a fact enters the system and comes back out. Execution, domain, and
presentation run in their own lanes and meet only through stored facts.

```
 ① WRITE / TRIGGER                          ② EXECUTE (durable, resumable)
 ┌─────────────────────────┐                ┌───────────────────────────────────────┐
 │ producer:               │  create        │ DBOS run_scan workflow (worker tier)    │
 │  • mvp scan_start view  │  ScanSession   │   └─ Pipeline — 13 phases, fixed order  │
 │  • scheduler cron       │ ─── + ────────►│        └─ Tools (per phase)             │
 │  • AI agent             │  enqueue       │             normalize → write rows      │
 └─────────────────────────┘  (redirects)   │             (never call each other)     │
        ▲                                    └───────────────────┬─────────────────────┘
        │                                                        │ writes
        │                                                        ▼
        │                                   ╔═════════════════════════════════════════╗
        │                                   ║ RAW, SCAN-SCOPED LAYER                   ║
        │                                   ║ per-scan Finding + Subdomain/IP/Port/URL ║
        │                                   ║ "what this run saw" — provenance,        ║
        │                                   ║ prunable (retention), idempotent (resume)║
        │                                   ╚════════════════════╤════════════════════╝
        │                                                        │ ③ PROMOTE (at _finalize_session)
        │                                                        ▼  rollup + relationships
        │                                   ╔═════════════════════════════════════════╗
        │                                   ║ PERSISTENT, DOMAIN-CENTRIC FACT LAYER    ║
        │                                   ║   Asset (inventory, deduped per domain)  ║
        │                                   ║   Issue (triage persists across scans)   ║
        │                                   ║ relationship graph (independent entities)║
        │                                   ║   Scan ─discovers→ Asset                 ║
        │                                   ║   Scan ─generates→ Finding               ║
        │                                   ║   Finding ─affects→ Asset                ║
        │                                   ║   Finding ─promoted to→ Issue            ║
        │                                   ║ + deltas · exposure · AI triage · alerts ║
        │                                   ╚════════════════════╤════════════════════╝
        │                                                        │ ④ READ (traverse the graph)
        │         the SAME backend, queried per perspective      ▼
   ┌────┴───────────────── service layer (read per perspective) ───────────────────────────┐
   │  scan reads → scan-centric   asset reads → asset-centric   issue reads → finding/issue-centric   …    │
   └────────────────────────────────────────────────┬──────────────────────────────────────────┘
                                                     ▼
                            UI decides PRESENTATION only (the server-rendered `apps/mvp` UI, or any future client)
                            new perspective = new read + view, NO schema change
```

**The rule the diagram encodes:** the backend stores **facts, relationships,
execution state, and normalized results**; the UI decides **how they're presented**.
Raw scan rows are execution/provenance; the domain-centric layer is the canonical
cross-scan truth. ⑤ *Lifecycle:* triage lives on `Issue` so it survives scans;
retention prunes the raw layer without losing the domain story; a new tool just
writes normalized rows and the graph + every perspective pick it up for free.

---

## System Overview

3-tier view (the single image collapses all three into one container):

```
Browser (server-rendered pages, vendored Bulma + HTMX)
       │  Django session cookie
       ▼
web tier — gunicorn (python:3.14-slim image, no scanner binaries)
  ├── apps/mvp plain-Django UI (/)     + must-change-password middleware
  ├── WhiteNoise             (static/)
  ├── Django Admin           (/admin/)
  └── enqueue-only: durably enqueues scans onto the DBOS queue
       │  Django ORM                         │  DBOSClient.enqueue
       ▼                                     ▼
PostgreSQL 17  ◄──────────────────  worker tier — dbos_worker (ubuntu:24.04 image,
  app rows (ORM) + DBOS checkpoints        full scanner matrix, NET_RAW)
  (a `dbos` schema in the same DB)     ├── run_scan_workflow   (@DBOS.workflow; phases = checkpointed @DBOS.step)
                                       ├── ai_triage / agent_step workflows
                                       └── @DBOS.scheduled crons (daily scan, sweeps, watchdog, scan prune)
```

The engine runs in one of two topologies. **Single image (primary MVP deploy):**
one container runs embedded PostgreSQL + gunicorn + the DBOS worker under
`honcho`. **3-tier (privilege-separated / scalable alternative, shown above):**
three containers/workloads: **db** (`postgres:17-alpine`),
**web** (UI + synchronous CSV reports; no scanner binaries, no `NET_RAW`), **worker**
(DBOS durable execution + the scanner binaries; `NET_RAW`). The web tier only
*enqueues* scans; the worker *executes* them. Scans are **durable DBOS workflows**
whose phase groups are checkpointed steps, so a crashed/restarted worker
**resumes** a scan instead of losing it. PostgreSQL holds all shared state (app
data + DBOS checkpoints); there is no SQLite and no Django-Q/APScheduler.

---

## Layers vs. Tiers — two orthogonal axes

OpenEASD is best understood as **4 logical layers** deployable as a **3-tier
topology** (or collapsed into the single image). These are *different axes* — code is organized by layer, runtime is
organized by process — and they deliberately do **not** map 1:1. Keep them
separate: a folder can't "live in the web container," because both containers
import the same codebase and differ only by entrypoint.

### Axis 1 — logical layers (how the CODE is organized, by responsibility)

```
┌─ CONSOLE   presentation: server-rendered `apps/mvp` UI (session auth) + reports(CSV)/insights/notifications/ai
│               apps/mvp (UI) + apps/core/console/{dashboard, insights, reports, notifications, ai, credentials, observability}
├─ ENGINE    orchestration: durable scan execution + dynamic workflow runner
│               apps/core/engine/{scans, workflows, durable, scheduler, service_detection, verification}
├─ TOOLS     plugins: the 29 self-registering scanner tools (30 registered incl. core service_detection)
│               apps/<tool>/  (subfinder, nmap, nuclei, …)
└─ DATA      models: the dataflow substrate every layer reads/writes
                apps/core/data/{domains, assets, web_assets, findings, issues, asset_inventory}

Dependency direction — everything points DOWN to DATA (which depends on nothing):
      console ─┐
      engine  ─┼──►  data
      tools   ─┘
```

The core apps are physically nested by layer (`apps/core/console|engine|data/`);
tools stay flat as `apps/<tool>/`, and the UI is `apps/mvp`. Every app maps
cleanly to exactly one layer — see the Core Infrastructure and Tool Apps tables below.

### Axis 2 — deployment tiers (how the RUNTIME is organized, by process)

```
   client ──HTTPS──►  web (gunicorn)  ──enqueue via DBOS queue──►  worker (dbos_worker)
                      python:slim                                   ubuntu:24.04
                      console code paths                            engine + tools code paths
                      no binaries, no NET_RAW                       full scanner matrix, NET_RAW
                              └──────────────► db (postgres:17-alpine) ◄──────────────┘
                                               app data + DBOS checkpoints
```

In the **single image** (`singleimage` target, `FROM worker`) all three boxes
collapse into one container (embedded Postgres + gunicorn + dbos_worker under
honcho, `/data` volume); the layer model is unchanged.

### The map between them (layer → container)

| Logical layer | Runs in | Note |
|---|---|---|
| **Console** | `web` | gunicorn serves the server-rendered `apps/mvp` UI (session auth); there is no REST API |
| **Engine** | `worker` | `dbos_worker` runs the durable scan workflows |
| **Tools** | `worker` | the scanner binaries live only in the worker image |
| **Data** | `db` | Postgres; accessed by **both** web & worker via the Django ORM |

**Why the mismatch is correct:** it's **one codebase, two entrypoints** — the
`web` and `worker` images ship the same Python code and differ only in which
process they start (`gunicorn` vs `dbos_worker`). So folders are grouped by
*layer* (responsibility), never by *container* (process). This keeps deployment
flexible — a layer can be re-mapped to a different container without moving any
code — and keeps the internet-facing `web` image tool-free regardless of how the
code is organized. **Decision:** core apps are grouped into layer subpackages
(django labels unchanged); tools stay flat `apps/<tool>/` to avoid churn in the 30
`tool_meta` runner strings.

---

## Core Infrastructure — `apps/core/`

The core apps are physically grouped into **layer subpackages** —
`apps/core/console/`, `apps/core/engine/`, `apps/core/data/` — matching the
logical layers (see the *By layer* table below). Django labels are unchanged, so
the folder move is purely organisational; the table lists each app by name.

| App | Django label | Responsibility |
|---|---|---|
| `dashboard/` | `core` | Dashboard/health; `UserProfile` (`must_change_password`) |
| `domains/` | `domains` | `Domain`, CRUD, activate/deactivate, monitoring config, `DomainAuthorization` |
| `assets/` | `assets` | Network assets: `Subdomain`, `IPAddress`, `Port` |
| `web_assets/` | `web_assets` | Web assets: `URL` |
| `service_detection/` | `service_detection` | Enriches `Port.service` + `Port.is_web` via nmap -sV |
| `findings/` | `findings` | Unified **raw** `Finding` model (per-scan) — all finding-producing tools write here |
| `issues/` | `issues` | Persistent, cross-scan **`Issue`** register (deduped promotion of Findings; triage persists across scans); finalize rollup, mirrors `asset_inventory`. Split out of `findings` (D-017; table kept as `findings_issue`) |
| `asset_inventory/` | `asset_inventory` | Persistent, deduplicated `Asset` inventory (domain-scoped, first/last-seen + status); populated by a fail-graceful rollup at finalize; `Finding.asset` links findings to it |
| `scans/` | `scans` | `ScanSession`, `ScanDelta`, `ScheduledScan`, pipeline orchestrator |
| `workflows/` | `workflow` | Workflow CRUD, dynamic runner, tool registry |
| `scheduler/` | `scheduler` | Scan callables (daily/monitoring/user sweeps, watchdog, scan prune) invoked by the DBOS `@scheduled` workflows |
| `durable/` | `durable` | DBOS app config + `@DBOS.workflow`/`@DBOS.step`/`@DBOS.scheduled` definitions; `dbos_worker` command |
| `verification/` | — | Deterministic finding verification (`verify_session`) — re-probes medium+ findings at finalize via each tool's registered verifier, writing `Finding.verification_status`/`verified_at`; active re-probes gated by `DomainAuthorization`. Internal sub-package (no models, not in `INSTALLED_APPS`) invoked directly by `apps/core/engine/scans/pipeline.py` |
| `notifications/` | `alerts` | `NotificationConfig` singleton, Slack/Teams dispatcher, alert history |
| `insights/` | `insights` | `ScanSummary` (incl. Exposure Score + grade), `FindingTypeSummary`, trend charts |
| `reports/` | `reports` | CSV export (synchronous Django views, on the web tier) |
| `ai/` | `ai` | AI triage / adaptive orchestration / summaries (Cloudflare Workers AI, BYOK) — a core subsystem, **not** a registry tool |
| `credentials/` | `credentials` | `ToolCredentials` encrypted singleton + `get_credential()` resolver (DB-wins-over-env) + UI-managed BYOK keys (Django admin) |

### By layer — console / engine / data

The 17 registered core apps map cleanly to three of the four logical layers (see
[Layers vs. Tiers](#layers-vs-tiers--two-orthogonal-axes)):

| Layer | Apps | Count |
|---|---|---|
| **Console** (presentation) | `dashboard`, `insights`, `reports`, `notifications`, `ai`, `credentials` | **6** |
| **Engine** (orchestration) | `scans`, `workflows`, `durable`, `scheduler` | **4** |
| **Data** (dataflow models) | `domains`, `assets`, `web_assets`, `findings`, `issues`, `asset_inventory` | **6** |
| *(core + registry tool)* | `service_detection` — a core app that is *also* a phase-7 scan tool | **1** |

**Total: 17 core apps.** `observability/` (metrics exporter) and
`apps/core/engine/verification/` are plain internal sub-packages (no models, not
in `INSTALLED_APPS`), not counted. The fourth logical layer, **Tools**, is the 29
`apps/<tool>/` plugins (next section) — bringing the first-party total to 46 apps
(plus the `apps/mvp` UI) / 30 registered tools (`service_detection` is the one app
counted in both core and the tool registry).

Notes on the mapping's soft edges:
- **`scheduler`** sits in *engine* as its **automated-operations** sub-part (cron
  triggers + hygiene). Under the producer→queue→consumer lens it's a *producer*,
  not the execution core — the one app where the two lenses disagree on placement.
- **`service_detection`** is the only app that is both core infrastructure and a
  registry tool (nmap -sV, phase 7).
- **`verification`** (`apps/core/engine/verification/`) is an internal engine
  sub-package, not a registered app (no models, not in `INSTALLED_APPS`), so it isn't
  counted in the Engine total; the scan pipeline's finalize step calls it directly.

Secrets at rest (`apps/core/crypto.py` + `fields.py`): BYOK API keys and webhook
URLs stored in the DB are Fernet-encrypted via `EncryptedCharField`/`EncryptedTextField`.

---

## Tool Apps — `apps/<tool>/`

Tools are **self-registering**: each `AppConfig` declares `tool_meta` and the
registry (`apps/core/engine/workflows/registry.py`) auto-discovers them at startup.
Adding a tool needs only an `INSTALLED_APPS` entry + a data migration to join the
default Full Scan — no core files change.

```
apps/<tool>/
    apps.py       — AppConfig with tool_meta (label, runner, phase, phase_group, requires, produces_findings, active; optional quick_recon, verifier, core)
    models.py     — empty (data goes to apps/core/data/assets|web_assets|findings); amass/naabu/subfinder hold one config model each
    scanner.py    — thin orchestrator: collect → analyze → save
    collector.py  — runs binary / probes; returns raw data (no DB writes)
    analyzer.py   — parses raw data; builds Asset / Finding objects
                    (domain_security / domain_probe are the exceptions: no collector/analyzer split)
```

**30 registered tools** (29 user-selectable; `service_detection` is auto-injected
when `naabu` runs, not chosen). Each carries an `active` flag: **passive** tools use only
public/third-party data (no packets to the target → no authorization needed);
**active** tools probe the target directly (require a `DomainAuthorization`). The
full per-tool table is in [CLAUDE.md](../CLAUDE.md); by phase group:

| Phase group | Phases | Tools |
|---|---|---|
| Domain Posture | 1 | domain_security, domain_probe, dns_history |
| Brand Threat | 1, 13 | tldsquatting, asn_cluster |
| Credential Exposure | 2 | breach_check, hudson_rock, github_secrets |
| Asset Discovery | 3–4 | subfinder, amass, asn_discovery, github_recon, alterx, dnsx |
| Asset Exposure | 5 | takeover_check, cloud_assets |
| Port Discovery | 6–7 | naabu, shodan, service_detection |
| Network Exposure | 8 | nmap, tls_checker, ssh_checker, nuclei_network |
| Web Exposure | 9–12 | httpx, historical_urls, katana, nuclei, web_checker, js_secrets |
| Prioritization | 13 | cve_intel (enriches CVEs with EPSS + CISA-KEV in place) |

The passive set is further split along a cost/scope axis: **light** passive
tools (`quick_recon` flag — apex-scoped, fast, no discovery fan-out:
`domain_security`, `dns_history`, `hudson_rock`, `breach_check`) feed the
predefined "Passive Scan Light" workflow, an instant no-auth first look; **deep**
passive is the derived complement (everything else passive, e.g.
`tldsquatting`, `subfinder`, `shodan`). This is distinct from the
`runner._LOW_MEM_PARALLEL_SAFE` memory/IO axis, which groups tools by whether
they're safe to run concurrently under low memory — it mixes passive and
active tools and includes the heavier `tldsquatting`.

Crossing that light/deep split with the passive/active axis gives four named
scan modes (plus Custom, which picks any other saved workflow), presented as a 2×2
matrix on the domain-detail page (scan start is a POST to `/scan/start/`, not a page): Passive Scan Light (passive, light), Passive Scan
Deep (passive, deep), Active Light (active, light), Full Scan (active, deep). The
authorization boundary still runs along the passive/active axis only — both
passive-row modes need no `DomainAuthorization`, both active-row modes do.
Active Light is the active counterpart of Passive Scan Light: the same discovery
backbone (subfinder → dnsx → naabu → httpx) feeding a handful of cheap
config/exposure checks (domain_probe, web_checker, tls_checker, ssh_checker),
excluding the heavy engines (nmap, nuclei/nuclei_network, katana, amass, and
the rest of the deep-only tool set).

Binaries: ProjectDiscovery tools (`subfinder`/`dnsx`/`naabu`/`httpx`/`katana`/
`nuclei`/`alterx`) + `amass`, `gitleaks`, `subzy`, `gau` are pinned static binaries;
`nmap` is the one distro package. All live only in the **worker** image.
(`cloud_enum` is a Python package, pip-installed from its upstream git into both images.)

**Brand Threat FP reduction (tldsquatting):** every registered lookalike is
classified against a passive target baseline (NS operator + RDAP registrant)
into `owned` / `parked` / `unrelated` / `pre_existing` / `threat`. The four
benign classes collapse into one `info` rollup finding per class (full member
list preserved for audit); only `threat` stays an individual finding, so
`asn_cluster` naturally clusters real threats only. Toggle:
`TLDSQUATTING_COLLAPSE_BENIGN` (default on). See
`docs/specs/2026-09-30-tldsquatting-fp-reduction.md`.

---

## Scan Pipeline

### Asset data model

```
Domain
  └── Subdomain  (source: seed | subfinder | amass | alterx)
        └── IPAddress  (public only; private/loopback/link-local/AWS-metadata filtered)
              └── Port  (is_web=True|False set by service_detection)
                    └── URL  (from httpx; SNI-matched)
```

Deletion cascades top-down: deleting a Domain wipes all session data.

### Pipeline phases

```
Phase 1   Domain Posture + Brand Threat → Finding (DNS/DNSSEC/email-auth/RDAP, domain_probe, dns_history; tldsquatting lookalikes)
Phase 2   Credential Exposure            → Finding (breach_check, hudson_rock infostealer, github_secrets)
Phase 3   Asset Discovery  → Subdomain (subfinder/amass/alterx) + Finding (asn_discovery)
Phase 4   dnsx                 → IPAddress (public-IP filter)
Phase 5   Asset Exposure       → Finding (takeover_check dangling DNS, cloud_assets open buckets)
Phase 6   naabu / shodan       → Port + Finding (passive exposure)
Phase 7   service_detection    → enriches Port.service + Port.is_web
Phase 8   Network Exposure     → Finding (nmap CVE / tls / ssh / nuclei_network — non-web; run in parallel)
Phase 9-11 httpx → historical_urls → katana → URL (web probing / archived / crawl)
Phase 12  Web Exposure         → Finding (nuclei web, web_checker headers, js_secrets)
Phase 13  cve_intel + asn_cluster → enrich CVE findings (EPSS + CISA-KEV) + cluster lookalikes by ASN
```

### Scan flow (call chain)

```
scan start (`apps/mvp` view; authorization gate: active tools need DomainAuthorization;
  │                       a "now" scan of ONLY passive tools may bypass it)
  → create_scan_session(domain)        # ScanSession; auto-assigns the default Full Scan workflow
    → run_scan_task(session_id)        # DURABLY ENQUEUES onto the DBOS "scans" queue (DBOSClient)
        (worker picks it up)
    → run_scan_workflow(session_id)    # @DBOS.workflow
        → mark_session_running
        → prepare_session_assets       # Python-side DNS resolution of the apex
        → for group in phase_groups:   #   each phase group = a checkpointed @DBOS.step (→ resumable)
              run_phase_group_for_session
        → finalize_session_by_id       # count findings → coverage → status → deltas → insights → rollups/verify → AI → alerts
```

`_finalize_session` order: build deltas → coverage/WAF regression → `build_insights`
(Exposure Score) → asset-inventory rollup (`rollup_session`, fail-graceful) →
finding verification (`verify_session`, re-probes medium+ findings, fail-graceful,
gated by `FINDING_VERIFICATION_ENABLED`) → issue-register rollup
(`rollup_session_issues`, fail-graceful) → `run_ai_post_scan` (triage + summaries
+ AI adjudication of verification verdicts, inline) → `_dispatch_alerts`
(Slack/Teams) → `maybe_start_agent` (queues the bounded AI orchestration chain).

### Scan statuses

| Status | Meaning |
|---|---|
| `pending` | Durably enqueued on the DBOS queue, not yet picked up |
| `running` | The DBOS workflow is executing (resumes across worker restarts) |
| `completed` | All steps finished normally |
| `partial` | Watchdog reaped it, or a tool failed; ≥1 step completed |
| `failed` | No steps completed, or unrecoverable error |
| `cancelled` | Stopped by the user from the scan-detail page |

### Key design rules

1. **Tools never import from each other.** Shared data flows through the core
   asset/finding models only.
2. **`Port.is_web`** is the classification gate — set by `service_detection`
   (Phase 7); nmap skips web ports, nuclei_network targets non-web, tls_checker
   probes all.
3. **httpx feeds subdomain:port pairs, not IP:port** — needed so SNI matches on
   CDN/Cloudflare-fronted hosts.
4. **dnsx filters to public IPs** — private/loopback/link-local/AWS-metadata IPs
   dropped before any port scanning.
5. **Delta detection** compares all findings of the current scan against
   the previous completed or partial scan for the same domain; subscans are excluded from the
   "previous scan" lookup.
6. **Duplicate-scan protection** is the `uniq_active_scan_per_domain` partial unique
   constraint + an if-active check (Postgres); `service_detection` (active nmap -sV)
   is auto-injected only when `naabu` is in the run.

---

## Workflow vs. Pipeline — the two paradigms (hybrid, by design)

A scan uses **both**: it runs a **workflow** (which tools) **through the pipeline**
(what order + how data flows). They are two paradigms operating at two layers, and
they meet in exactly one function — `resolve_phase_groups()` in
`apps/core/engine/workflows/runner.py`, which takes the workflow's tool *set* and imposes
the pipeline's phase *order*.

| | **Workflow-centric** | **Pipeline-centric** |
|---|---|---|
| Controls | *which* tools run | *what order* + *how data flows* |
| The unit | `Workflow` + `WorkflowStep` (DB rows) | fixed 13 phases + dataflow models |
| Mutable? | ✅ dynamic — user-configurable | ❌ fixed — hardcoded `tool_meta["phase"]` |
| Lives in | `apps/core/engine/workflows/` (models, runner, registry) | `tool_meta` phases + `apps/core/engine/scans/pipeline.py` |
| Example control | enable/disable tools; Full / Passive / custom workflows | `dnsx`(4)→`naabu`(6)→`httpx`(9): IPs before ports before web probing |

A workflow can enable/disable tools and set their *intra-phase* `order`, but can
**never** move a tool to a different phase or reorder the phases — the phase
sequence encodes hard dataflow dependencies, so its fixity is correctness
enforcement, not a limitation.

### Pros / cons of each paradigm

**Workflow-centric** — *Pros:* flexibility (compose custom scans), reusable presets
(Full/Passive), zero-code tool extensibility, scan *modes* fall out naturally
(passive vs active → the authorization boundary), user control without a deploy.
*Cons:* indirection ("what will this scan run?" is runtime DB state, not readable in
one file), more machinery (registry + runner + config models), a
*registered-but-not-scanned* seam (a tool joins Full Scan only via a data migration),
bigger test surface.

**Pipeline-centric** — *Pros:* predictable, readable dataflow; strong per-stage
contracts; tools stay decoupled (shared models, fixed phases); easy to debug
(deterministic order); few failure modes. *Cons:* rigidity (can't customize which
stages run without code), no user configurability, awkward for optional/conditional
stages, all-or-nothing.

### Why the hybrid is correct here

The two paradigms constrain **different axes**: the workflow controls the axis you
*want* flexible (which tools), the pipeline controls the axis that *must not* be
flexible (phase order / dataflow — a Port must come from an IP). So the hybrid takes
the pros of both and pays only the mild cons:

- Pure pipeline-centric → too rigid (no passive-only recon, no custom subsets → you'd
  fork the pipeline per mode).
- Pure workflow-centric (reorderable phases) → dangerous (lets port-scan run before
  subdomain discovery → broken dataflow, lost decoupling).

**Decision: keep the hybrid** — workflow-centric orchestration over a
pipeline-centric dataflow. Do not collapse toward either pure form. The one
workflow-centric weakness (the *registered ≠ scanned* seam) is contained by guardrail
tests (`test_default_workflow`, `test_passive_scan`) and could be further tightened
by a `"default_scan"` flag in `tool_meta` (optional; see the hardening backlog).

---

## Unified Finding Model

Finding-producing tools write to `apps/core/data/findings/Finding`:

```python
Finding
  session      FK → ScanSession
  source       str   # tool app label = registry key (e.g. "nmap", "tls_checker")
  check_type   str   # tool-specific slug (e.g. "cve", "weak_cipher", "no_spf")
  check_id     str   # stable per-rule identity (Issue key)
  severity     enum  # critical | high | medium | low | info
  title        str
  description  text
  remediation  text
  target       str   # hostname or "ip:port"
  port         FK → Port (nullable)
  url          FK → URL (nullable)
  extra        JSON  # tool-specific: cvss_score, epss_score, cisa_kev, cipher_name, …
  verification_status str  # unverified|verified|inconclusive
  verified_at  datetime (nullable)
```

> **Portability note:** the codebase groups JSON-extracted fields
> (`extra__cvss_score`) in Python rather than via DB `Max(...)` aggregation — a
> habit from the former SQLite backend. PostgreSQL supports these natively; the
> Python-side grouping is kept for portability and needn't be "fixed".

---

## REST API — removed

There is no REST API (removed 2026-10-14). The UI is server-rendered with session auth and calls the service layer directly; see [05-api.md](05-api.md).

Full URL layout: [CLAUDE.md](../CLAUDE.md#url-layout). Routes: `/login`, `/logout`,
`/change-password`, `/health/`, and `/metrics/` (opt-in). CSV reports are
synchronous Django views under `/reports/<uuid>/` served by the web tier.

---

## AI subsystem — `apps/core/console/ai/`

A core subsystem (not a registry tool) that runs post-finalize over the whole
session. Gated by consent + Cloudflare Workers AI keys (BYOK) — **entirely off
unless configured**, and with the gate closed scans are byte-identical to pre-AI.
As DBOS workflows: **triage** (ranks findings by exploitability — CVSS + EPSS +
CISA-KEV), **summaries** (report/alert text), and a **bounded agent** (one LLM
decision per chained `agent_step` workflow; can launch follow-up subscans,
re-checked against `DomainAuthorization` at its dispatch boundary; hard caps on
iterations/subscans). Every call writes an `AIInvocation` audit row — metadata
only (the model has no text field, so prompt/response bodies are unpersistable).

---

## Frontend Architecture

**Current UI:** `apps/mvp` — plain Django views + templates, vendored Bulma CSS and
vendored HTMX, Django **session** auth, served at `/`. Views call the engine service
layer directly (`create_scan_session` → `run_scan_task`); scan progress is an HTMX
partial polled every 3s. Forced password change is enforced by
`apps/mvp/middleware.py::MustChangePasswordMiddleware`. The SPA catch-all was removed
from `openeasd/urls.py`; unknown paths redirect to the dashboard.

The React SPA (`frontend/`), REST API and JWT have been removed; there is no frontend build toolchain.

---

## Deployment Topologies

**Single image (primary MVP deploy):** one container (`--target singleimage`) runs
embedded PostgreSQL + gunicorn + the DBOS worker under `honcho` (entrypoint
`docker/entrypoint-singleimage.sh`, mandatory `/data` volume; published as `ghcr.io/cybersecify/openeasd`, or run via
`docker-compose.singleimage.yml`). Simplest to run; no web/worker privilege separation.

The **3-tier** topology below remains the privilege-separated / scalable alternative: **3 tiers** — the web image carries no offensive
tooling or `NET_RAW`, tool OOMs isolate to the worker, and the worker scales
independently. See CLAUDE.md for the full rationale + pros/cons.

### Docker Compose (3-tier alternative)

```
db      postgres:17-alpine                          — app data + the DBOS `dbos` schema
web     (Dockerfile target: web, slim)              — gunicorn; UI + CSV reports; enqueue-only; no scanner binaries (only the pip-installed `cloud_enum` package)
worker  (Dockerfile target: worker, ubuntu)         — dbos_worker + full scanner matrix; --cap-add NET_RAW
```

The 3-tier images are built locally from the Dockerfile `web`/`worker` targets;
only the single image `ghcr.io/cybersecify/openeasd` is published to GHCR.

The entrypoint is role-aware (`OPENEASD_ROLE`): both roles wait for Postgres; the
web/init role migrates + collectstatic + admin-setup, the worker role waits for
`migrate --check` then launches (no DDL race).

### Kubernetes

Separate Deployments per tier (`kubectl apply -k k8s/`): **`openeasd-web`**
(init migrates → gunicorn; `tier: web`; no `NET_RAW`; the Service targets
`tier: web`), **`openeasd-worker`** (`dbos_worker`; `tier: worker`; `NET_RAW`; no
Service; scale with `kubectl scale deploy/openeasd-worker --replicas=N` on the
same DBOS queue), and a **PostgreSQL StatefulSet**. A default deploy is 3 pods. `k8s/` expects `openeasd-web`/`openeasd-worker`
images built locally (or pushed by you) from the Dockerfile `web`/`worker` targets.
Logs go to stdout (no PVC). Readiness/liveness: `GET /health/` (unauthenticated) —
the probe `Host` header must be an entry in `openeasd-secret`'s `ALLOWED_HOSTS`.

---

## Scheduler

Unattended scanning is a set of DBOS `@scheduled` cron workflows registered when
the `dbos_worker` process imports `apps/core/engine/durable/workflows` (never in gunicorn
workers). They call the thin callables in `apps/core/engine/scheduler/scheduler.py`.
`SCHEDULED_SCANS_ENABLED` (default True) is the master switch; the
consent/`DomainAuthorization` gate applies to scheduled scans too.

| Schedule | Default | Description |
|---|---|---|
| Daily scan | `SCAN_DAILY_HOUR:SCAN_DAILY_MINUTE` (02:00) | Full scan of all authorized active domains |
| Per-domain monitoring | 6h / 12h / 24h / 48h / weekly | Configurable per domain; a DBOS sweep computes due-ness |
| User-schedule sweep | — | Fires `once`/`recurring` user-scheduled scans (`ScheduledScan` rows) |
| Stuck-scan watchdog | Every 15 min | Reaps `running` scans past `SCAN_TIMEOUT_MINUTES` or with no progress heartbeat for `SCAN_NO_PROGRESS_MINUTES`, and orphaned `pending` scans past `SCAN_PENDING_TIMEOUT_MINUTES`, as `partial`/`failed`; then cancels orphaned DBOS scan workflows |
| Scan prune | 03:30 daily (`SCAN_PRUNE_CRON`) | Prunes old scan history; a no-op unless `SCAN_RETENTION_ENABLED` |
