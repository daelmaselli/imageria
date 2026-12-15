# Imageria product roadmap

This document records remaining product capabilities; implemented scope is identified in each section.
Finish the core, API and dashboard separation in [ARCHITECTURE-PLAN.md](ARCHITECTURE-PLAN.md) before starting these initiatives.

## Command-line client

Provide a CLI that uses the documented API as an independent client. It should cover existing inspection and operation workflows, report failures and progress clearly, support automation with machine-readable output, and preserve explicit confirmation for publication and other sensitive actions. Define credential handling and compatibility with the API when designing it.

## Client without JavaScript

Consider a separate API client usable without JavaScript after the core, API and dashboard separation. Define its interface, accessibility, authentication and supported workflows when designing it, including explicit publication confirmation. The default dashboard requires JavaScript.

## Runtime scheduling

Node-local cron jobs for complete Runtime inventory checks and optional Trivy scans are implemented. They use an explicit YAML allowlist, share the operation lock and expose upcoming and recent runs through the API and dashboard. Trivy results can be scheduled, but CVE findings are not notification sources yet.

## Notifications

Runtime email notifications are implemented for the local node: action-oriented full reports, event batching, acknowledge, reminders, SMTP credential storage, delivery history, and retry. The current provider uses direct SMTP with optional authentication. Remaining work includes notification sources for Projects, additional built-in providers, and finer per-project or per-operation policies.

The design and current limits are in [NOTIFICATIONS-DESIGN.md](NOTIFICATIONS-DESIGN.md). Notifications are owned and sent by each node; the browser dashboard is an API client, not an always-on sender.

## Build provenance for local images

Use native Docker/BuildKit provenance whenever the builder emits it and the daemon or registry makes it available. Imageria already reads Docker provenance associated with the running manifest and compares recorded dependency digests; a separate record or helper is unnecessary when that evidence is present and usable. This applies equally to manual builds and future Runtime or Projects build actions, provided the provenance is retained and linked to the immutable output manifest.

Only investigate a supplemental capture/persistence mechanism for build paths where native provenance is absent, inaccessible after publication or pruning, or lacks the external `FROM`/`COPY --from` materials needed for comparison. Any supplemental record must be tied to the immutable output image identity and platform. Until complete exact evidence is available, a probable layer match remains a gray informational hint and must not imply that a rebuild is required. No supplemental capture/persistence mechanism is implemented.

## Multiple nodes and a unified dashboard

Manage and inspect multiple Imageria nodes through one dashboard, with clear node identity, per-node status and results, and an overview comparable to a cluster. Define secure enrollment, authentication, authorization, disconnection handling and ownership of configuration and operations before implementation. This does not imply container orchestration or automatic deployment; those require separate decisions.

The default web dashboard is an API client served by each node. A future unified view may connect to several independent nodes through their documented APIs; node ownership, authentication and transport remain to be designed. High availability and peer clustering are not current goals.
