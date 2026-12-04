# Core, API and dashboard separation

## Objective

Separate the application into an English-language core, a versioned HTTP API for independent clients (including a future CLI), and a dashboard that uses that API. The dashboard should be primarily English and prepared for translations. Keep all existing features and their safety checks, including explicit publication preview and confirmation. A single container and process are acceptable initially; independent boundaries are required. Compose files should use `docker-compose.yml` naming.

## Current state

Work is on `refactor/core-api-dashboard`. `app.py` still contains most core logic, HTTP handlers and server-rendered dashboard. `core_operations.py` shares dispatch of node and project operations; it does not yet isolate the core. `core_configuration.py` owns configuration validation, reads and conflict-checked writes; `core_sources.py` fingerprints and checks project sources; `core_scanning.py` runs and parses Trivy independently of HTTP; `core_credentials.py` stores credentials with restricted permissions; `core_renovate.py` runs read-only Dockerfile analysis; `core_analysis.py` contains pure scan comparison and proposal analysis; `core_storage.py` owns database initialization; `core_views.py` reads dashboard state. `api.py` provides a partial inventory representation. Experimental endpoints expose configuration, credential storage, inventory, project results including comparisons, repair trials and saved successful candidates, starting node and project operations, and publication preview and confirmation. Dashboard HTML rendering is isolated in `dashboard.py`, `dashboard_node.py` and `dashboard_publication.py`, receiving data explicitly. Dashboard check, build, configuration, credential and publication-confirmation forms submit through the API with a non-JavaScript fallback; publication preview and dashboard read models still use internal paths. API authentication uses the dashboard Basic credentials, project and node checks expose persistent operation IDs and execution states (finished is not a success claim), publication also exposes an operation ID, but scheduled checks are not yet tracked, and a preliminary OpenAPI description is available but its result schemas and lifecycle are not yet complete. Existing messages and logs are largely Italian.

The user requested that the current `docker-compose.yml` configuration be committed. Preserve subsequent unrelated local changes. Use Conventional Commits with a type and scope. Do not publish, push, or restart services without appropriate authorization.

Planned work after this separation, including the CLI, notifications and multi-node dashboard, is tracked in [ROADMAP.md](ROADMAP.md). These features are not part of the current completion claim.

## Work remaining

1. Define and implement stable, English API models, error codes, operation identifiers and lifecycle, authentication for noninteractive clients, and a complete OpenAPI description. Preserve safe concurrent operation handling and report interrupted or failed work accurately.
2. Move configuration, persistence, inventory, checks, Renovate, build, candidate comparison, credentials and publication into core modules independent of HTTP and HTML. Preserve the existing stored data and configuration, and the publication preview, one-use expiry, identity and visibility checks.
3. Expose all existing project and local-node capabilities through the API, including complete results, configuration with conflict detection, credential management, operation status, build and publication. Avoid exposing secrets and private source data unnecessarily.
4. Make the dashboard consume the same API as external clients. Preserve all existing actions and detailed results, loading and error states, refresh behavior, CVE summaries, lifecycle and update indicators, and publication confirmation. Use English by default and isolate translatable text.
5. Update Docker packaging and documentation. Verify upgrades from the existing database/configuration, authentication and authorization, concurrency, failures, lost connections, stale candidates, publication confirmation and all existing dashboard workflows. Run the existing suite and add meaningful integration tests for the API and dashboard.

Completion requires feature parity and the boundaries above; intermediate endpoints or extracted helpers alone are not completion. Track progress with scoped Conventional Commits and update this document as the implementation evolves.
