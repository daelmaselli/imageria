# Core, API and dashboard separation

## Objective

Separate the application into an English-language core, a versioned HTTP API for independent clients (including a future CLI), and a primarily English dashboard using that API. Prepare the dashboard for translations. Preserve existing behavior and safety checks, including explicit publication preview and confirmation. A single container and process are acceptable initially; independent boundaries are required. Compose files use `docker-compose.yml` naming.

## Current state

Work is on `refactor/core-api-dashboard`. `app.py` wires the services and server; `dashboard_controller.py` prepares the server-rendered dashboard views, while `http_transport.py` implements the HTTP interface and legacy form fallback. Core modules handle source and image checks, local-node inventory, build and repair trials, Renovate, configuration, credential storage, publication, persistence and operation dispatch. Most new core and dashboard messages are English; older persisted results may still contain Italian messages.

The experimental `/api/v1` exposes configuration with revision conflict detection, credential storage, node and project results, node/project operations, and publication preview and confirmation. Manual checks, builds and confirmed publication return persistent operation IDs. A `finished` worker is not proof every sub-check succeeded; inspect its results. Reported failures and operations interrupted by process restart are recorded. Project and node read models use a database snapshot so concurrent commits cannot mix records within one response. Read and write endpoints report storage failures as structured 503 errors without exposing database details; malformed JSON is rejected as an invalid request. Scheduled checks are recorded when work starts, including failure and interruption, and the 100 most recent operations are discoverable via the API. Idle scheduler cycles are not recorded. Status includes active targets and operation types for independent client indicators. Project responses include dashboard-relevant configuration and candidate-configuration comparison without source paths, URLs or credential names. Saved candidate snapshots have an additional named and decoded API representation while the legacy representation remains available. The preliminary OpenAPI document describes these models and the main detailed node evidence fields; nested legacy and tool-specific evidence remains extensible. API clients use the existing dashboard Basic credentials, including noninteractive clients.

The dashboard submits actions through the API with a non-JavaScript fallback. It renders from the same API read models in-process and polls JSON endpoints for changes, then refreshes server-rendered fragments while retaining expansion state. Publication preview and explicit visibility confirmation are preserved. Legacy form writes require a session token, including global checks, builds and configuration saves. HTML rendering and some fallback handling remain coupled to the server; most dashboard text is still embedded in templates. An initial gettext lookup exists for a few shell labels and can select a catalog with IMAGERIA_LANGUAGE, falling back to English; complete translation catalogs and extraction are not yet implemented.

Docker packaging includes the separated modules. Existing Compose configuration, data, credentials and images must be preserved. Use scoped Conventional Commits; do not publish, push or restart services without appropriate authorization.

Future CLI, notifications and unified multi-node management are recorded in [ROADMAP.md](ROADMAP.md) and follow this separation.

## Work remaining

1. Stabilize the API contract, complete the schemas for detailed node evidence and saved snapshots, make error handling and operation results consistent, and document authentication and compatibility. Preserve accurate failure and interruption reporting, including scheduled work.
2. Finish removing HTTP and presentation concerns from application wiring and transport. Keep configuration and existing stored data compatible. Preserve one-use publication expiry, identity, source freshness and visibility checks.
3. Complete the dashboard boundary: consume the public API without relying on server-rendered refresh fragments, while preserving all project and local-node details, actions, loading and error states, refresh behavior, CVE summaries and status indicators. Keep a safe fallback if retained.
4. Move remaining dashboard messages into the translation mechanism and ensure English is the default. Historical persisted diagnostics must remain readable.
5. Update packaging and documentation. Verify upgrades from existing data and configuration, authentication and authorization, concurrency, failures and lost connections, stale candidates, publication confirmation and all dashboard workflows. Run the existing suite and meaningful API and browser integration tests; do not treat a mocked browser or JavaScript engine as a full browser test.

Completion requires feature parity and all boundaries above. Intermediate extraction, in-process models or preliminary endpoints alone are not completion.
