# Imageria product roadmap

This document records intended product capabilities, not implemented features.
Finish the core, API and dashboard separation in [ARCHITECTURE-PLAN.md](ARCHITECTURE-PLAN.md) before starting these initiatives.

## Command-line client

Provide a CLI that uses the documented API as an independent client. It should cover existing inspection and operation workflows, report failures and progress clearly, support automation with machine-readable output, and preserve explicit confirmation for publication and other sensitive actions. Define credential handling and compatibility with the API when designing it.

## Client without JavaScript

Consider a separate API client usable without JavaScript after the core, API and dashboard separation. Define its interface, accessibility, authentication and supported workflows when designing it, including explicit publication confirmation. The default dashboard requires JavaScript.

## Notifications

Provide configurable notifications for relevant events and operation outcomes, with independent delivery providers and per-project or per-operation policies. Report delivery failures without confusing them with the underlying check or build result, and keep credentials out of configuration and logs. Select channels and delivery guarantees during design.

The initial design is in [NOTIFICATIONS-DESIGN.md](NOTIFICATIONS-DESIGN.md). Notifications are owned and sent by each node; the browser dashboard is an API client, not an always-on sender. Provider choice and event defaults remain open before implementation.

## Multiple nodes and a unified dashboard

Manage and inspect multiple Imageria nodes through one dashboard, with clear node identity, per-node status and results, and an overview comparable to a cluster. Define secure enrollment, authentication, authorization, disconnection handling and ownership of configuration and operations before implementation. This does not imply container orchestration or automatic deployment; those require separate decisions.

The default web dashboard is an API client served by each node. A future unified view may connect to several independent nodes through their documented APIs; node ownership, authentication and transport remain to be designed. High availability and peer clustering are not current goals.
