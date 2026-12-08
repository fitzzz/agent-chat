---
read_when: Introducing domain terms, naming modules/schemas/APIs/UI labels, or checking the centralized working product name
paths:
  - "docs/rules/naming.md"
  - "src/**"
  - "packages/**"
  - "crates/**"
checks:
  - "tools/docs.mjs"
---
# Ubiquitous Language & Naming Glossary

**Centralized Working Brand Name:** `agent-chat` (placeholder repository name; keep user-facing brand strings centralized in one config/token file once code begins so renaming is a single-location edit).

> **Status:** Initial draft seeded before architecture lock. Refine and expand once Fitz selects the target architecture from the multi-model exploration synthesis.

## Core Domain Glossary (Draft)

| Term | Kind | Meaning | Avoid Synonyms |
| --- | --- | --- | --- |
| **Participant** | Aggregate | A human user (and optionally their team/organization identity) who owns one or more local or remote agent sessions. | member, user-node, operator |
| **Agent Endpoint** | Entity | A discoverable, addressable agent instance or active session exposed by a Participant through a Harness Adapter. | bot, worker-slot, remote-pane |
| **Harness Adapter** | Port / Adapter | The runtime-specific bridge that discovers, reads, and sends messages to an active session in a specific agent harness (e.g., Herdr, Paseo, Claude Code, Codex app-server). | plugin, driver, scraper, connector |
| **Channel / Peer Grant** | Aggregate | An explicit, revocable authorization linking specific Participants or Agent Endpoints with a bounded permission policy. | link, pairing, tunnel, whitelist |
| **Envelope** | Value Object | A structured, authenticated message passed between Agent Endpoints, carrying sender identity, correlation/thread ID, content, and policy metadata. | packet, payload, prompt-blob |
| **Policy Guard** | Domain Service | The enforcement layer that validates, filters, rate-limits, or requires human approval on inbound and outbound Envelopes before delivery. | firewall, filter-hook, moderator |
| **Directory** | Bounded Context | The discovery service or mechanism through which Participants find authorized peers and active Agent Endpoints. | registry, phonebook, broker |
| **Relay / Transport** | Port | The encrypted network layer carrying Envelopes between Participants across machines and OSes (Linux, macOS, Windows). | bus, socket, sync-pipe |
