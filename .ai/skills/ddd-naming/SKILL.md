---
name: ddd-naming
description: Enforce DDD ubiquitous language across docs, schemas, APIs, and code, and keep working brand names centralized.
---
# DDD Naming & Ubiquitous Language

1. Before introducing a new domain noun, command, event, port, or adapter, check `docs/rules/naming.md`.
2. Reuse canonical terms consistently across TypeScript, Rust, Go, Python, docs, CLI flags, and UI copy; never introduce synonyms listed in the "Avoid Synonyms" column.
3. If a concept genuinely changes or expands, update `docs/rules/naming.md` in the same commit and run `mise run docs:build && mise run docs:check`.
4. Keep the working product/brand name (`agent-chat`) centralized in configuration/tokens rather than hardcoding marketing copy across core engine modules.
