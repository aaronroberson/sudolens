# Curated command manifest

One file per domain; each `[[command]]` is one CLI action. Loaded together by `load_commands()` (duplicate ids are an error).

```
Curated command manifest (plan §3.1). One [[command]] per CLI action.

  id          group.action (spaces → dots); unique
  argv        tokens after `sudolens`
  emits       Envelope[Record] from sudolens/schemas (D10, D12)
  encoding    list | keyed | wrapped | scalar-list | object | text | lines | jsonl | exit
  data_key    wrapped: key holding the data;  key_field: keyed: field for the key
  channel     "stdout" (default) or "artifact:<option>" when the output is a file
  success     accepted exit codes (default [0])
  risk        read | confirm | dangerous      needs_root   asks for administrator rights per operation via the privilege door; the TUI passes the askpass helper (see docs/tech-spec.md, privilege broker)
  long_running   progress + cancel in the TUI  active_network  leaves this host: never auto-run
  llm         sends data to a model provider (show provider / local_only)
  confirm_read  reason to require confirmation before an explicit local read
  interactive TTY-only flow; the TUI must provide its own form
  fixture     tests/fixtures/cli/<fixture>.json, when one was captured
  args        per-action arguments; flat modules attributed from main() dispatch (P0.5)

`X[Unverified]` marks output shapes not yet characterized (contract debt,
listed by the coverage report).

Seeded inventory: commands.seed.json (generated; do not edit).
---------------------------------------------------------------------- privacy
```
