# Agent Notes

- Before using local tooling or development environments, read
  [.local/AGENTS.md](.local/AGENTS.md) if it exists.
- Keep tracked files independent of the developer's local setup. Use generic
  names and synthetic addresses in documentation, examples, and tests; exclude
  actual machine identities, local network arrangements, and user-specific
  paths.
- For UI changes, read the relevant guidance in [Design](DESIGN.md) before
  writing copy and include it in delegated review briefs. Before handoff, review
  every added or expanded user-facing string, including copy added during review
  fixes. Remove text that a label, icon, or layout already explains. Keep
  necessary help to one short sentence and document numeric limits and
  implementation details in [Architecture](docs/ARCHITECTURE.md).
- In UI reviews, report a finding only when the change misses an approved
  outcome, breaks existing behavior, or violates [Design](DESIGN.md). Give a
  concrete example. Before suggesting new copy, a control, or a display state,
  check whether the existing UI already handles the case. Omit optional
  enhancements from findings.
