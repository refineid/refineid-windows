# refineid-windows

Windows app, Card Module / minidriver, and PC/SC integration for
national electronic identity cards.

## Hard stops (zero exceptions)

- **Worktrees only:** never edit the main checkout or put worktrees
  under `/tmp`; use `../wt/refineid-windows-<topic>` ([agent-worktrees.md](doc/process/agent-worktrees.md)).
- **No credential transport:** PIN1, PIN2, PUK, and CAN never travel over
  any network (including RAPP). Personal card CAN lives only in the
  DPAPI-protected store ([credential-custody.md](https://github.com/refineid/refineid-core/blob/main/doc/security/credential-custody.md)).
- **Zero credential logging:** never log or format PIN1, PIN2, PUK, CAN,
  candidate lengths, or offsets anywhere. Debug builds (`debug_assertions`
  / `DEBUG`) report typed failures via `refineid_dev_errors::report!` /
  `DevErrorLog.Report` (Event Log `RefineID` + Log window; failed
  sessions may name paired device label and transport); Release/Store
  builds contain zero logging code.
- **Public repo & releases:** never put credentials, personal data,
  private paths, or private repo names in commits, PRs, issues, logs,
  screenshots, or fixtures. Never publish unsigned or test-signed
  binaries as production releases.
- **No gate bypass:** `.githooks/pre-commit` and `.githooks/pre-push`
  are mandatory; never `--no-verify` or weaken checks.

## Product and engineering

- **Product:** terse UI, no confirmation dialogs, no recovery buttons,
  red/orange for errors only (`refineid-apple` `Documentation/design/ui.md`
  is the UX reference).
- **Safety & ABI:** safe Rust owns protocol, parsing, and secrets; keep
  `unsafe` inside the Windows Card Module / PC/SC boundary and validate
  every Windows ABI pointer's nullability and length before dereferencing.
- **Types, STPA & no backwards compat:** follow `refineid-core`
  [refinement-types.md](https://github.com/refineid/refineid-core/blob/main/doc/architecture/refinement-types.md)
  (no magic numbers), size STPA to the change, and delete replaced
  code/APIs in the same change.
- **Toolchain & style:** on Windows run `scripts/setup-dev-tools.ps1`
  ([doc/toolchain.md](doc/toolchain.md)). Rust stays on `stable`; refresh
  `refineid-core` deps (`cargo update -p refineid-rapp`) when core moves.
  Format with `cargo fmt` and `csharpier`, Clippy `-D warnings` on host
  and Windows targets, rustdoc warnings denied. ISO-8859-15 symbols
  (e.g. `§`) are allowed in UTF-8 Rust/prose; `Copyright YEAR Petri Koistinen`
  on new files; comments describe present behavior only; verify claims
  against primary specs.

## Workflow and review

- **Roles, issues & review:** follow [working-method.md](doc/process/working-method.md)
  (keep byte-identical across the 5 active repos). Only the front agent
  writes to the issue tracker (judgment call, not a reflex; search open
  issues first; discuss ambiguous findings with the owner or file clear
  out-of-scope defects directly). Independent review uses a distinct
  training organization via [.agents/skills/deep-code-review/SKILL.md](.agents/skills/deep-code-review/SKILL.md).
- **Commits & integration:** imperative commits, no attribution trailers.
  Front agent runs `scripts/agent-housekeeping.sh --clean` before/after
  write tasks, opens PRs, and squash-merges once local hooks, required
  review, and any hardware acceptance pass (GitHub Windows workflow is
  not a merge gate).
