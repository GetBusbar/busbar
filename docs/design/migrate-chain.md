# The config migration: one step, 1.5.5 -> format 1

`crates/busbar-migrate` upgrades an operator's config.yaml. busbar 1.6.0 holds exactly one config
step, 1.5.5 -> format 1 (`steps::convert`, whose passes are `steps::v0`), and no record step: its
native record format is 1 (1.5.5 records enter by import). It is called directly: there is no
ladder, no step table and no version detector.

## Config

- `plan()` reads the stamp (`busbar_contract::upgrade::config_version`) and checks the window
  (`upgrade::window`: NEWER, the format floor). Only an unstamped file (format 0, 1.5.5) is
  converted; `chain()` runs `steps::convert` over it and stamps once.
- A config older than 1.5.5 (the 1.x shape) is refused UNSUPPORTED at the start of `v0`
  (`legacy_markers::refuse_1x`): the markers 1.5.5 reported, then `UPGRADE_FIRST`.
- `Grammar::Format(n)` tags each `Change` with the format its step read (0 for 1.5.5).
- Every pass writes through the patch writer over the operator's text, so comments, quoting and order
  outside the edited paths keep their bytes; proof one (reads back as planned) and proof two
  (interpolation parity) run on the result. The copy kept is `config.yaml.1.5.5`, and `write()` runs
  the same conversion again under the directory lock.
- Once shipped, the 1.5.5 step's conversion never changes.

## Records

`RECORD_FORMAT` is 1 and `records::has_step` answers no step: `records::evolve` leaves a current
manifest as it is and refuses every other format (NEWER above it, UNSUPPORTED below it) before any
write. The 1.6.0 pre-release builds wrote formats 1 and 2 under the manifest namespace `busbar.format1`,
now retired: the kernel refuses such a store at boot before any write. The seam (the manifest's
`migrating_to` tail, the step's cursor, the migration owner's final publication) stays for the
next release's first step; `records::has_step` and `records::initial_cursor` are what the kernel's
admission asks for.

## Adding a step for a future format

The next format that changes the config shape or a record layout adds its step next to the existing
one, with a way to run both in order (a loop over a step list is the natural form); until there is a
second step, none is carried. Pin the new grammar with the `release_table` test's
`BLESS_FORMAT_PIN=1` mode (run it in CI) and add fixtures under `src/tests/golden/`. A test that runs
0 -> N in one pass must equal 0 -> 1 followed by 1 -> N, byte for byte.
