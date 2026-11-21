# The config migration chain: how to add the next step

`crates/busbar-migrate` upgrades an operator's config.yaml as a chain of steps. Each step reads one
grammar and writes the next one, so steps compose: an old config runs every step from its own
grammar up to the format this busbar writes. A release that changes the config shape adds one step.
It never rewrites the steps before it.

## Grammars

A grammar (`version::Grammar`) is what a config.yaml was written in:

- `Format(n)` is a stamped format, `config_version: n` as the first key. Format 0 is 1.5.5 and
  carries no stamp. `CONFIG_FORMAT` (busbar-contract `upgrade.rs`) is the format this busbar writes.
- `Shape(name)` is an unstamped shape older than format 0, such as `"1.x"` (what 1.5.5's own boot
  refused). It is never stamped. A step from a shape writes format 0.

## Version detection happens in one place

`version::detect` names the source's grammar, and `chain()` calls it before it runs any step.

- A stamped file is the format its stamp names. Its shape is never read.
- An unstamped file is format 0, unless a shape registered in `version::SHAPES` finds its markers
  in the interpolated document. In that case the file is that shape.

The boot seam reads only the stamp (`busbar_contract::upgrade::config_version`) to decide whether
to migrate. The window (`upgrade::window`, NEWER and the format floor) is checked in `plan()`.

## Refusals come from the chain

The chain walks from the detected grammar, taking at each grammar the step whose `from` matches,
until it reaches `Format(target)`. When no step reads the current grammar, the chain refuses:

- For the source's own shape, the refusal is UNSUPPORTED in the shape's words, with its markers
  (`Shape::unsupported`). For the 1.x shape these are the same words 1.5.5 used, followed by
  `UPGRADE_FIRST`. This is how 1.6.0 refuses a config older than 1.5.5: no step from `Shape("1.x")`
  is registered. It is not a special case in the code.
- For a missing format step, the refusal is VERIFY naming the format.

## Adding the step for a new format (1.6 -> 1.7, format 1 -> 2)

1. Bump `CONFIG_FORMAT` to 2 and add the release row to `RELEASES` (busbar-contract `upgrade.rs`;
   the format rule is in its doc).
2. Add `Step { from: Format(1), to: Format(2), ops, run }` to `steps::STEPS` (`STEPS.len()` is
   `CONFIG_FORMAT`). In `ops` (`ops::Op`), plain moves, removals, refusals and reports go in the
   table. Anything that needs a condition goes in `run`, a typed pass that edits the template tree
   and writes through `Work::rewrite`. That is the patch writer under proof four, so every edit
   must be claimed by a `Change` the step recorded (`Work::record`). In 1.6.0 the only step,
   `STEPS[0]`, has an empty op table and does its whole conversion in `run` (writing through
   `patch::rewrite`), so `Step::ops`, `Step::apply_ops`, `Work::record` and `Work::rewrite` are
   compiled only under `#[cfg(test)]`: the first step that uses them must lift that gate, or its
   op table runs in tests and is skipped in a release build.
3. Pin the new grammar: `BLESS_FORMAT_PIN=1 cargo test -p busbar-migrate --test release_table`
   (run it in CI), then review `formats/2/grammar.txt`.
4. Add fixtures and tests: a format-1 fixture beside the existing ones under `src/tests/golden/`,
   its expected format-2 text, and a test that runs 0 -> 2 in one chain and checks that the result
   equals 0 -> 1 followed by 1 -> 2, byte for byte (`chain_tests::skipping_equals_stepping` is the
   pattern).

## Adding a step for an older shape (1.4 -> 1.5.5)

1. If the shape is not registered yet, add a `version::Shape { name, detect, unsupported }` to
   `SHAPES`. The 1.x shape is `legacy_markers::SHAPE`.
2. Add `Step { from: Shape(name), to: Format(0), .. }` to `STEPS`. It writes the 1.5.5 shape, and
   the existing format-0 step then carries that to 1.6. A 1.4 config then upgrades by composition,
   1.4 -> 1.5.5 -> 1.6, with no change to the 1.5.5 step.
3. The 1.5.5 step stays as written. Remove nothing from it, because a 1.5.5 config still runs it
   alone.
4. Tests follow `chain_tests::a_1_x_config_composes_through_its_step_then_the_1_5_5_step`: a
   fixture of the old shape, the step alone (it must keep every other byte), and the whole chain,
   which must equal the steps taken one at a time.

## What holds across every step

- **Authored text.** Every step writes through the patch writer over the operator's text, so
  comments, quoting and order outside the edited paths keep their bytes. Proof one (the result reads
  back as planned), proof two (interpolation parity) and proof four (every edit is claimed by a
  change) run on every step.
- **The report.** Every change is a typed `Change` tagged with the grammar its step read
  (`Change::step`). The report lists each step's lines in chain order, and a pass's untyped lines
  become `Change::pass`.
- **Stamp, backup and write.** The chain stamps once, at the end. The copy it keeps is named for the
  start (`config.yaml.1.5.5` for an unstamped start, `.v<N>` for a stamped one), and `write()` runs
  the same chain again under the directory lock.
- **Once shipped, frozen.** A shipped step's conversion never changes. To fix one, add the next
  step.
