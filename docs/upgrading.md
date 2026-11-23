# Upgrading Busbar

This page is the general rule for every upgrade, whatever the two releases are. The step-by-step
for one pair of releases lives beside it: [1.5.5 to 1.6.0](migration-1.6.md).

## A format is not a release

A config file says what shape it is with one whole number, `config_version`, the first key of
`config.yaml`. A file without it is format 0: the shape 1.5.x wrote. This release writes format 1.

A format is a number, never a release name. A release that changes no config shape keeps the
format of the release before it, so 1.6.0 and a later 1.6.x both write `config_version: 1` and
a file stamped 1 needs nothing from either. Only a release that renames, moves or removes a key,
changes a type, or changes a default raises the number. A new optional key does not.

## One boot, one write

Any config inside the window (below) reaches this release in one boot. The conversion runs one
step per format, from the format the file has to the format this release writes. The steps run in
memory. The boot then makes one write: the finished file, with the new `config_version` as its
first key. The in-between formats are never written, so a file two formats behind is converted
to the same bytes it would have reached by stepping through each release in turn.

If the boot stops before the write, the file on disk is still the one you had. If it stops after,
the next boot finds the new stamp and has nothing to convert.

## What is kept, and how to go back

Before the write, the upgrade keeps your original config beside it, byte for byte:

| The start was | The kept copy is |
|---|---|
| unstamped (format 0, 1.5.x) | `config.yaml.1.5.5` |
| stamped format N | `config.yaml.vN` |

A stamped start is named for its format, not a release, because any release of that format may
have written it.

There are no down-steps. A newer release never converts a file back. To go back:

1. Stop every process of the newer release.
2. Restore the kept config copy over `config.yaml`.
3. Restore the store backup you took before the upgrade. The kept config does not undo a store's
   own conversion.
4. Start the older release.

Take the store backup before the first boot of the new release; see
[backup set and order](operations.md#backup-set-and-order). An older release that finds a newer
stamp refuses it (see the refusals below), and does not touch the file.

## See the plan first

`busbar --config /path/to/config.yaml --validate` plans the upgrade of an older file and prints the
change list, one line per change, each starting `migration:`. It writes nothing. It reads files
only: it opens no store and dials nothing. A plan the upgrade would refuse is refused the same way,
in the same words, so the run tells you before the real boot does.

```sh
busbar --config /deployment/config.yaml --validate
```

Read the change list like this:

- `` `a.b` moved to `c.d`: <why> ``: the value was moved as written to the new place.
- `` `a.b` removed: <why> ``: the key no longer exists; the reason says what replaced it.
- `` `a.b`: <what to know> ``: the entry is kept as written and the line says what you must do.
- A line with no path is a pass that rewrote several places at once; it says what it did.

A line never shows a value, so the list is safe to paste into a ticket.

## The window and the refusals

This release upgrades from format 0 (1.5.5) and every format after it. A config outside that is
refused before anything is written:

- **UNSUPPORTED**: the format is older than the window's floor. The text names both formats and
  the releases that wrote them, and gives the route: install the newest release that still reads
  your file, start it once so it upgrades the config and the store, then install this release.
  `nothing was written`. A config older than 1.5.5 gets the 1.5.5 route in the words operators
  already know: upgrade to 1.5.5 first, and back up every store before you do.
- **NEWER**: the file says `config_version: N` for an N above this release's format. A newer
  Busbar wrote it. Boot that Busbar, or restore the config it kept beside it.

The window's floor is raised only by a decision at a minor release, and the release notes say so.

## Who converts what

| What | Who converts it | When |
|---|---|---|
| The keys core owns in `config.yaml` | core, by the steps above | the one boot that finds an older `config_version` |
| A section a plugin has taken over (an adopted root) | core moves it, by the plugin's own declaration of where it goes and what its old words mean | inside the same step |
| A plugin's own settings block | the plugin, when it opens | every load path: the upgrade boot, a later boot, a reload and an admin install |
| A store's tables and data | the store plugin, when it opens | on every open, before core hands it records |
| Core's own records (keys, ledger, usage, audit) | core, through the opened store | the upgrade boot, after the config plan and before the config write |

A plugin converts itself even when the engine is not upgraded: install a newer plugin under an
unchanged Busbar and it converts its own settings on its next open. Core then writes the plugin's
converted settings back into `config.yaml` through the same writer, and `config_version` does not
move. A plugin that finds settings newer than it knows refuses that instance and writes nothing.

A section from 1.5.5 that no installed plugin adopts is never dropped. The plan names it, says it
is kept as written, and says to install the plugin that adopts it. Until you do, the boot refuses
the section as unknown.

## A stamp never skips a store's own check

`config_version` says only that core's own keys were converted. A stamped config still goes
through each store's own format check on every open, and through core's record-format check. Do
not add or edit a stamp to get past a conversion: the store still refuses, and the config is then
wrong for the keys it did not convert.

## Reach is kept, consent is never invented

Where a newer format denies by default, the upgrade writes the reach you had, explicitly, and
warns: for example a wildcard where the old release allowed everything. It never widens what a
key, role or hook could reach. It never writes a plaintext acceptance, a trust grant or a
private-network allowance you did not hold. Review every `migration:` warning that mentions a
wildcard after an upgrade, and narrow it on purpose.
