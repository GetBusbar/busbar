---
title: "BUSBAR-3412: A protocol word is declared by two loaded planes"
description: "What Busbar error BUSBAR-3412 means, why it happens, and how to fix it."
slug: docs/1.6/errors/BUSBAR-3412
---

**Area:** Config (3xxx) · **Severity:** fatal · **Since:** 1.6.0

## What it means

Two admitted planes declare the same upstream protocol word (the protocol a `providers:` entry speaks), so the entry could not be given to one of them. The message names the word and both planes. It is refused at startup, on `--validate` and on a configuration reload, even when no entry or registration uses the word.

## How to fix it

Load only one of the two planes, or install a plane image that does not declare the word, then restart.

---

[All error codes](/docs/1.6/errors/) · This page is generated from the Busbar source; do not edit it by hand.
