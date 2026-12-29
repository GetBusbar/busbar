# Owner rulings (abi-frozen)

A commit that changes a path guarded by `tools/ci-checks/src/abi_frozen.rs` needs a trailer `Owner-Ruling: <id>`.
The trailer only counts when it names a ruling the owner signed:

- `<id>.ruling` holds the statement: the line `busbar-owner-ruling v1`, the line `id: <id>`, a blank line, then the ruling's words.
- `<id>.ruling.sig` holds the owner's signature over that statement. He makes it with his hardware key:
  `/opt/homebrew/opt/openssh/bin/ssh-keygen -Y sign -n busbar-release -f ~/.ssh/busbar-release-2026a <id>.ruling` (one touch;
  macOS's /usr/bin/ssh-keygen has no FIDO provider, so use Homebrew's OpenSSH).

The check verifies the signature with `ssh-keygen -Y verify -I busbar-release -n busbar-release` against
`release/allowed_signers`, using the trust file as it stood before the push.
Two rulings given before this registry existed are admitted unsigned: OWNER-D_NEED-2026-12-02 and OWNER-ABI-RESTORE-2026-12-02.

A commit already merged without a trailer can't be amended. It is admitted only by a ruling the owner signed that names
its full commit id on a line of its words: `admits: <40 hex digits>`. A grandfathered id admits nothing.
