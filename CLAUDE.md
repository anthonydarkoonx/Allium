# Working on Allium

Allium is an onion-routing network over UDP, in Rust. The repository is **public**: keep personal details, keys and local machine setup out of commits, release notes and docs.

## Who uses it

This is the owner's own project. Nobody else runs it, and the only deployment is their test VMs. There is no live network to upgrade or keep compatible with.

## Releases

**Every major change gets a new release.** A change is major if it alters behaviour, security, the wire protocol or a dependency. Changes to documentation alone don't get one.

Versions run `v12.00`, `v12.01`, `v12.02` and so on. The crates use semver, which has no leading zero: `v12.01` is `12.1.0`.

1. Set the version in all five `Cargo.toml` files, then run `cargo update --workspace --offline` in `Client/`, `Relays/` and `Authority/`.
2. Update `README.md`, `DOCUMENTATION.md` and `SECURITY-STATUS.md`: what the change affects, the version they state and the test counts.
3. Run the three end-to-end scripts (`e2e-loopback.sh`, `e2e-guard-history.sh`, `e2e-hs-publish-load.sh`). CI does not run them.
4. Commit, push, and wait for CI to pass on that commit.
5. Tag it, then `gh release create vX.YY --verify-tag --latest`.
6. **Update the test VMs** after every major change: put the new authority, relay and client binaries on them and restart what was running. After resuming a saved VM, set its clock first, since signed votes are refused when clocks disagree. Running tests on the VMs still needs asking.

Release notes say what changed, what users must do when upgrading, what was tested, what was **not** tested, and what is still open.

## Working rules

- **Update the tests with every major change:** add or change tests so they cover what changed, and say where that wasn't possible.
- **Update `README.md`, `DOCUMENTATION.md` and `SECURITY-STATUS.md` on every major change.** Read all three against the change, not only their headings, and fix whatever it makes out of date.
- Ask before running tests, including the end-to-end scripts.
- Commit, push and publish only when asked.
- Report failed or skipped checks plainly.

## Layout

- `Client/`, `Relays/` and `Authority/` are separate workspaces. `Relays/allium` and `Authority/allium` are separate copies of the library and differ from each other, and `Client/` is its own implementation. A protocol change has to be made wherever it applies.
- Dependencies are vendored (`vendor/`, `vendor-server/`) and builds are offline. `./verify-vendor.sh` checks them.
- `SECURITY-STATUS.md` records what is fixed and what is still open.
