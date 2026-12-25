# Working on Home Secure

- Design, risks and decisions: `docs/architecture.md`. Wire formats:
  `docs/protocols/`; the messages of the app and between devices are made from `proto/` with
  `cargo run -p hs-proto-gen`. How the app should feel: `docs/design.md`; read it
  before changing anything people see. The owner wants the experience
  seamless, intuitive and minimal, as Google or Apple would make it, and
  treats a clunky flow as a defect.
- Merge your own pull requests once CI is green; do not wait for the owner.
- The repo uses Git's SHA-256 object format; use `gh api` REST calls for
  pull requests.
