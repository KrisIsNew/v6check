# Contributing

Issues and pull requests are welcome, small ones especially.

## Before you start

For anything larger than a fix, open an issue first and say what you want to
change and why. It saves writing code that does not fit: the service is meant
to stay one small binary with few dependencies, and a new dependency needs a
reason.

Security problems do not go in an issue; see `SECURITY.md`.

## Making a change

    cargo fmt
    cargo clippy --all-targets -- -D warnings
    cargo test

All three must pass; CI runs them again together with `cargo audit`.

- A change comes with its test. The tests need no network: logic runs
  against fakes, the resolver against a DNS server on a loopback port.
- One change, one intent, one commit. The first line of the message says
  what the commit does, in up to 72 characters; add a body only when the
  reason is not obvious.
- Anything that touches what the service is allowed to connect to, look up
  or keep belongs in `DECISIONS.md` as well, with the reasoning.
- British English in code comments, documentation and commit messages.

## Pull requests

`main` is protected: changes arrive through a pull request, the `test` and
`audit` checks must pass, and commits must be signed. Say in the description
what changed and how you checked it.

By contributing you agree that your work is released under the MIT licence
of this repository.
