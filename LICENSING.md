# Licensing

This page is a plain-language summary, not legal advice.

## What the repository says today

Version 0.4.0. Every package manifest (the Cargo crates, `pyproject.toml` and
`web/package.json`) declares **AGPL-3.0-only**, an OSI-approved licence, and the
root [`NOTICE`](NOTICE) file says the same.

| Artifact | Registry | Package name |
|---|---|---|
| Core library | crates.io | `luau-core` |
| Command-line tool | crates.io | `luau-cli` (installs `luau-decompiler`) |
| Python wheel | PyPI | `luau-decompiler` |

Both the root [`LICENSE`](LICENSE) file and the packaged copy in
`crates/luau-core/LICENSE` contain the verbatim GNU Affero General Public
License v3.0 text alongside [`NOTICE`](NOTICE) (AGPL-3.0 Section 7(b)
attribution notice). Earlier snapshots distributed under MIT remain available
under MIT.

## What AGPL-3.0-only means for users

- **Local and private use** (running the CLI, or importing the Python library
  in your own offline scripts and CI) is not affected by the AGPL clause about
  software offered to users over a network (section 13).
- **Hosted services** are affected: if you modify the decompiler and let users
  interact with it over a network (a web decompiler, a public bot), you must
  offer those users the source of your modified version under AGPL-3.0-only.
- **Distribution** of the software, or of works that include or link it, carries
  the usual copyleft source requirements.
