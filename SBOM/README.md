# SBOMs of Pathos

One CycloneDX 1.6 SBOM per released version of the image `ghcr.io/apalala-sprl/pathos`,
gzip-compressed: `pathos-X.Y.Z.cdx.json.gz`.

```bash
curl -sL https://github.com/Apalala-sprl/Pathos/raw/main/SBOM/pathos-2.1.1.cdx.json.gz | zcat > pathos-2.1.1.cdx.json
```

## What they contain

- **Every crate** of the dependency graph, from `cargo-cyclonedx`: purl, licences,
  dependencies. The Rust standard library is its own component.
- **The functions actually present in the binary**, for each crate, read from the DWARF debug
  information of the release binary before it is stripped (`debug = limited`): code the linker
  kept, plus code inlined elsewhere. Each function is an `evidence.occurrences` entry:
  - `symbol`: demangled Rust path, without hash;
  - `location`: source file, relative to the crate;
  - `line`: declaration line;
  - `additionalContext: "inline"` when the function has no standalone copy.

  This lets you tell whether a vulnerable function of a dependency is in the binary at all.
- Crates with no code in the binary (procedural macros, build-time only) carry
  `apalala:sbom:code-dans-le-binaire = non`.
- `metadata.properties` gives the totals (`apalala:sbom:fonctions`,
  `apalala:sbom:fonctions-inlinees-seulement`, `apalala:sbom:fonctions-non-rattachees`) and the
  compiler (`apalala:sbom:rustc`).

The Debian packages of the distroless base image are not listed here. Scan the image for
those, e.g. `syft ghcr.io/apalala-sprl/pathos:X.Y.Z`.

## Versions up to 2.1.1: rebuilt

These versions were released before SBOMs were produced at compile time. Their SBOMs were
rebuilt on 2026-12-15 from the `vX.Y.Z` source tag, with the toolchain named in each tag's
Dockerfile (`rust:1.96-bookworm`) and the locked dependencies (`Cargo.lock`). Two properties
state this:

- `apalala:sbom:reconstruit`: date, tag, commit and compiler of the rebuild.
- `apalala:sbom:binaire-identique`: whether the machine code (`.text` section) of the rebuilt
  binary equals the published one.

For every rebuilt version it is **`non`**, and the cause is known. The published images are
reproducible: rebuilding the 2.1.1 tag with its own release profile gives a binary identical
byte for byte to the published one (same sha256). Listing the functions needs DWARF debug
information (`debug = limited`), and with thin LTO that changes some code generation choices,
so the analysed binary differs slightly from the published one. The crate list is exact, since
the dependencies are locked; the function list may differ from the published binary in a few
inlining decisions.

From 2.2.0 on, the SBOM is produced by the build of the released image itself. It is also
shipped inside the image, at `/usr/share/doc/pathos/sbom/pathos.cdx.json.gz`, and published
here with each release.

## Versions

| Version | Components | Functions | Compiler |
|---|---|---|---|
| [2.1.1](pathos-2.1.1.cdx.json.gz) | 420 | 60 865 | rustc 1.96.1 |
| [2.1.0](pathos-2.1.0.cdx.json.gz) | 420 | 60 876 | rustc 1.96.1 |
| [2.0.4](pathos-2.0.4.cdx.json.gz) | 420 | 59 835 | rustc 1.96.1 |
| [2.0.3](pathos-2.0.3.cdx.json.gz) | 420 | 59 570 | rustc 1.96.1 |
| [2.0.2](pathos-2.0.2.cdx.json.gz) | 420 | 59 616 | rustc 1.96.1 |
| [2.0.1](pathos-2.0.1.cdx.json.gz) | 420 | 59 622 | rustc 1.96.1 |
| [2.0.0](pathos-2.0.0.cdx.json.gz) | 420 | 59 587 | rustc 1.96.1 |
| [1.9.3](pathos-1.9.3.cdx.json.gz) | 303 | 49 741 | rustc 1.96.1 |
| [1.9.2](pathos-1.9.2.cdx.json.gz) | 303 | 49 728 | rustc 1.96.1 |
| [1.9.1](pathos-1.9.1.cdx.json.gz) | 303 | 49 590 | rustc 1.96.1 |
| [1.9.0](pathos-1.9.0.cdx.json.gz) | 303 | 49 542 | rustc 1.96.1 |
| [1.8.0](pathos-1.8.0.cdx.json.gz) | 303 | 49 290 | rustc 1.96.1 |
| [1.7.0](pathos-1.7.0.cdx.json.gz) | 303 | 48 621 | rustc 1.96.1 |
| [1.6.0](pathos-1.6.0.cdx.json.gz) | 292 | 47 246 | rustc 1.96.1 |
| [1.4.0](pathos-1.4.0.cdx.json.gz) | 288 | 45 362 | rustc 1.96.1 |
| [1.3.0](pathos-1.3.0.cdx.json.gz) | 288 | 45 128 | rustc 1.96.1 |
| [1.2.2](pathos-1.2.2.cdx.json.gz) | 237 | 43 667 | rustc 1.96.1 |
| [1.2.1](pathos-1.2.1.cdx.json.gz) | 237 | 43 423 | rustc 1.96.1 |
| [1.2.0](pathos-1.2.0.cdx.json.gz) | 237 | 43 401 | rustc 1.96.1 |
| [1.1.0](pathos-1.1.0.cdx.json.gz) | 235 | 41 783 | rustc 1.96.1 |
