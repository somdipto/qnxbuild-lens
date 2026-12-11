# qnxbuild-lens

Static analysis for QNX Neutrino **8.0** `.build` scripts, the mkifs build
files that describe a system image.

`mkifs` fails late and quietly: a missing `procnto` line, a duplicated
destination, a `+script` block without a `#!` line or a `[type=link]` pointing
at a module that is not in the image all produce an image that builds and then
does not boot, or a build that stops deep in the process with a message about a
file you did not write. `qnxbuild-lens` reads the script the way `mkifs` does
and reports those problems before you run the build.

It is a host tool: it runs on Linux, macOS or Windows, needs no QNX install and
no target hardware, and analyses the script plus (optionally) the host build
tree the script copies from.

## Why this is QNX-specific

The `.build` format is a QNX format, not a generic makefile dialect:

* Statements are `name = value` or `name = { ... }`, and a block is a command
  list for the boot image rather than a shell script.
* Attributes in square brackets (`[virtual=x86_64,elf]`, `[type=link]`,
  `[+script]`, `[perms=0755]`, `[search=/proc/boot]`) are sticky: they apply to
  the following statements until replaced, which is why a missing attribute
  three lines up changes the meaning of a line much later.
* The bootstrap block has to load a `procnto*` microkernel; the `.script` block
  runs inside the image and its first line is an interpreter line.
* `[type=link] /usr/lib/ldqnx.so.2=/proc/boot/libc.so` is a single entry whose
  text contains `=`, so it cannot be parsed like an assignment.

The parser and the checks encode those rules. Every finding names the rule and
the line, and nothing is reported that the script does not actually imply.

## Install

Nothing to install: it is one file with no third-party dependencies.

```sh
python3 qnxbuild_lens.py check image.build
```

Or install the command:

```sh
pip install .
qnxbuild-lens check image.build
```

Python 3.9 or newer.

## Use

```sh
python3 qnxbuild_lens.py check image.build
python3 qnxbuild_lens.py check image.build --json
python3 qnxbuild_lens.py check image.build --host-root "$QNX_TARGET/.." --min-severity error
python3 qnxbuild_lens.py check image.build --require image
```

Exit codes: `0` clean at the requested severity, `1` findings at or above it,
`2` a file that could not be read or parsed.

`--host-root` points at the tree the script copies from (usually
`$QNX_TARGET/..`). With it, the tool also checks that every `[search=]` path
exists and that every file a copy statement names is actually there.

## Checks

| check | severity | what it catches |
| --- | --- | --- |
| `bootstrap-missing` | error | no `.bootstrap` block at all |
| `bootstrap-no-procnto` | error | bootstrap never loads a `procnto*` kernel, so the image cannot boot |
| `boot-script-missing` | warning | no `.script` block, so the image starts with an empty script |
| `script-no-shebang` | warning | a `+script` block whose first line is not `#!` |
| `duplicate-destination` | error | two statements writing the same path |
| `link-malformed` | warning | `[type=link]` entry that is not `target=source` |
| `link-target-undefined` | warning / note | link target not produced by the script (note when it sits in a declared search path) |
| `raw-without-offset` | warning | `+raw` with no `offset`, so mkifs places it at 0 |
| `attr-conflict` | error | `+script` and `+raw` on the same statement |
| `perms-not-octal` | error | `perms=` that is not an octal mode |
| `perms-out-of-range` | error | `perms=` above `07777` |
| `image-attr-invalid` | error | `image=` that is not a number |
| `empty-block` | warning | block with no entries |
| `unknown-attribute` | note | attribute name mkifs does not know |
| `search-path-missing` | warning | `[search=]` directory missing under `--host-root` |
| `module-file-missing` | warning | copy statement whose source file is not under the search path |
| `required-attribute-missing` | error | `--require` attribute absent from a block |

## Tests

```sh
python3 -m unittest test_qnxbuild_lens -v
```

Sixteen tests cover the parser (blocks, sticky attributes, link statements,
comments, unterminated input) and every check, including the host-tree checks
against a temporary directory. `clean.build` is a realistic image that passes;
`broken.build` is a deliberately wrong script that trips eight findings.

## Limitations

* It analyses scripts; it does not run `mkifs` and does not replace it.
* Module-file and search-path checks only run with `--host-root`, because
  without a build tree there is nothing on disk to resolve against.
* The `procnto` check looks for the name in the bootstrap block. A bootstrap
  that loads the kernel through an unusual alias would need that alias added to
  `PROCNTO_RE`.
* It does not evaluate shell syntax inside `.script`; it checks the parts mkifs
  itself cares about.

## Licence

MIT. See `LICENSE`.
