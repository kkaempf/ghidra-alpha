# DEC Alpha processor extension for Ghidra

This extension supports the Digital Equipment Cooperation (DEC) Alpha family of processors for [Ghidra](https://ghidra-sre.org)

## Requirements

- Ghidra
- Knowledge on how to use Ghidra

## Installation

1. Download a [prebuilt ghidra-alpha release](https://github.com/kkaempf/ghidra-alpha/releases) matching your version of Ghidra
1. (optional) or build it yourself, see below
1. Start Ghidra
1. Go to `File` -> `Install Extensions`
1. Press the plus icon ("Add extension")
1. Choose the downloaded (or built) ghidra-alpha zip file
1. Restart Ghidra when prompted to activate the extension

You now have three Alpha processors (21064, 21164, 21264) and three operating systems (DEC Unix, OpenVMS, Windows NT) to choose from.

## How to build

### With VS Code and Docker

Open the directory in a VS Code instance and then reopen it in a devcontainer.

In a new terminal window type
```
./gradlew
```

### Otherwise

As a prerequisite, you need to have a Ghidra installation somewhere
(an actual installation, not a copy of Ghidra source code !).

```
export GHIDRA_INSTALL_DIR=/path/to/ghidra
./gradlew
```

or

```
./gradlew -Pghidra.dir=/path/to/ghidra
```

You can then find a built extension .zip in the `dist` directory.

# Testing

`make test` checks disassembly with sleigh-lift.

`make emutest` checks the byte-manipulation instructions in Ghidra's
p-code emulator. It needs [pyghidra](https://pypi.org/project/pyghidra/)
and a Ghidra install with this module linked in as above:

~~~
make emutest GHIDRA_DIR=/usr/lib64/ghidra PYTHON=/path/to/venv/bin/python
~~~

# Analyzer and loader

`make analyzer` builds `lib/Alpha.jar`, which Ghidra picks up from the
module. It adds a gp-relative reference analyzer and an "Alpha ECOFF
(Tru64 UNIX)" loader for Tru64 (Digital UNIX, DEC OSF/1) executables
and shared libraries. The loader reads symbols from the ECOFF symbol
table, `.dynsym`, and `.pdata`, and names calls to imports through the
GOT.

# License

Licensed under the Apache License, Version 2.0.
