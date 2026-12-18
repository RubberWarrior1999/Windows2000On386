# Credits and licences

Workflow inspiration: Bob Pony's [Win7on486](https://github.com/TheBobPony/Win7on486).
No code from that project is copied. Its Windows 7-specific patching and bypasses
are not part of this Windows 2000 builder.

The GUI/CLI workflow and ISO/CAB/delta components build on RubberWarrior1999's
Win9xOn386 app. Adapted files: util.py, recipe.py, fixed_dates.py, cabinet.py,
fdi.py, iso_common.py. The original MIT licence is preserved in
`third-party/Win9xOn386-MIT.txt`. This version adds native NT no-emulation
mastering, complete namespace readback, Windows 2000 profiles, in-memory FDI
processing and normal-boot policy.

pycdlib 1.22.0 by Chris Lalancette is included, unmodified, as Python source in
`vendor/pycdlib`, under LGPL-2.1-only. Its licence is in
`vendor/pycdlib-1.22.0.dist-info/licenses/COPYING`. You may replace the library
source. The portable executable also embeds this library; the full corresponding
source and licence are supplied in the source release. To replace or modify it,
extract the source package, edit `vendor/pycdlib`, and pass its `vendor` directory
using `--python-modules` before imports. Keep matching distribution metadata,
or rebuild the executable with
`build_portable.py`. Neither modification nor rebuilding requires Windows media.
Upstream:
https://github.com/clalancette/pycdlib

The portable build bundles CPython and Tcl/Tk with their original licence files.
PyInstaller 6.22.3 is used as a build tool under its GPL licence with the
bootloader exception: https://pyinstaller.org/en/stable/license.html
No signing certificate is included. The executable is not Authenticode-signed.

Microsoft Cabinet.dll, expand.exe and makecab.exe are used from the host Windows
installation and are not redistributed. Windows components are reconstructed
only from the user's exact supported installation medium. The patch recipes
contain copy ranges and replacement data, not complete OS images or binaries.
Windows and Microsoft names belong to their respective owners. No affiliation
or endorsement is implied. This app is not licensed by Bob Pony or Microsoft.

The MIT notice applies to the named reused components. This document does not
assign a new blanket licence to the historical research or Microsoft material.
