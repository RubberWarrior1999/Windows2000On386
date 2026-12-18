# Windows2000On386 ISO Builder

The Windows x64 release includes **Windows2000On386-ISO-Builder.exe** with
Python, Tcl/Tk, pycdlib and all recipes embedded. No Python installation is
needed to run it. Output paths are prepared automatically. Click
**Elegir ISO original y crear** and select only
your original supported ISO; the patch is already embedded. See README.es.md and BUILD-PORTABLE.md for usage,
validation scope, source builds and library replacement.

Windows desktop GUI and CLI for building experimental Windows 2000 386 media
from a user-owned, exact supported source ISO. Run
**Abrir-Windows2000On386.cmd** with Python 3.10+ and Tkinter installed.
The included pycdlib source removes the need for a package download.

Select only the source ISO. A unique job directory, workspace and output ISO
are created under Downloads/Windows2000On386. Every component recipe is bound to input and output hashes.
Changed CABs are fully read back with Microsoft's Cabinet.dll. The new ISO
preserves ISO9660/Joliet aliases and the original NT no-emulation boot image.
The GUI and command line share one engine; cancellation preserves checkpoints.
The exact registered source already includes unattended WINNT.SIF settings,
including Ignore signing policies; the builder preserves those source settings.
It does not claim the registered source is unmodified official installation media.

The profile uses normal boot animation and normal display selection, restores
original Autochk and Win32k and does not disable WFP/SFC or signature policies.
It excludes the private 86Box-only 200 ms timer and unadmitted v67 experiments.
No Windows media, full OS binaries, keys or repaired disk images are included.

**Experimental:** verified media construction does not certify clean installation,
desktop, native shutdown, persistence or physical 386 hardware. Full installation
from this new composition still requires operational validation.

See [Spanish instructions](README.es.md) for supported hashes, CLI syntax,
storage settings and recovery. See `VALIDATION.json` and [credits](CREDITS.md).
