# Windows 2000 USP5.1 on 80386: technical history v1–v26

Retrospective documentation for October 7–14, 2026. Cutoff: ISO v26, built October 14 at 00:49 EDT (04:49 UTC). Guest-log dates, sometimes 1992, are not treated as real dates. This documentation work read existing files; it did not launch, pause or modify the VM.

## Scope, results and evidence

A Windows 2000 SP4/USP5.1 desktop was reached with an 80386-D1 CPU in 86Box. The route required successive iterations and repairs to preserved copies of an existing installation. That installation also booted on Supermicro 370SLM with Mendocino and Samuel; keyboard, Microsoft InPort, PS/2 and Microsoft serial input were physically confirmed. This does not certify every motherboard, peripheral or installed service, or a clean v26 installation.

This history distinguishes five states: static candidate, validated/compiled site, passing offline test, observed execution, and physical user confirmation. A candidate list is not an applied patch. Opcode tests are not full driver execution. GUI mode Setup has finished does not establish a healthy desktop or successful next boot. Build-time reports may say a version was not booted while later observations record its execution; those chronological states are kept separate.

Reconstruction uses 30 canonical kernel manifests from v3–v11 and v14–v19, build/diagnostic reports, scripts, catalogs, JSONL histories and human confirmations in this chat. It is not a literal transcript of every turn. Selected original evidence is preserved in source-evidence.zip with its hash index. Commercial binaries, RAM and disks are referenced by path/hash rather than duplicated in this documentation package.

## Reading the appendices

- `sites-unique.csv`: every distinct site by module, SHA-256, RVA, bytes and domain; includes verified file offset, first/last manifest iteration and admitting kernels.
- `sites-history.csv.gz`: every compiled record from every preserved canonical manifest. Repetition across UP/MP or iterations is not a new failure.
- `CATALOGUE-SITES.md` and `index.html`: readable catalog and local search by module, instruction or address.
- `kernel-metadata.json`: hooks, #UD/#PF paths, CR4/COW/animation thunks, hashes, sizes, counters and relocation location for each kernel. Complete implementation bytes remain in archived source/manifests/assembly where preserved.
- `direct-patches.csv/json`: before/after bytes and offsets for direct loader/kernel/LSASRV/SFC control-flow changes. This is a control-site table, not a bytewise diff of entire PE/CAB sections; structural changes are recorded by builders/manifests.
- `iso-manifest.csv/json`: media and disk-variant identity v1–v26. v22/v23 reused ISO v21.
- `rejected-manifest-records.json`: builder-rejected sites. Unresolved contexts, exclusions and broader audit are also preserved in the ZIP; this list does not replace that audit.
- `source-index.json` and `source-evidence.zip`: selected sources with original hash and archived UTF-8 text hash, with product keys redacted. This is not a standalone kit containing every dependency/binary required to build Windows.

## Source and hardware

Source: `C:\Users\user\Downloads\Windows 2000 (SP4).iso`, 594280448 bytes, SHA-256 `75ae5e4980e074377d3f0c2ab2e82dff0e3f80400da13c8e2d5a1479d2ccda1f`. Although named SP4, it contains USP 5.1.2195.24 060712 and mixed revisions. NTOSKRNL/NTKRNLMP are 5.0.2195.7376; Standard PC HAL is 5.0.2195.6655; NTDLL 5.0.2195.7027; KERNEL32 5.0.2195.7135; UNIPROC WIN32K 5.0.2195.7397. Operational identity is tied to SHA-256 and PE headers, not name/version alone.

Initial configuration: Am386DX40+387, one CPU, 32 MiB, ASUS ISA-386C, ISA VGA/IDE, dynamic recompiler disabled and clock synchronization off. The first HDD was 2016 MiB; later an exactly 2048 MiB FAT16 partition was created. Board/video settings changed during testing; measurements are not all attributed to identical hardware. Later configurations included c747/Cirrus, ATC1762/Am5x86, and Supermicro 370SLM with 128 MiB and Mendocino or Samuel.

NT4 and Me supplied design/test references, not blindly reused offsets, kernels or structures. The XP/486 experiment was later used to compare recovery sources. No 86Box success is extrapolated to physical hardware or SMP.

86Box 5.2 build 8000 executable: `emulator52/86Box.exe`, SHA-256 `3ad763a69d9bd190266c3c9cc33e67e7e0683dafb4f19a32fb30fce466b9c1f9`. The separately prepared UART patch did not replace this executable.

## Address conventions and modification types

An RVA is relative to a loaded PE image; VA = actual base + RVA. File offsets are derived from PE sections, not assumed equal to RVAs. Absolute ISO offsets depend on that medium’s version and file extent. A dump VA is not portable to another load. All 56736 historical catalog records have file offsets calculated against a source binary whose SHA-256 and instruction bytes were verified during documentation.

There are three different interventions: direct loader/kernel/DLL modifications, coverage of an original instruction through the #UD shim, and registry/INF/boot/hardware changes. AFD, TCPIP, WIN32K, KSecDD, TxfAux and update generally retained their original binary bytes: the modified kernel admits their sites. Describing all of them as in-place opcode patches would be incorrect. PCI/mouse binding changes are not 486 instruction patches either.

## Iteration history

### v1 — SETUPLDR CPU admission

Only the opcode at file offset 0x1F2C6 changed: 74 0B → EB 0B (JE → JMP). Its ISO byte is at 0x0BD512C6. The original medium was preserved; both ISO/Joliet views and an exact one-byte difference were checked. The detector/branch passed 524 cases. An independent Am386DX40+387/32 MiB/ASUS ISA-386C VM loaded Setup files, then stopped at Starting Windows 2000: the MP kernel called KeBugCheckEx(0x5D,0x386,0,0,0). The prototype used an auxiliary GRUB4DOS disk with its ATAPI BSWAP fix and 532 separate tests; these are not Windows 2000 kernel tests.

Evidence: [reports/iteration1-iso.json](../../reports/iteration1-iso.json) · [reports/startup-diagnosis.json](../../reports/startup-diagnosis.json)

### v2 — MP kernel family rejection

NTKRNLMP changed 75 0F → EB 0F at RVA/file offset 0x15742E. The PE checksum at 0x128 was recomputed (0x1A2D9A → 0x1A2E10), with 2048 branch cases and CAB extraction verification. CPU rejection was passed, but LOCK XADD at VA 0x804DC69B (RVA 0xDC69B) caused PHASE0_EXCEPTION 0x78 and nested exceptions when the bugcheck path used XADD. The unchanged display did not mean the loader was still the only problem.

Evidence: [reports/iteration2-iso.json](../../reports/iteration2-iso.json) · [reports/iteration2-diagnosis.json](../../reports/iteration2-diagnosis.json)

### v3 — First resident #UD shim

Both UP and MP kernels received a restricted handler for 32-bit XADD/CMPXCHG, BSWAP, and INVLPG via CR3 reload. Code was placed before .reloc to survive loader truncation; saved state and native faults were preserved. There were 7484 passing cases. Setup passed the initial XADD; the next rejection was user-mode NTDLL RVA 0x8006, F0 0F B1 51 04. The capture recorded 97113 XADD, 44554 CMPXCHG and 2736 TLB flushes: execution counters, not test cases.

Evidence: [reports/iteration3-shim-tests.json](../../reports/iteration3-shim-tests.json) · [installer-v3/ntoskrnl.exe.manifest.json](../../installer-v3/ntoskrnl.exe.manifest.json)

### v4 — User mode and identity-guarded drivers

Preferred-base NTDLL, KERNEL32 and CSRSRV sites were added, plus NTFS, VIDEOPRT and VGA through the module list. User ESP recovery, code/operand permissions and a 128-byte first-rejection frame were implemented. A SETUPDD keyboard wait was distinguished from a kernel failure. An exactly 2048 MiB FAT16 partition was prepared; formatting later failed at AUTOFMT RVA 0x961D, LOCK CMPXCHG.

Evidence: [reports/iteration4-keyboard-wait.json](../../reports/iteration4-keyboard-wait.json) · [reports/iteration4-format-fault.json](../../reports/iteration4-format-fault.json)

### v5 — AUTOFMT formatter

Twenty-five AUTOFMT sites were admitted; the referenced audit found none of those instructions in UFAT, UNTFS, ULIB or FMIFS. UP+MP passed 11662 cases. Formatting the 2048 MiB FAT16 volume succeeded and Setup moved to file listing/copying. The next rejection was AUTOCHK RVA 0x790A. An early note says 26 candidates; the later validated count is 25 after excluding a data match.

Evidence: [reports/iteration5-shim-tests.json](../../reports/iteration5-shim-tests.json) · [reports/iteration5-formatter-runtime.json](../../reports/iteration5-formatter-runtime.json)

### v6 — AUTOCHK and balanced dispatch

The 25 valid AUTOCHK sites and balanced RVA dispatch were added. A false BSWAP ECX at RVA 0x2134 was excluded because it belonged to a relocatable DWORD. File copying completed, but HIVESYS.INF entered a #PF retry loop at VA 0x804DB57B, operand 0xE100EE4C, PTE 0x003E6861. The shim required hardware RW while MmAccessFault returned success without changing it. Evidence was preserved before repair.

Evidence: [reports/iteration6-hivesys-livelock.json](../../reports/iteration6-hivesys-livelock.json) · [reports/iteration6-checkpoint.json](../../reports/iteration6-checkpoint.json)

### v7 — MP PTE handling and installed-disk boot

The MP supervisor path admitted present+software-Write+Dirty without hardware RW, excluding COW/prototype; PDE/PTE were not edited. There were 12276 passing cases plus 384 focused checks. Hive construction progressed. Repeated CD setup boot was corrected by changing the auxiliary MENU.LST to root(hd0,0)/chainloader +1, preserving NTLDR/BOOT.INI. The UP v7 kernel loaded from WINNT.1, then STOP 1E/C000001D occurred at KSecDD RVA 0xA013.

Evidence: [reports/iteration7-native-pte-evidence.json](../../reports/iteration7-native-pte-evidence.json) · [reports/v7-installed-boot-correction/verification.json](../../reports/v7-installed-boot-correction/verification.json) · [reports/v7-installed-bsod-15988/bugcheck-analysis.json](../../reports/v7-installed-bsod-15988/bugcheck-analysis.json)

### v8 — KSecDD

KSecDD CMPXCHG RVA 0xA013 and XADD RVA 0xA69F were covered by exact identity; the driver file was unchanged. There were 12724 passing cases. A preserved copy booted with resident v8 verified, then failed at WIN32K RVA 0x73D63, LOCK XADD. A secondary CR4 diagnostic read overwrote global bugcheck data; the initial cause was separated from the cascade.

Evidence: [reports/iteration8-ksec-catalog.json](../../reports/iteration8-ksec-catalog.json) · [reports/v8-installed-bsod-8788/bugcheck-analysis.json](../../reports/v8-installed-bsod-8788/bugcheck-analysis.json)

### v9 — WIN32K and diagnostic CR4

WIN32K gained 48 sites (43 XADD, 2 CMPXCHG, 3 BSWAP). Two CR4 reads per kernel were redirected to thunks returning EAX=0 only on family 3 and executing the original read on other families. UP: 0x21668/0x30B8F; MP: 0x2289E/0x32A07. The shim passed 14484 cases and CR4 passed 1024. C0000135/WINSRV followed: the file existed, but an installed UP KERNEL32 variant used CMPXCHG at 0xB609 instead of the other variant’s LOCK CMPXCHG at 0xB608.

Evidence: [reports/iteration9-win32k-catalog.json](../../reports/iteration9-win32k-catalog.json) · [reports/iteration9-cr4-tests.json](../../reports/iteration9-cr4-tests.json) · [reports/v9-setup-restarted-23280/setup-restart-analysis.json](../../reports/v9-setup-restarted-23280/setup-restart-analysis.json)

### v10 — UP variants and copy-on-write

Installed variants and a restricted MmAccessFault wrapper were added to privatize user COW pages through the native memory manager. This is not global CR0.WP emulation or arbitrary PTE editing. There were 16892 passing cases. Graphical Setup reached Please wait and passed the previous WINSRV failure. NTDLL CMPXCHG8B exceptions remained; resident WINTRUST/MSVCRT and other DLL code was compared to avoid attributing slowness to unproven corruption.

Evidence: [reports/iteration10-status.json](../../reports/iteration10-status.json) · [reports/iteration10-cow-tests.json](../../reports/iteration10-cow-tests.json) · [reports/iteration10-indirect-integrity.json](../../reports/iteration10-indirect-integrity.json)

### v11 — NTDLL CMPXCHG8B and LSASS

LSASS’s exception at 0x77FBB232 was identified as LOCK CMPXCHG8B [EBP]. Three exact NTDLL sites were admitted: VA 0x77FBB1F4/216/232, RVA 0x3B1F4/0x3B216/0x3B232. The failed-comparison write cycle was also corrected. The final revision passed 18580 cases and kept LSASS alive with LSA_RPC_SERVER_ACTIVE and SC_AutoStartComplete signaled. Reports marked before-writeback preserve earlier revisions separately.

Evidence: [reports/iteration11-lsass-fix.json](../../reports/iteration11-lsass-fix.json) · [reports/iteration11-cx8-catalog.json](../../reports/iteration11-cx8-catalog.json)

### v12 — LFH-disabled control

The v11 kernel was retained and UseLowFragHeap changed from 1 to 0 in the copy and HIVESFT.INF. This was a policy control, not another shim expansion. LSASS used the classic heap and no CX8 emulation was observed in the compared capture. This supports the LFH/CX8 mechanism without establishing total speedup or completion.

Evidence: [reports/iteration12-lfh-off.json](../../reports/iteration12-lfh-off.json) · [reports/lsass-lfh-selection/report.json](../../reports/lsass-lfh-selection/report.json)

### v13 — LFH gated by actual CX8

Registry opt-in was preserved and LSASRV modified: hook RVA 0x359C3, thunk 0x6E560. LFH is requested only when opt-in is enabled and SharedUserData[0x7FFE0276] reports real CX8. Only the displaced operand relocation at RVA 0x359C5 was removed; module data uses call/pop addressing. There were 144 cases across three bases. Kernel v11 stayed unchanged. After the final SVCPACK catalog, SHLWAPI failed at 0x70AAB2DD, LOCK CMPXCHG, motivating v14.

Evidence: [installer-v13/lfh-policy.json](../../installer-v13/lfh-policy.json) · [reports/iteration13-wait-followup.json](../../reports/iteration13-wait-followup.json)

### v14 — Setup DLLs and failed CMPXCHG

The audit covered 1010 PE images/797 DLLs and validated 1142 sites in 22 variant records. SHLWAPI was added and the failed-CMPXCHG write cycle corrected, preserving v13 LSASRV policy. There were 34140 passing cases. v14 reached Installing Devices (first observation October 10, 00:56:38 EDT), then failed at AFD RVA 0x125E6, LOCK XADD. A historical services.exe exception at ESENT RVA 0x60F4D, LOCK XADD, was also recovered and strongly associated with the security setup error, but without a complete stack.

Evidence: [reports/iteration14-summary.json](../../reports/iteration14-summary.json) · [reports/v14-security-20261010T0647/diagnostico.md](../../reports/v14-security-20261010T0647/diagnostico.md)

### v15 — First preventive driver expansion

The audit preserved 790 unique images, 130 installed SYS PE files and candidates requiring validation. It added 2014 sites from 37 images, including AFD 0x125E6, 52 reviewed ESENT sites and TCPIP CMPXCHG8B 0x148B9. The builder’s actual module selection was expanded and driver dispatch balanced. There were 67344 passing cases. A second AFD BSOD at RVA 0x1166D demonstrated that earlier static reachability had missed a real path.

Evidence: [reports/iteration15-summary.json](../../reports/iteration15-summary.json) · [reports/v15-bsod-20261011T1408/diagnostico.md](../../reports/v15-bsod-20261011T1408/diagnostico.md)

### v16 — Expanded coverage and per-site tests

An additional 188 sites from 16 images were added; AFD reached 276 canonical covered instructions. Prefix aliases, overlaps and 13 unresolved contexts were reviewed rather than treating data as code. Initial tests passed 71060 cases, followed by 87980 additional cases for all 2323 sites from 43 driver images across both kernels and 33 feature cases. Future builds gained a hash-bound matrix gate. With the logo enabled, BOOTVID DPC saturation was observed: 118/120 samples inside drawing, requested period 50 ms.

Evidence: [reports/iteration16-informe.md](../../reports/iteration16-informe.md) · [reports/iteration16-pruebas-drivers.md](../../reports/iteration16-pruebas-drivers.md) · [reports/v16-bootvid-investigation-20261011T2009/diagnostico.md](../../reports/v16-bootvid-investigation-20261011T2009/diagnostico.md)

### v17 — Logo retained with 200 ms animation

Only the periodic animation interval changed from 50 to 200 ms; the initial delay and logo stayed intact. Tests passed 157760 cases, including 384 animation cases. Resident period was verified and samples showed execution outside BOOTVID. The wizard appeared at 05:01 EDT on October 12 after SP-FD72D.CAT. Later MSDTC/dllhost/setup failed in TxfAux, and update.exe also failed; SYS coverage did not automatically cover these EXEs/DLLs. Indeo/WMI errors, timeouts and on-disk kernel restoration were documented. GUI mode Setup has finished did not imply a healthy desktop or correct next boot.

Evidence: [reports/iteration17-informe.md](../../reports/iteration17-informe.md) · [reports/v17-first-wizard-observation.json](../../reports/v17-first-wizard-observation.json) · [reports/v17-setup-final-error-20261013T0402/diagnostico.md](../../reports/v17-setup-final-error-20261013T0402/diagnostico.md)

### v18 — TxfAux, update, SP4.CAB and SFC experiment

Added 159 TxfAux sites (134 LOCK XADD/25 LOCK CMPXCHG) and 13 sites from three update.exe variants extracted without execution from six packages. SP4.CAB was rebuilt: two replaced kernels, 156 other members identical. A private SHA-256-limited SFC policy was tried; it was neither a Microsoft signature nor a global WinVerifyTrust override. Offline tests passed 175334 cases, but installation/trust validation remained pending. The resumed copy failed at TCPIP RVA 0x45BAD, already cataloged: dispatch was consulting a stale boot-module list.

Evidence: [reports/iteration18-informe.md](../../reports/iteration18-informe.md) · [reports/v18-bsod-20261013T0520/diagnostico.md](../../reports/v18-bsod-20261013T0520/diagnostico.md)

### v19 — Active module list and Winlogon failure

PsLoadedModuleList became the first choice, with KeLoaderBlock fallback when the live list was unavailable or lacked the module. Tests passed 175358 cases, including 24 extra coexistence cases. Resident shim was verified. C000021A followed: Winlogon exited with status 0x80. Its internal faulting instruction was not recovered. A control using kernel v19, corrected SP4.CAB and original SFC kept Winlogon/LSASS/Services alive and reached Explorer/RunOnce, strongly implicating the SFC modification without locating its exact defect.

Evidence: [reports/iteration19-dispatch-fix.md](../../reports/iteration19-dispatch-fix.md) · [reports/iteration19-winlogon-diagnosis.md](../../reports/iteration19-winlogon-diagnosis.md)

### v20 — Experimental SFC policy withdrawn

Starting from v19, the ISO replaced only I386/SFC.DL_ with original SFC. Kernels v19 and corrected SP4.CAB remained. The control progressed through MDAC/RunOnce without the previous bugcheck. Modified-kernel signature acceptance and universal SFC correctness are not claimed; the private policy is no longer in the latest medium.

Evidence: [reports/iteration20-iso.json](../../reports/iteration20-iso.json) · [reports/iteration19-sfc-control.json](../../reports/iteration19-sfc-control.json)

### v21 — PCI IDE, ISA and InPort

INTELIDE/PCIIDE and INPORT were added to the disk with services and critical bindings derived from MSHDC.INF; 190 values and 36 IDs were checked with semantic preservation and independent libhivex readback. PCIIDEX was already present; copying miniports alone was insufficient. TXTSETUP/DOSNET/HIVESYS gained copy/service entries and INPORT.SY_. ISA/ATAPI remained available. Preparation retained ATC1762/Am5x86/logibus. A later Mendocino/370SLM trial still gave 7B: IDE driver presence did not solve bus enumeration.

Evidence: [reports/iteration21-notas.md](../../reports/iteration21-notas.md) · [reports/v21-mendocino-stop7b-20261013T1853Z/diagnostico.md](../../reports/v21-mendocino-stop7b-20261013T1853Z/diagnostico.md)

### v22 — BIOS/ARC path test

This was a new disk/configuration variant, not a new ISO: it reused ISO v21. A multi(0)disk(0)rdisk(1)partition(1) path with ide_pci was prepared to isolate helper-disk and signature-ARC issues. The initial main disk matched its source. The preparation manifest alone does not establish a successful boot.

Evidence: [reports/iteration22-portable-boot.json](../../reports/iteration22-portable-boot.json)

### v23 — Self-boot disk and 386 desktop

This also reused ISO v21. Windows became the sole IDE 0:0 master; root NTLDR, NTDETECT and BOOT.INI, the first 440 MBR boot-code bytes and the active flag were added while preserving the disk signature and remaining partition table. The user supplied a desktop/System Properties image showing Windows 2000 SP4/80386-D1/~32 MiB. This establishes a desktop milestone for the repaired installation, not a clean install reproduced from the final ISO. Mouse input was still broken.

Evidence: [reports/iteration23-self-boot.json](../../reports/iteration23-self-boot.json)

### v24 — PCI.SYS available and Start=0

PCI.SYS was copied and Services\PCI\Start=0 set in both ControlSets; the ISO changed its TXTSETUP copy entry and HIVESYS setting too. InPort was selected explicitly rather than conflating it with Logitech bus. Initial tests overlapped manual disk/board changes and were not valid controls. A fixed configuration later showed loaded drivers without bound PCI devices. ISO v24 was removed when building v26; its hash/manifest and patch sources remain documented.

Evidence: [reports/iteration24-pci-inport.json](../../reports/iteration24-pci-inport.json) · [reports/iteration24-pci-iso.json](../../reports/iteration24-pci-iso.json)

### v25 — PCI root and ISA/EISA bridge bindings

CDD bindings *pnp0a03→PCI and pci#cc_0601/pci#cc_0602→isapnp were added with the System class. The disk received 4+8 values across two ControlSets. Root PCI binding allowed boot-device mounting and Windows on Supermicro 370SLM with Mendocino and Samuel. ISA binding resolved keyboard/InPort nodes lacking resources: inferred problem field changed from 12 to 0 and resources appeared. The user confirmed keyboard/InPort, then PS/2. Kernel/HAL and driver bytes were unchanged. v25 has two historical revisions (PCI root, then ISA); the media table identifies the final hash.

Evidence: [reports/iteration25-summary.json](../../reports/iteration25-summary.json) · [reports/v24-isa-binding-20261014T0410Z/diagnostico.md](../../reports/v24-isa-binding-20261014T0410Z/diagnostico.md)

### v26 — Microsoft serial mouse verified

A new SERENUM Mouse instance exposed *PNP0F01/SERIAL_MOUSE without Service or class. Both CDD→sermouse bindings were added with the Mouse class (8 values across two ControlSets). RAM confirmed Serial→serenum→sermouse→Mouclass; the user confirmed movement and clicks after capture. ISO v26 incorporates these bindings in HIVESYS and *PNP0F01 in TXTSETUP. It retains v25 kernels/CAB/SFC and did not require a VM restart to build. Other serial protocols and classic bus mice are not claimed fixed. A full clean install from v26 is not validated.

Evidence: [reports/iteration26-summary.json](../../reports/iteration26-summary.json) · [reports/v24-serial-binding-20261014T0437Z/diagnostico.md](../../reports/v24-serial-binding-20261014T0437Z/diagnostico.md)


## Shim architecture and instruction semantics

`build_kernel_386.py` generates resident 386 code for both kernels; the MP kernel may participate in Setup, but shim admission still requires one processor. Real CPU-family identity is preserved. Other families and SMP retain native handling. The audited entry uses the saved frame and native exception/return paths; CLI is not executed from user mode.

For these exact source binaries, KPCR CpuType is at FS:0x138. In the audited entry frame, EIP/CS/EFLAGS are at 0x68/0x6C/0x70 and user ESP at 0x74; EAX/ECX/EDX/EBX/EBP/ESI/EDI are at 0x44/0x40/0x3C/0x5C/0x60/0x58/0x54. These are build/entry-specific offsets, not a universal NT ABI. The arithmetic flag mask is 0x8D5.

XADD stores the sum in the destination, returns its old value in the source register and reproduces CF/PF/AF/ZF/SF/OF. CMPXCHG compares the accumulator with the destination and preserves success/failure semantics; failure returns the observed value to the accumulator and retains the original memory write cycle. That matters for protection/COW even when the final value is unchanged. BSWAP uses XCHG AL,AH / ROL EAX,16 / XCHG AL,AH and restores original flags. INVLPG uses conservative CR3 reload under the admitted paging configuration. CMPXCHG8B compares EDX:EAX with eight bytes, stores ECX:EBX or returns the old value, changes only ZF and validates the whole operand before writing.

Emulated atomicity relies on interrupt exclusion on one CPU and ordinary RAM. It is not SMP LOCK, arbitrary DMA/NMI atomicity or MMIO emulation. Out-of-range/low/invalid operands, large pages, altered bytes, wrong identities and unsupported forms are rejected. Cross-page operands are tested as rejection/fallback, not claimed emulated. Missing/protected pages use native #PF before retry; EIP is not advanced and half an operation is not committed.

Initially user DLL sites were matched by preferred base and bytes; later TxfAux/update coverage adds PE base/size/checksum/timestamp guards. Arbitrarily rebased DLLs and generated code are not universally covered. Drivers use actual base, name, checksum, image size and bytes, balanced dispatch and exact alternatives. v19 prefers the live module list and falls back to the boot list: a catalog entry was insufficient if module lookup selected a stale list.

## Paging, COW and CR4

v11 did not introduce the problematic LFH selection: the original ISO already set UseLowFragHeap=1. LSASRV requested LFH without checking CX8 and NTDLL executed CAS64 during captured allocations. v12 isolated that selection; v13 retained opt-in but required the actual feature, preserving the classic heap on 386/486 without CX8. No fictional CX8 feature is advertised to enable Pentium paths.

The 386 lacks the 486 supervisor-write protection supplied by CR0.WP. v6’s problem involved an MP supervisor PTE with logical Write (0x800) and Dirty (0x40) but no hardware RW (0x2). Native paths were checked at 0x8044C15C/0x8044C180 and the OR 0x42 marking at 0x8044F4FC. v7 admitted only the validated combination without editing page tables.

v10 wrapped the page-fault call to the memory manager: UP call RVA 0x67CE6 to MmAccessFault 0x495DE; MP call 0x6B09A to 0x4BFC0. After native success and under its guards, it privatizes a user COW page through another native call, preserving arguments and propagating failures. An unchanged native COW counter in selected observations does not establish corruption or universal absence of COW work. The wrapper does not implement complete WP protection for every driver.

v9 CR4 thunks intervene in only two diagnostic reads per kernel, save/restore EFLAGS and reproduce the original store. Family 3 returns zero; other families execute MOV EAX,CR4. Eight other operational reads and thirteen writes per kernel stayed intact. CPUID/MSR/CR4/INVD/WBINVD and optional extensions were not indiscriminately replaced; concrete feature guards and SEH continuations were tested.

## Decisive failures: addresses and confidence

| Versión / version | Módulo / module | RVA | VA observada / observed | Bytes / instrucción-instruction | Certeza / confidence |
| --- | --- | --- | --- | --- | --- |
| v2 | NTKRNLMP | 0xDC69B | 0x804DC69B | LOCK XADD | Confirmado / Confirmed |
| v3 | NTDLL | 0x8006 | 0x77F88006 | F0 0F B1 51 04 · LOCK CMPXCHG [ECX+4],EDX | Confirmado / Confirmed |
| v4 | AUTOFMT | 0x961D | 0x0100961D | LOCK CMPXCHG [ECX],EDX | Contexto+binario; código no residente al capturar / Context+binary; code gone at capture |
| v5 | AUTOCHK | 0x790A | 0x0100790A | LOCK CMPXCHG [ECX],EDX | Confirmado y ejecutado en v6 / Confirmed and executed in v6 |
| v7 | KSecDD | 0xA013 | 0xFEF16013 | 0F B1 11 · CMPXCHG [ECX],EDX | Confirmado / Confirmed |
| v8 | WIN32K | 0x73D63 | 0xA0073D63 | F0 0F C1 01 · LOCK XADD [ECX],EAX | Confirmado / Confirmed |
| v8 | NTOSKRNL | 0x21668 |  | 0F 20 E0 · MOV EAX,CR4 | Fallo secundario diagnóstico / Secondary diagnostic fault |
| v9 | KERNEL32 UP | 0xB609 | 0x7C57B609 | 0F B1 11 · CMPXCHG [ECX],EDX | Sitio confirmado; vínculo inicial WINSRV parcial / Site confirmed; initial WINSRV link incomplete |
| v10/v11 | NTDLL | 0x3B232 | 0x77FBB232 | LOCK CMPXCHG8B [EBP] | Excepción LSASS confirmada / LSASS exception confirmed |
| v13 | SHLWAPI | 0x3B2DD | 0x70AAB2DD | F0 0F B1 11 · LOCK CMPXCHG [ECX],EDX | Histórico de v13 / Historical v13 |
| v14 | ESENT | 0x60F4D | 0x701D0F4D | F0 0F C1 01 · LOCK XADD [ECX],EAX | Excepción confirmada; nexo seguridad fuerte sin pila completa / Exception confirmed; security link strong, no complete stack |
| v14 | AFD | 0x125E6 | 0xFEBB35E6 | F0 0F C1 01 · LOCK XADD [ECX],EAX | BSOD confirmado / Confirmed BSOD |
| v15 | AFD | 0x1166D |  | F0 0F B1 11 · LOCK CMPXCHG [ECX],EDX | BSOD confirmado / Confirmed BSOD |
| v17 | TxfAux | 0xCB45 | 0x6DE8CB45 | F0 0F B1 11 · LOCK CMPXCHG [ECX],EDX | MSDTC/setup confirmado; svchost atribución fuerte / MSDTC/setup confirmed; svchost strong attribution |
| v17 | TxfAux | 0xC060 | 0x6DE8C060 | F0 0F B1 11 · LOCK CMPXCHG [ECX],EDX | dllhost/COM+ con Watson / dllhost/COM+ Watson context |
| v17 | update variant | 0x7FA41 | 0x0107FA41 | F0 0F B1 0A · LOCK CMPXCHG [EDX],ECX | Hash/contexto confirmado; otras variantes catalogadas / Hash+context confirmed; other variants cataloged |
| v18 | TCPIP | 0x45BAD | 0xFEE24BAD | F0 0F C1 01 · LOCK XADD [ECX],EAX | Catalogado pero no encontrado en lista antigua / Cataloged, missed by stale module list |
| v19 | Winlogon |  |  | C000021A / salida-exit 0x80 | Causa interna no recuperada; control SFC / Internal fault not recovered; SFC control |
| v21/v24 | Boot device |  |  | 7B / C0000034 / ruta ARC | Enumeración/asociación, no #UD / Enumeration/binding, not #UD |



C000001D/C000001E and a slow screen are insufficient to assign a cause: module, bytes, context and guards were compared. DTCSETUP.CAT 0x800B0110, export/encinst exit 1 and WMI/Indeo errors remained separate from positively identified instruction faults. Indeo DllRegisterServer returned 0x8007000E; LDAP/WMI reported 0x80040154 and 0x80041013. There was insufficient context to call these demonstrated 486 faults, and they were not repaired merely by hiding messages.

## Catalogs, timing and boot logo

The 324 SVCPACK.INF entries are list positions, not total Setup percentage or every system catalog. v14 also processed NT5INF/NT5/NT5PRTX/NT5IIS/MAPIMIG/CJIME/FP4/IMS/MQEXCHNG/PHIME/PYIME and others. Restarting a copy could reprocess records; historical CATMAST names are not new executions. New suffixes, CatRoot/log sizes and hashes were compared using FAT16 rb reads and UTC JSONL observations.

One v17 interval advanced 24 positions in 46 minutes (~115 s/position), not a permanent rate. The first v14 wizard observation was 30.862 hours after its visible boot, but the transition is only bounded between observations. v17’s wizard was observed October 12 at 05:01 EDT. Installing Devices/Registers components/Saves settings bars represented different work; visual percentages and 86Box speed did not measure total work remaining.

The 50 ms animation monopolized DPC execution; v17 changed it to 200 ms. UP site RVA 0x1D1DF, KeSetTimerEx target 0x2B492; MP 0x1E239, target 0x2CA46. The thunk changes the periodic argument while preserving the 50 ms initial delay and white logo/blue bar. Thunk location and CALL displacement change by version; the metadata table gives exact values.

RunOnce analysis in SETUPAPI identified the call at RVA 0x4424C, check at 0x4426B and message 0xF255. It computes (N+5)*120000 ms within the valid range, falling back to 2400000 ms (40 minutes). The historical call argument was not recovered, so that episode was not assigned an exact 40-minute timeout. Guest and wall-clock time can differ.

During Saves settings, two v17 captures separated by 109.14 host seconds/98.76 guest seconds attributed 97.75% of guest CPU time to setup.exe and 0.39% to System. Heap/string code, then WINTRUST/CRYPT32, was sampled; an SFC CALL at RVA 0x9713 resolved to the resident WinVerifyTrust export. This supports trust/protected-file work during that interval, not a full stack or a proven retry loop per rejected signature. Emulation advanced ~90.5% of host time in that interval, insufficient alone to explain all phase hours. Evidence: reports/v17-saves-work-20261013-b/diagnostico.md.

## Kernel restoration, SP4.CAB and withdrawn SFC policy

Through v17, individual I386/NTOSKRNL.EX_ and NTKRNLMP.EX_ were replaced, but SP4.CAB retained original kernels. The original NTOSKRNL SHA-256 84172dbd… was found on disk while the patched image could remain in RAM, explaining why a session continued but its next boot failed. XP comparison corrected an earlier assertion: XP also logged signature rejections/restoration attempts; it ended with its modified kernel and rebuilt SP3.CAB. Neither a repaired Microsoft signature nor a historical trace of every internal source selection was established.

Starting at v18, SP4.CAB was rebuilt and all 158 members checked, replacing only UP/MP. Recovery/update packages and variants were inspected without claiming universal coverage of external installers. The private v18/v19 SFC list tested SHA-256, names, sizes, two WinVerifyTrust callsites, relocations and read failures with modeled APIs, not full native trust providers. Self-digest normalization excluded only the embedded digest and PE checksum. The policy was withdrawn in v20 after the Winlogon control. The latest ISO therefore retains original SFC and corrected kernel sources; all signature messages and future update/restoration paths are not claimed resolved.

## Booting other boards and input

STOP 0x7B/C0000034 indicated an unresolved ARC device path, not an illegal CPU instruction. Loading INTELIDE/PCIIDE/PCIIDEX/ATAPI did not ensure devices were enumerated under PCI. Helper-disk/BOOT.INI variables were removed in a self-boot copy; a fixed configuration then isolated the root-bus binding. System class is `{4D36E97D-E325-11CE-BFC1-08002BE10318}` and Mouse is `{4D36E96F-E325-11CE-BFC1-08002BE10318}`.

| ID | Servicio / service | Clase / class | v |
| --- | --- | --- | --- |
| *pnp0a03 | PCI | System | v25 |
| pci#cc_0601 | isapnp | System | v25 |
| pci#cc_0602 | isapnp | System | v25 |
| *pnp0f02 / *pnp0f0d | inport | Mouse | v21 |
| *pnp0f01 | sermouse | Mouse | v26 |
| serial_mouse | sermouse | Mouse | v26 |
| PCI IDE IDs / PCI#CC_0101 | intelide / pciide | HDC | v21 |
| Primary_IDE_Channel / Secondary_IDE_Channel / *PNP0600 | atapi | HDC | v21 |



Disk bindings were added to ControlSet001 and ControlSet002 under Control/CriticalDeviceDatabase; media HIVESYS uses CurrentControlSet and TXTSETUP supplies associations/copy entries. The full v21 190-value plan is preserved in the evidence, alongside the later 12 bus values and 8 serial-mouse values. Selection follows enumerated hardware, not CPU vendor. INTELIDE/PCIIDE manage controllers and ATAPI their channels; they are not mutually exclusive choices. Actual onboard/ISA IDE port conflicts still require coherent hardware configuration.

In the final serial test, the Microsoft instance changed from no Service/ClassGUID to sermouse/Mouclass with problem zero. A visible cursor was distinguished from active 86Box capture; the user confirmed movement/clicks. Remaining classic bus mice are pending: original MSMOUSE.INF explicitly comments that NT5 does not support them; the found busmouse.sys is legacy/non-PnP. It was not blindly installed or declared interchangeable with InPort. Other serial protocols require separate validation.

## 86Box UART: a separate issue

COM1 was captured with LSR=0x61/Data Ready set despite an empty receive FIFO, IRQ4/0x3F8, divisor 96 and LCR=2. SERIAL.SYS read zeroes and looped inside its ISR at IRQL 23. No new #UD appeared in those samples. Exact executable RVAs: serial_read 0x36C560, fifo_read_evt 0x4B4050, serial_timeout_timer 0x36C110, serial_write 0x36CBA0. The callback can set Data Ready with an empty FIFO; the first event of the historical episode was not captured.

`uart-coherence-fix-v1/86box-v5.2-uart-coherence.patch` was prepared for Data Ready coherence, timeout cancellation, reads and circular-buffer occupancy. Original/fixed C functions passed 29765 ASAN/UBSAN checks; timers/PIC were test doubles. The full emulator was not built or replaced. In the later Microsoft serial test UART state was coherent (LSR=0x60, identification 0x4D), and PnP repair allowed movement. This does not invalidate the historical bug or establish that it was eliminated.

## Build, application and reproduction

The actual workflow was: capture fault/bytes; pin source identity/hash; validate candidates/control flow/relocations; expand actual builder selection and guards; generate kernels; run hash-bound suites; package CABs; verify ISO9660/Joliet extraction, El Torito and contents; close the authorized instance before copying; verify the full copy; replace only intended files/ranges; boot; verify resident shim and progress/logs. Repairs preserved catalogs/progress in copies but do not substitute for a clean empty-disk test.

Stage scripts: build_iteration1_iso.py; build_iteration2_iso.py; build_kernel_386.py/build_iteration3_iso.py; build_conditional_lfh_v13.py/build_conditional_lfh_iso_v13.py; prepare_catalog_v15.py/prepare_catalog_v16.py; prepare_boot_animation_v17.py; prepare_user_catalog_v18.py/rebuild_sp4_cab.py/build_sfc_policy_v18.py; prepare_resumed_v18.py/prepare_resumed_v19.py; build_v20_sfc_control_iso.py; build_v21_input_storage.py; prepare_v22_portable_boot.py/prepare_v23_self_boot.py; prepare_v24_pci_inport.py/build_v24_pci_iso.py; stage_v24_bus_binding.py/stage_v24_isa_binding.py/build_v25_bus_iso.py; stage_v24_serial_binding.py/build_v26_serial_iso.py.

Do not run these scripts consecutively against the current installation. Several reject existing outputs; others capture processes or perform offline changes, and some contain historical labels/addresses. Root scripts evolved; version-specific snapshots and hashes take precedence for reproduction. Local dependencies include Python, pefile, Capstone, Keystone, Unicorn, pycdlib, makecab/expand and libhivex/WSL for the cited hive editing. Expensive tests and modifying scripts were not rerun merely to document them.

Tests include differential registers/flags/memory, success/failure, invalid accesses, CPU/SMP/identity/byte guards, bases/relocations, actual #UD entry/IRETD with a supplied frame, COW, CR4, animation and per-driver matrix. Unicorn does not provide an adequate 386 model for inducing all faults as hardware; AC/ID capabilities and frames were explicitly modeled in some tests. Counts across versions overlap and must not be summed as independent validation of the final product.

## Exact metadata and final matrix

### Hooks and sizes per kernel

| v | Kernel | SHA-256 salida / output | Hook #UD RVA | Shim RVA | Bytes shim | Stats RVA | Sitios / sites |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 3 | ntkrnlmp.exe | 552c61a77e829be69294d28942a00db30a7eae9a52152c7eb9840da906999726 | 0x69d09 | 0x194280 | 113715 | 0x1c4280 | 390 |
| 3 | ntoskrnl.exe | a98bf8baaf41e00eeab3c6743ad2613b56e61ba968b21bfdf000dd65ecc649de | 0x6695a | 0x18ec00 | 154214 | 0x1bec00 | 542 |
| 4 | ntkrnlmp.exe | 8e6647fce194d7e46230718c431326b6887c3d1007bd87aef7ee379841a43073 | 0x69d09 | 0x194280 | 188308 | 0x1f4280 | 625 |
| 4 | ntoskrnl.exe | 81f65e64057c41473789b55e587c661ec7b550784c9353664669f4b56ea39849 | 0x6695a | 0x18ec00 | 228803 | 0x1eec00 | 777 |
| 5 | ntkrnlmp.exe | 3ff9073c731f601feff507ab09fa8601ea222e61cda50e9390773935869c41d6 | 0x69d09 | 0x194280 | 197703 | 0x1f4280 | 650 |
| 5 | ntoskrnl.exe | 109e896a1d6903aae6d03c3af85200e1764d16cd841e7951739d13296255feac | 0x6695a | 0x18ec00 | 238198 | 0x1eec00 | 802 |
| 6 | ntkrnlmp.exe | 40e1908b64db2c834e740c651469be3fd835022c8276389f3012908017b5e8cb | 0x69d09 | 0x194280 | 211260 | 0x1f4280 | 675 |
| 6 | ntoskrnl.exe | 875da99003b7c3197177c44d3a4db86d83cdc0d4ee341c165260718c9499e0a7 | 0x6695a | 0x18ec00 | 253031 | 0x1eec00 | 827 |
| 7 | ntkrnlmp.exe | 6fe453341be6a28e5baaee1311accb753570265845b7325515cb6563f0c2754e | 0x69d09 | 0x194280 | 229484 | 0x1f4280 | 675 |
| 7 | ntoskrnl.exe | 875da99003b7c3197177c44d3a4db86d83cdc0d4ee341c165260718c9499e0a7 | 0x6695a | 0x18ec00 | 253031 | 0x1eec00 | 827 |
| 8 | ntkrnlmp.exe | b843faca53834c05d05dadba3f85b73f16098780fbf4d9811d08fb043469a650 | 0x69d09 | 0x194280 | 230277 | 0x1f4280 | 677 |
| 8 | ntoskrnl.exe | f3df62710a2c25607bfa18090655a0e5c5085320e37391db11e370cc378aee92 | 0x6695a | 0x18ec00 | 253768 | 0x1eec00 | 829 |
| 9 | ntkrnlmp.exe | 1f653d17f99102f141f580a6b003cb9fac51b75845d9f619c9bf0b824a23fe79 | 0x69d09 | 0x194280 | 245217 | 0x1f4280 | 725 |
| 9 | ntoskrnl.exe | 74819d7b6c0350a29fed37717987c31f9cdef8810d4168a580223460264cc1b5 | 0x6695a | 0x18ec00 | 267441 | 0x1eec00 | 877 |
| 10 | ntkrnlmp.exe | 918e6a3c372c4c99d59b6b572f662ebd1efc32112fc295f8d378267167c195e9 | 0x69d09 | 0x194280 | 247518 | 0x1f4280 | 730 |
| 10 | ntoskrnl.exe | bdb301ef89d50036aad1e544a555138756d55155b07891790011cb4ecc3b1515 | 0x6695a | 0x18ec00 | 269614 | 0x1eec00 | 882 |
| 11 | ntkrnlmp.exe | 0ef8f28c6ffb56406d0ba4ccbea201e33550559fe0d3131358961e9c827b25a7 | 0x69d09 | 0x194280 | 248830 | 0x1f4280 | 733 |
| 11 | ntoskrnl.exe | 85b14445bb9bfa4ddb11749caa4ce3a8f2c22b83756d125d4d07e75e39bf767f | 0x6695a | 0x18ec00 | 270830 | 0x1eec00 | 885 |
| 14 | ntkrnlmp.exe | af191dbdf4c6926b90a072391b7f4cc3a4e25b29dd099ed8afdffa225e1644d5 | 0x69d09 | 0x194280 | 639342 | 0x269280 | 1697 |
| 14 | ntoskrnl.exe | 97900aa936c64d1ab9330878973b63844f6a8134ab351a75b1ec98f83b8124c6 | 0x6695a | 0x18ec00 | 635534 | 0x276c00 | 1849 |
| 15 | ntkrnlmp.exe | f924d3da8d5c0ed78eb96298961a373741a52aba16201a438cdacd1bcf48440a | 0x69d09 | 0x194280 | 1236062 | 0x364280 | 3711 |
| 15 | ntoskrnl.exe | 782776d35ce29b015bc9ee9c8c649fbb9f4c5a9b2f2eb71aeb0023032835c3c2 | 0x6695a | 0x18ec00 | 1184398 | 0x371c00 | 3863 |
| 16 | ntkrnlmp.exe | e697a078f2b8b90f9f01612885efddf6cbb27a80b83f6f7b4a0e39dde006bd1f | 0x69d09 | 0x194280 | 1294702 | 0x37c280 | 3899 |
| 16 | ntoskrnl.exe | a2f5d5d66d7d6c09a592fbaddc61a526499dbaa817c79605b3f7a8eb66394b17 | 0x6695a | 0x18ec00 | 1238206 | 0x389c00 | 4051 |
| 17 | ntkrnlmp.exe | b511dbacff5f29d2e465222517d6491343b745af7fd4251cc3c6fbd752371479 | 0x69d09 | 0x194280 | 1294702 | 0x37c280 | 3899 |
| 17 | ntoskrnl.exe | ad2416f1614d351e068e35334fe64288326cf02cb4e794ee293fd194b8d09f14 | 0x6695a | 0x18ec00 | 1238206 | 0x389c00 | 4051 |
| 18 | ntkrnlmp.exe | 8f689b5f3bca18ce2e4cb4d07d727a8c20fe82a5160a7e92633185c26c82e788 | 0x69d09 | 0x194280 | 1398430 | 0x391280 | 4071 |
| 18 | ntoskrnl.exe | 9b7c75b093e83391610b4a1743659d7ca9d8da6eed746fcebf6af015ec92614e | 0x6695a | 0x18ec00 | 1337102 | 0x39ec00 | 4223 |
| 19 | ntkrnlmp.exe | 251b15a25e13dbe31aff27fce1a7ba2db4422d48415b6e9d8d18a1a836301fd6 | 0x69d09 | 0x194280 | 1398494 | 0x391280 | 4071 |
| 19 | ntoskrnl.exe | b4be2f47568ae153e26ccdea08fe2c12996757f3c9ed1879394894f4b3c13a9d | 0x6695a | 0x18ec00 | 1337166 | 0x39ec00 | 4223 |


v12/v13 inherit kernel v11; v20–v26 inherit kernel v19. The following table expands the v19 kernel controls still used by v26.

| Kernel | Control | RVA | Bytes / detalle-detail |
| --- | --- | --- | --- |
| ntkrnlmp.exe | gate | 0x15742e |  |
| ntkrnlmp.exe | hook | 0x69d09 | f6456c017457 |
| ntkrnlmp.exe | fallback | 0x69d66 |  |
| ntkrnlmp.exe | fallthrough | 0x69d0f |  |
| ntkrnlmp.exe | ret | 0x68a70 |  |
| ntkrnlmp.exe | pf | 0x6b05c |  |
| ntkrnlmp.exe | cow_wrapper_rva | 0x2e98a0 |  |
| ntkrnlmp.exe | cow_native_mm_rva | 0x4bfc0 |  |
| ntkrnlmp.exe | cow_pf_call_rva | 0x6b09a | e8210ffeff |
| ntkrnlmp.exe | relocation_rva | 0x391380 |  |
| ntkrnlmp.exe | CR4 dump_header_pae_query | 0x2289e | 0f20e08945fc → thunk 0x2e9850 9c64803d38010000037507b800000000eb030f20e09d8945fce93690d3ff |
| ntkrnlmp.exe | CR4 save_processor_control_state | 0x32a07 | 0f20e08982d8020000 → thunk 0x2e9870 9c64803d38010000037507b800000000eb030f20e09d8982d8020000e97f91d4ff |
| ntkrnlmp.exe | Animation CALL | 0x1e239 | e808e80000 → e832b72c00; thunk 0x2e9970 c7442410c8000000e9c930d4ff |
| ntoskrnl.exe | gate | 0x1523a1 |  |
| ntoskrnl.exe | hook | 0x6695a | f6456c017453 |
| ntoskrnl.exe | fallback | 0x669b3 |  |
| ntoskrnl.exe | fallthrough | 0x66960 |  |
| ntoskrnl.exe | ret | 0x656dc |  |
| ntoskrnl.exe | pf | 0x67ca8 |  |
| ntoskrnl.exe | cow_wrapper_rva | 0x2d5290 |  |
| ntoskrnl.exe | cow_native_mm_rva | 0x495de |  |
| ntoskrnl.exe | cow_pf_call_rva | 0x67ce6 | e8f318feff |
| ntoskrnl.exe | relocation_rva | 0x39ed00 |  |
| ntoskrnl.exe | CR4 dump_header_pae_query | 0x21668 | 0f20e08945fc → thunk 0x2d5240 9c64803d38010000037507b800000000eb030f20e09d8945fce910c4d4ff |
| ntoskrnl.exe | CR4 save_processor_control_state | 0x30b8f | 0f20e08982d8020000 → thunk 0x2d5260 9c64803d38010000037507b800000000eb030f20e09d8982d8020000e917b9d5ff |
| ntoskrnl.exe | Animation CALL | 0x1d1df | e8aee20000 → e87c812b00; thunk 0x2d5360 c7442410c8000000e92561d5ff |

### Relevant direct modifications

| v | Módulo / module | Tipo / type | RVA | Offset archivo / file | Antes / before | Después / after |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | SETUPLDR.BIN | cpu_gate |  | 0x1f2c6 | 740b | eb0b |
| 2 | ntkrnlmp.exe | cpu_gate | 0x15742e | 0x15742e | 750f | eb0f |
| 13 | lsasrv.dll | cx8_lfh_hook | 0x359c3 | 0x34fc3 | 830d282e5b7820 | e9988b03009090 |
| 13 | lsasrv.dll | cx8_lfh_thunk | 0x6e560 | 0x6db60 | 000000000000000000000000000000000000000000000000000000000000000000000000000000 | 9c803d7602fe7f0074179d50e800000000588d80b748000083082058e94974fcff9de94374fcff |
| 18 | sfc.dll | withdrawn_private_trust_call | 0x9713 | 0x8d13 | ff15000f9976 | e8e818010090 |
| 18 | sfc.dll | withdrawn_private_trust_call | 0x9783 | 0x8d83 | ff15000f9976 | e87818010090 |
| 19 | ntkrnlmp.exe | animation_call | 0x1e239 | 0x1e239 | e808e80000 | e832b72c00 |
| 19 | ntkrnlmp.exe | cpu_gate | 0x15742e | 0x15742e | 750f | eb0f |
| 19 | ntkrnlmp.exe | diagnostic_cr4 | 0x2289e | 0x2289e | 0f20e08945fc | e9ad6f2c0090 |
| 19 | ntkrnlmp.exe | diagnostic_cr4 | 0x32a07 | 0x32a07 | 0f20e08982d8020000 | e9646e2b0090909090 |
| 19 | ntkrnlmp.exe | native_cow_call | 0x6b09a | 0x6b09a | e8210ffeff | e801e82700 |
| 19 | ntkrnlmp.exe | ud_hook | 0x69d09 | 0x69d09 | f6456c017457 | e972a5120090 |
| 19 | ntoskrnl.exe | animation_call | 0x1d1df | 0x1d1df | e8aee20000 | e87c812b00 |
| 19 | ntoskrnl.exe | cpu_gate | 0x1523a1 | 0x1523a1 | 750f | eb0f |
| 19 | ntoskrnl.exe | diagnostic_cr4 | 0x21668 | 0x21668 | 0f20e08945fc | e9d33b2b0090 |
| 19 | ntoskrnl.exe | diagnostic_cr4 | 0x30b8f | 0x30b8f | 0f20e08982d8020000 | e9cc462a0090909090 |
| 19 | ntoskrnl.exe | native_cow_call | 0x67ce6 | 0x67ce6 | e8f318feff | e8a5d52600 |
| 19 | ntoskrnl.exe | ud_hook | 0x6695a | 0x6695a | f6456c017453 | e9a182120090 |
| 19 | sfc.dll | withdrawn_private_trust_call | 0x9713 | 0x8d13 | ff15000f9976 | e8e818010090 |
| 19 | sfc.dll | withdrawn_private_trust_call | 0x9783 | 0x8d83 | ff15000f9976 | e87818010090 |

SFC calls at RVA 0x9713/0x9783 and the added policy belong only to the v18/v19 experiment; v20 withdrew them. LSASRV retains length 513808 and SHA-256 3ed3daa112dc19515c65d978bdc73b07340662a1dd0564ec8de9916006da10e6. Kernel PE changes convert/extend the section before .reloc into resident .386fix, move .reloc while preserving its bytes, and update sizes/directory/checksum. The builder checks that generated code does not contain the incompatible opcodes it emulates.



### Modules admitted by the v19 kernel inherited by v26

There are 70 identities including UP/MP and hash-distinct variants, not 70 directly modified files. Individual RVAs are in the common site catalog.

| Módulo / module | Dominio / domain | SHA-256 fuente / source | Sitios / sites | Operaciones / operations |
| --- | --- | --- | --- | --- |
| 1394bus.sys | driver | 49be92cb77bef5a0db44e76d94b968ae63c6269f21a0aa43a5dc1b461bba5720 | 134 | bswap:134 |
| a1base.sys | driver | 218252d8081a8a265d791a6b38f023ac68a513fadf6a46987f4b89f8e4c4cc03 | 2 | xadd:2 |
| acpi.sys | driver | ab3e720cc7dc1f15bc01dbb42d751f21b6e1562cf8262e6b64dece62f7336c58 | 4 | cmpxchg:4 |
| afd.sys | driver | 5c43ba799e6e07d46a195241bdd27d0b35290b0d493047632fa3207e9b566560 | 276 | cmpxchg:27, xadd:249 |
| b1cbase.sys | driver | fac19fc18500a50cb4e8809f1f1946f50d031504acc887cca4ae8479c3820372 | 2 | xadd:2 |
| banshee.dll | driver | f7a3da67f6fc22fb6c407a4a36af2dcefafbd98d5b4346f4223b8d195f6d2610 | 4 | bswap:4 |
| dxapi.sys | driver | 943e53683ce11630f3dd4954208c1f1e16c2b59efd4f4f4b977c794a4aa1abb7 | 1 | xadd:1 |
| fbase.sys | driver | 2c2a16c9012dbf5f697863b8a3021d853d3ceb10ad28a93e37fa735a7cf47a4d | 2 | xadd:2 |
| fips.sys | driver | 90528f7f8315d46ed554592531a05f54d6cf44f4e1b7838d9a2e62d40f0fa6e4 | 3 | cmpxchg:2, xadd:1 |
| fpcibase.sys | driver | 9127a06f0256e608f35f3989cfda7fa555f6837cf6d5e57a2d28add4f98bbeff | 2 | xadd:2 |
| fpcmbase.sys | driver | 53d73c0b0dd6968481e9216ec303f3a397489e4c408ba2f2dbdcd00e95a85a71 | 2 | xadd:2 |
| fpnpbase.sys | driver | bf1ebd31214755345329770185f99a73f971d5bd5bb618ac05aa667cdcbb0e60 | 2 | xadd:2 |
| fusbbase.sys | driver | 288d0a926a2cc1d98901c29bd27d57370dc4a678544837dbf48310371bc5d66e | 2 | xadd:2 |
| fxusbase.sys | driver | 75aa18685056cf44d1e608a37ec200a886d3408e5a330f9f66d90b7071fa9315 | 2 | xadd:2 |
| ipfltdrv.sys | driver | f5e1c78f96a7c1e94a2a6927b28a3be3cc047a5e791345f395c887831a534503 | 74 | xadd:74 |
| ipsec.sys | driver | f620cd500dda650d7fb945b205aa9d68cd42038b07eb064d9ed1c557df88a98a | 153 | xadd:151, cmpxchg:2 |
| ksecdd.sys | driver | 4038e2e1a1a52edd0c2fcfc72ffaaf2639ed4468bd63ea4c797dbd2ce3d46772 | 2 | cmpxchg:1, xadd:1 |
| lvcodek.sys | driver | cdb704a9096ddab76ae12207f36cb5f66eb5678c8384f2613185cefb9dba5cc6 | 18 | bswap:18 |
| msdv.sys | driver | 0c7fb8c17f5ea058cd65ce8f5e6fe47b76b99fad4a59667974c2989c99468078 | 7 | bswap:7 |
| msircomm.sys | driver | db6653d618b90b52388d6513f1f56ce5827079b528f371f9a4d83ae755a4e14b | 2 | xadd:2 |
| netbt.sys | driver | b2ea2c3586427b7d575cc2877812c617632fd529994814827598b023d5d8830d | 98 | xadd:98 |
| ntfs.sys | driver | 1b9d38390fb3111eeebdf9f9a496a202525f118b4e77abfe9f4420a607c5ba60 | 105 | xadd:103, cmpxchg:2 |
| ntfs40.sys | driver | 6e1c4c10c3df3712cfed9a531395e8d570f1631d42144d0e16788d9baf8d37a2 | 62 | xadd:62 |
| nwlnkflt.sys | driver | f0f67ef092e4f09f409a5bdc54ec70ff1ef750d18531c7928465d7b35c9a7310 | 5 | xadd:5 |
| nwlnkfwd.sys | driver | 6431a2a1e62bff5b94d78b191225cc8c8265d61fb081e611a3aaf3423c3508d0 | 249 | xadd:244, cmpxchg:5 |
| nwlnkipx.sys | driver | 25760421ad97b628d5550f86e0bb88006689c48cfe43d051cbb993bebea140d3 | 358 | xadd:358 |
| nwlnknb.sys | driver | 206f7cb7911f1e118741e20c1a768a579a03ba04b73d6b57ff2c103ac6e35e8d | 65 | xadd:65 |
| nwlnkspx.sys | driver | a5add971dc05bcc0db81d397ecf3bd225f009f54d93f9d602c821372c0693f4f | 68 | xadd:68 |
| nwsap.sys | driver | b3b322f90674b3e6684db87b821eba7224bf63849cccf3d934e29ff39a40f5b8 | 5 | xadd:5 |
| nwsipx32.sys | driver | ef2c61d115da0eeb472b76ed2437c124dd0451a71220081e975a2024bbcf2a66 | 38 | cmpxchg:38 |
| ohci1394.sys | driver | 2706bc430dd38042db0ae8c4a30de96802f627047f527c48d6b460430b86b507 | 24 | bswap:24 |
| pca200e.sys | driver | dd043ea312677de335a6fd84d93607a077a6b700caed03a438d2d40e8fe1839a | 11 | bswap:11 |
| perm2dll.dll | driver | fa6d595c2caa48fb972872df9e06780e1b1bb9082f1ec178f9758642062106ea | 9 | bswap:9 |
| psched.sys | driver | c204cd6953da16fc999c46ee2a195b564de9e36ebec15ce064e0d58db5bb1cc3 | 89 | xadd:89 |
| sbp2port.sys | driver | 23eb29817a56adaf29461af9f707f22de25cf138cc0fd0f53bcd39b43ff3a85d | 85 | bswap:85 |
| sonydcam.sys | driver | 1bcf1ff11688570103152d33185c55bdcdbc9084124cf4f10b66033d025479af | 9 | bswap:9 |
| spud.sys | driver | 06525155107d75f41c1e2477453cda56645b139cbc75559a74b55cc7c58a8efe | 14 | cmpxchg:2, xadd:12 |
| srv.sys | driver | 52ce28bde2dbef839ece0f894f1e7927c53a993697c8c265f9d359441f9c7359 | 3 | cmpxchg:2, xadd:1 |
| tcpip.sys | driver | 80af01f8079a33934d674ca71fd4b90256119cf720a476996b31d055253a74fc | 262 | xadd:245, bswap:15, cmpxchg:1, cmpxchg8b:1 |
| vga.dll | driver | 900d42f45391225b227cdfc4337b180542b46d0856d65ac11bee6526b89faee6 | 13 | bswap:13 |
| videoprt.sys | driver | 40cd79d6c94bdffdcc6e384255b2eb4e7d3860a5dea95ca2368fd4e41db1fa5b | 5 | xadd:5 |
| voodoo3.dll | driver | df62058d6470b91596140ac531fd1cfd28e2309158579715b2fb1787ff164e65 | 4 | bswap:4 |
| win32k.sys | driver | 414cc2568ba7f11fa58490060c947477f44d6218e6c52e01deea1bbe8a364a92 | 48 | xadd:43, bswap:3, cmpxchg:2 |
| ntkrnlmp.exe | kernel | 0475b4d13494a377af1cbcc6b3a9f20074460424a97c260766b1c8e1effc2c81 | 390 | xadd:356, cmpxchg:27, invlpg:4, bswap:3 |
| ntoskrnl.exe | kernel | 84172dbd7e148dcf6e87c2e75e0c8716b3afcb6041b39802f63fd7fb67d7a152 | 542 | xadd:369, cmpxchg:126, invlpg:44, bswap:3 |
| amstream.dll | user | b7038cd1cb7f17de9e8a978f1b4014fb8d60ff4260fda4b8fbafa1bde816827e | 1 | bswap:1 |
| autochk.exe | user | 9c20742e1a5818023180175134b2efa27f968d2b995d3519907b2f3c2aa739df | 25 | cmpxchg:10, xadd:15 |
| autoconv.exe | user | e78375e6c40ee2911b70cfb8f4f337ce4b36ac303b63679a19c1e9fd0b18f737 | 25 | cmpxchg:10, xadd:15 |
| autofmt.exe | user | 1f090cc904215030e76142e1b39918d2fbc60604acb9b0f0b242b8ece8888f29 | 25 | cmpxchg:10, xadd:15 |
| cdosys.dll | user | d4d49052b4693ab9f251c61500b0c2753eb4b9b96d224709a5618fddc7c890ec | 1 | bswap:1 |
| csrsrv.dll | user | 5d44ce825884db2caac5a2c122c41d459abd982b366ade58c90df52d2c78083d | 11 | xadd:11 |
| dxtmsft3.dll | user | 1b73b28a2c190adcfefce9b5cbc40eec8f9a3a97575459fc1806c5d360da453f | 2 | bswap:2 |
| esent.dll | user | c7394e9a1c7d1edabf4992c2efa596a1cd142048e8608dae2c401f33d76a6f38 | 797 | cmpxchg:665, xadd:132 |
| imm32.dll | user | 6f13b5022e20705417ab5d5c0890ef19d68cdc467c5238158ff3f637213e1200 | 5 | xadd:5 |
| kernel32.dll | user | 52a28a95bf1db9a9cd5638dac050d59dd47ab22d305b7b3d9e742a1f6a227975 | 5 | xadd:3, cmpxchg:2 |
| kernel32.dll | user | 6b05b0749b5dd86da94cc4acd062ca05472509f70216b56cd4a5b9809c602e73 | 5 | xadd:3, cmpxchg:2 |
| msdart32.dll | user | 309e19b7165cca0803211f4c1f546a789fb844199ae07f0493bb05bb2d99cebc | 2 | cmpxchg:2 |
| msxml.dll | user | 4df536f5d50527a1c58175b3c7337d1103381f2d8b2b6a367b3fb0ec7b4ef687 | 2 | cmpxchg:1, xadd:1 |
| ntdll.dll | user | ed276d6a3ae93c71a6cef73672b82e3808211da1c63bf7d3e23d93294e54813a | 99 | cmpxchg:11, xadd:82, bswap:3, cmpxchg8b:3 |
| odbc32.dll | user | fa533bc8bd75f486d7a5a0fb2b1c7e00404b2cb2e482d97b2b52ffb661b69d99 | 14 | cmpxchg:14 |
| qdv.dll | user | fb617fe26787e47b415811053c53b4c6ae0bec80873cf7811339acde77191ca0 | 20 | bswap:20 |
| qdvd.dll | user | 0d2b0650dcb4c0c0c70d359fb9e367ebce996e2eacf033b41563f5b398b3fcf9 | 2 | bswap:2 |
| quartz.dll | user | 07b4c1c3fd39fa5ca86e443db9ddcb22c1ec36d4da28d06df78ca64fb5917222 | 8 | bswap:8 |
| shlwapi.dll | user | 33cadda2019384cfdf94e2fd0342b88105cdcb63f7a6e588860c8d89629d7d46 | 1 | cmpxchg:1 |
| txfaux.dll | user | 2d17a1984c2ee23d52ffeb2a405d7eb65984230befa09562d0d2324dc48ecee4 | 159 | cmpxchg:25, xadd:134 |
| update.exe | user | 1093c3ae9be9197fd49c0773888ecbe6e6985eada9df01af46c52a9c305a50b2 | 2 | cmpxchg:2 |
| update.exe | user | 480bbbbd89d8275bacdd5cfce22d845785de61a1fbee787ebd2f67c54eaf3e21 | 6 | cmpxchg:6 |
| update.exe | user | fadc30d8a636762c424ff4f49d528f22d59c46c20c24c5c4b73badb4deb5e8a1 | 5 | cmpxchg:5 |
| user32.dll | user | 291210cf381dc269f8847a86e59a7cf775e5dd4086f94ff1266714f34ff55063 | 8 | cmpxchg:6, xadd:2 |
| winhttp.dll | user | a4317d61d62a9564836aeb25887cc727468e26c174d64da54ed54e3ab9f11b84 | 128 | bswap:1, xadd:104, cmpxchg:23 |



### Media and variant identity

| v | Tipo / type | Bytes | SHA-256 ISO | Informe / report |
| --- | --- | --- | --- | --- |
| 1 | ISO | 594280448 | 06eb84c9bb525a2bfad3382c40c23111c48d4926f20fa88fb607ce1275d4ad0f | [reports\iteration1-iso.json](../../reports/iteration1-iso.json) |
| 2 | ISO | 594280448 | c04ce5d8011e2d7d5a92c4e63a4cf01548a7c240554e9a941f767340bbbba447 | [reports\iteration2-iso.json](../../reports/iteration2-iso.json) |
| 3 | ISO | 595812352 | 1645bc99388fb5169d77a8d65e7c5a2cf619d0b997c6feee3c2e962d396a23fe | [reports\iteration3-iso.json](../../reports/iteration3-iso.json) |
| 4 | ISO | 595836928 | d4d97b7e88724975b0688101434231099735457d994b5cd475479cd01a15a1d7 | [reports\iteration4-iso.json](../../reports/iteration4-iso.json) |
| 5 | ISO | 595843072 | 5a71278112e60342b68405360f205179c2bfa1b64fd62720fdc6cedf5e71c81a | [reports\iteration5-iso.json](../../reports/iteration5-iso.json) |
| 6 | ISO | 595849216 | b4105bb0049f6b0e4f59a29f7302a7a974ce002bbb8fdf518e3513adc08b00a3 | [reports\iteration6-iso.json](../../reports/iteration6-iso.json) |
| 7 | ISO | 595853312 | ecd8b2b9ecff0cb5f3a595ab5593eb55ee7e40731e77504ab1b577ac18c9bdcc | [reports\iteration7-iso.json](../../reports/iteration7-iso.json) |
| 8 | ISO | 595853312 | 1b20433942215f7d83ed4aa901dff69186e791a7bc6bac91b16694e5af05588f | [reports\iteration8-iso.json](../../reports/iteration8-iso.json) |
| 9 | ISO | 595855360 | 6b2f992fa7ea5f6e267c1ec204996c7bdf22038c514522362b840d697d08bd70 | [reports\iteration9-iso.json](../../reports/iteration9-iso.json) |
| 10 | ISO | 595861504 | 6350c620a905ccf3276e895f9fe50303b04eed559b2db70f12d1d3b32cdf6741 | [reports\iteration10-iso.json](../../reports/iteration10-iso.json) |
| 11 | ISO | 595855360 | 8027edb04aa8e9344fad53d34f4089223980c562f7f7920bda14ae5766971a29 | [reports\iteration11-iso.json](../../reports/iteration11-iso.json) |
| 12 | ISO |  | 3c1803dec499af127d1024f3a43f60edd91f0539694b1d4a14fc3a71ba5838cf | [reports\iteration12-lfh-off.json](../../reports/iteration12-lfh-off.json) |
| 13 | ISO | 595855360 | fde5a026194559ebffb8839721b1b8f0364bc35408a94b6fafa0112cf8519947 | [reports\iteration13-iso.json](../../reports/iteration13-iso.json) |
| 14 | ISO | 597547008 | 4b8021a600eceadbcd6d16141c0a54d72a75e243f32e69b406615ae9e7544a57 | [reports\iteration14-iso.json](../../reports/iteration14-iso.json) |
| 15 | ISO | 599410688 | caf8b98527da1db5b46e1079a41b9f2d9e9965d0cc3db94cf518080bb931a3f2 | [reports\iteration15-iso.json](../../reports/iteration15-iso.json) |
| 16 | ISO | 601284608 | c47fa0dd49689064ebd959e876660b4cd446c46640182e8ca3ff15f78a29882c | [reports\iteration16-iso.json](../../reports/iteration16-iso.json) |
| 17 | ISO | 603162624 | 2d74057d489acb51ce9a49b19f7345b8f33b103d9b27f4320da5d7f8c42f03cb | [reports\iteration17-iso.json](../../reports/iteration17-iso.json) |
| 18 | ISO | 612311040 | a146f0530d8125bf4731af684a6e9bb21d625369668e46a2cd814a5ab28468e7 | [reports\iteration18-iso.json](../../reports/iteration18-iso.json) |
| 19 | ISO | 612304896 | 824b5d7e8bf19baa68c3eb4f18433bcef285470e414ea49fb21ac3d838e87420 | [reports\iteration19-iso.json](../../reports/iteration19-iso.json) |
| 20 | ISO | 612343808 | 4d6944248d0c8e9b7951f4768fc33dfc105f70d74ad3a86a3861ec19deac4513 | [reports\iteration20-iso.json](../../reports/iteration20-iso.json) |
| 21 | ISO | 612364288 | 3d5fb3cb22f47a64903c15764baa4680c65ae592d6af59b6ff835ed954727362 | [reports\iteration21-summary.json](../../reports/iteration21-summary.json) |
| 22 | disk/VM variant, ISO21 reused |  | 3d5fb3cb22f47a64903c15764baa4680c65ae592d6af59b6ff835ed954727362 | [reports\iteration22-portable-boot.json](../../reports/iteration22-portable-boot.json) |
| 23 | disk/VM variant, ISO21 reused |  | 3d5fb3cb22f47a64903c15764baa4680c65ae592d6af59b6ff835ed954727362 | [reports\iteration23-self-boot.json](../../reports/iteration23-self-boot.json) |
| 24 | ISO |  | cf9bbe36670fbbd832cebf138d5e33183fe881d8d1e4527bf8fbba34d568b101 | [reports\iteration24-pci-iso.json](../../reports/iteration24-pci-iso.json) |
| 25 | ISO |  | b80031d883c9fdd77b12b02ccd47bdb39adcee7e5fb7dc60e46d8b202f6f22bb | [reports\iteration25-summary.json](../../reports/iteration25-summary.json) |
| 26 | ISO | 612364288 | 87e841028cc58c2f98ea6458f18edc0d28c363998102dfa5b6916a42daa4d460 | [reports\iteration26-summary.json](../../reports/iteration26-summary.json) |

Hashes come from historical build manifests. Every old ISO was not rebuilt or rehashed; some were retired. v26 is 612364288 bytes versus 594280448 for the source. The final difference is not solely instruction count: sections/reserves, CABs, recovery sources and metadata contribute.


## Open work and acceptance criteria

A repeatable clean v26 installation on an empty disk remains to be documented, including installed/resident kernel and recovery-source checks after Setup/SFC/RunOnce, cold reboot, COM+/MSDTC/WMI/updates and basic applications. A broader board/controller matrix is needed before claiming all boards. A desktop does not ensure every component damaged by an earlier attempt was repaired.

There is no general guarantee for SMP, MMIO/cross-page operands, arbitrary rebased binaries, generated code, uncataloged variants or physical hardware. The preserved 13 contexts and other excluded candidates must be reviewed before expanding coverage. The withdrawn SFC policy is not presented as the current solution. The UART patch needs full compilation/runtime validation if adopted. Classic bus mice and other serial protocols remain pending.

This documentation preserves mistakes, corrections and conflicting results where they occurred. Future changes must start from exact binary/hash identity and new evidence, not a promise that another BSOD is impossible.
