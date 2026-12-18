# Differential harness v48 — win2000-386-plan

Read-only host infrastructure. No guest executable, OS image, ISO, offset,
timing result or XP certificate is transferred or approved here.

Use `bitmap_compare` for exact byte/pixel/channel comparisons with explicit
width, height, stride and orientation. Raw records remain immutable; store
normalizations separately. `first_divergent_operation` requires ordered
snapshots with identical operation IDs and input hashes. A final bitmap alone
cannot identify the responsible API operation reliably.

The `normalize_emf`, `normalize_native`, `normalize_api` and XP command-line
entry point describe specific XP probes; they are NOT compatible decoders for
NT4, Windows 2000 or Server 2003 without a locally validated adapter. The XP
probe has OS/import/RVA requirements. Do not copy it and assume compatibility.

Complete `adapter-template.json` in a new local adapter. Bind raw files, probes,
module hashes, CPU configuration, coverage and four independent boots. Keep
unknown/reserved fields functional. Separate only explicitly identified PID,
load addresses, handles and time fields, preserving their originals and
functional relationships. Never blanket-mask hexadecimal values or pointers.

Unit checks: `python -m unittest test_gdi_differential_v48 -v`.
These tests validate the host comparator, not this operating system.
Functional acceptance and performance measurement are separate gates.
The template intentionally authorizes no promotion.
