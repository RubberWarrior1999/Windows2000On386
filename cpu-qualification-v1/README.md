# Mandatory CPU / frequency regression

Before accepting timings, bind requested and effective CPU family, reset signature, speed, multiplier and bus. Preserve full configurations before and after startup and report automatic corrections. Reset EDX alone cannot distinguish Am5x86 133 from160. Compare PIT elapsed ticks against the model cycle counter of the exact executable; require matching hashes. Clearly label bus values derived from effective speed/multiplier rather than independently observed bus clocks.

Reject a wrong CPU, frequency, bus or multiplier. Missing identity/calibration is UNKNOWN, never a pass. Preserve historical mislabeled measurements with an INVALID-for-requested-profile classification and repeat affected cases; do not overwrite evidence. An emulator/version/hash change requires fresh qualification. Current NT4 r3 qualification is not a certificate for this project.

Keep uninitialized loader lists, absent pages and transient structures unknown without touching guest page tables or faulting pages in. Inspector errors are not Windows failures or successful validation. Distinguish a separately attested Windows bugcheck from a parser inference.
