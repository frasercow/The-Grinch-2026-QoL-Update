# The Grinch (2000 PC) reverse engineering handoff
Start with GRINCH_RE_NOTES.md, section 17 (status) then sections 1-5 (architecture).
- decompiled.c: Ghidra decompile of all 1585 functions (search by `// ===== <addr>` headers). functions.tsv: index.
- ghidra_scripts/: export and function-finding scripts. scripts/: patch builders and unicorn emulation tests (run with `python3 -I`; need pefile, capstone, unicorn).
- interp/: C source and link script for the v5a injected code (gcc -m32 freestanding).
- builds/: v4b (best base) and v5a test exes. They are patches of the user's widescreen exe, which is not included.
