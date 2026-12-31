# The Grinch (2000 PC) - handoff (final state, 2026-11-18)

**Testing:** every build is play-tested by hand on Windows 11.
**Preferred working style:** minimal targeted changes, risks flagged before touching working code, test-driven, one change per test build, originals never overwritten.
**Status:** final build played through the whole game with no crashes. Everything below is DONE and user-tested unless marked otherwise.

## Start here
1. `CHANGELOG.txt` - plain-language list of everything changed.
2. `GRINCH_RE_NOTES.md` - technical notes. Sections 20-23 are current (video menu, XInput/analog stick, slot pool, final state). Sections 6-8 and 15-17 are about the abandoned 60 FPS work. `NEXT_AGENT_BRIEF_gameplay_fixes.md` is old (its Tasks A/B/C are finished).
3. `decompiled.c` (Ghidra, 1585 functions, search `// ===== <addr>`), `functions.tsv` index. Addresses are for the 2000-11-08 16:9 exe only (it is a different compile from the 2000-10-27 original; see notes section 19).

## Rebuild the shipped files
`python3 -I scripts/build_all.py <outdir>` (run from a directory other than `scripts/`; `scripts/dis.py` shadows a stdlib module). Needs `pip install pefile capstone unicorn keystone-engine`.
Inputs: `builds/current/TheGrinch_borderlessMenu_TEST.exe` (SHA-256 240312744dd5855d3e13b4ad11dbf8bcde5962a1011663fa30fe9619469df403) and `builds/original_menu_as_uploaded.men`.
Chain: `build_xinput.py` (calls `build_video_menu.build`: splash skip base + video menu + egg cap + OpenGL pin + level-of-detail binding, then XInput/analog stick) -> `build_pool_grow.py` (+200 slots) -> optional `build_diag_log.py` -> `build_trap_int3.py`. `build_video_menu_men.py` makes menu.men.
Outputs are byte-identical to the files the user tested (verified by SHA): TheGrinch_final.exe, TheGrinch_final_DEBUG.exe, menu.men.

**Version 2.0 (current release = TheGrinch_v2_TEST.exe):** notes section 24. `build_all.py` also writes TheGrinch_v2_TEST.exe, TheGrinch_v2_DEBUG_TEST.exe and TheGrinch_scaling_fix_only_TEST.exe (needs gcc with -m32 and binutils). Tests: `emu_pad_test.py` and `emu_matrix_test.py`, both `<v2.exe> <final.exe>`.

## Tests (unicorn emulation, run with `python3 -I`, pass an exe path)
`emu_xinput_test.py` (full XInput path through the game's input packet; model-based stick curve and direction-sector checks), `emu_diag_log_test.py`, `emu_cheats_test.py`, `emu_video_menu_test.py` / `_test2.py` (older, check before relying on them; they pre-date the draw-distance removal and the LOD restore). Emulation does not replace the in-game test.

## What each patch is (details in the notes)
- Window/menu: splash skip 0x414068; borderless via FUN_0042ba10 stub and window-size args at 0x42b24d/0x42b254; menu GDI scaling caves; mouse scaling.
- Video menu: `video/video.c` compiled into a new `.gfix` section (VA 0x640000); hooks at 0x417da0, 0x4191d0, 0x42b24d, 0x42b690; RENDERER_0/1 menu slots are the 16:9/4:3 toggle; RESOLUTION_0..4 native/720p/1080p/1440p/2160p; DETAILS_0..2 restored to the real LOD variable 0x638478.
- Renderer pin: 0x40604b `mov eax,[0x638464]` -> `mov eax,2`.
- Egg cap: HUD clamp 200 -> 800 (0x45d9a4/0x45d9ab).
- XInput/stick: caves C_XI 0x47DEEA, loader 0x47DA3F, strings 0x47DAB0, button table 0x47D250, stick math C_VEC 0x47D983 + tail 0x47D6BF + floats 0x47DA88, direction-bit sectors C_DIR 0x47D786 (replaces 0x40e0e3..0x40e120), digital-branch axis cave C_DAX 0x47DD9B (replaces 0x45b98e..0x45b9c7 in FUN_0045b720), run/walk threshold 0x78->0x08 at 0x4496cf/0x45036b/0x4503ca, readers forced to 1 at 0x40df3c/0x4197db. Data: 0x63BE60 XInput fn pointer, 0x63BE68 log counter, 0x63BFF0 widescreen.
- Slot pool: 0x4316a9 hook -> cave 0x47D3E8 adds 200 to the pool count (DAT_004d11e8).
- Debug exe only: log hook 0x42eb20, caves 0x47D280.. (part A), 0x47D499 (part B), name 0x47D5AA; 20 `EB FE` traps -> `CC CC` (list in `build_trap_int3.py`).
- Unused leftovers: draw-distance caves 0x47D600/0x47D640 are still written but no hook calls them.

## Key findings to remember
- Whoville 3x hang and the gift-smash freeze are the same: slot pool (0x78-byte slots, count in DAT_004d11e8 from level data +5) exhausted -> deliberate `jmp $` (0x45bf53 HUD init, 0x46413c animation slot). Pool +200 fixed it in play. Root cause (too small vs leak) not proven; the game memory arena is 0x600000 (FUN_00454c60) and its regions sit at fixed offsets (+0x180000 tables, +0x200000 loaded data), so enlarging the arena alone does not add room between regions.
- The game scales speed and animation phase by stick magnitude natively (FUN_0044ec40); walk/run animation split at magnitude 0x78.
- The game has no DirectX; OpenGL 1.1 fixed-function only. The user uses dgVoodoo (DirectX) externally.
- Save file = 0x2fc-byte player block; flags bit array at +500 (ids < 0x5e1); entity flag id at entity+0x48; egg counter at +0x58.

## Open / not done
- Nitro egg cap (needs the .bze loader decoded).
- 1px vertical line at the right edge (undiagnosed).
- 60 FPS (parked, v4b best attempt; v5a dead end).
- Missing Who Lake gift: needs Who Lake level data (probably WLSC01/WLSC02/WLCC01/WLST01/WLMC01/WLUW01.bze) decoded to match gift entities to unset flags; the user may supply the files.
- Intermittent AMD `atioglxx.dll` crash (0xf428d7) seen on old builds: unproven whether it still exists.
- Untested in game: 4:3 in cutscenes/AVI, window recreate between menu and level, alt-tab backdrop.
- If sizes of the pool matter on levels other than Whoville: only Whoville was explicitly smash-tested; The user finished the whole game without a crash.
