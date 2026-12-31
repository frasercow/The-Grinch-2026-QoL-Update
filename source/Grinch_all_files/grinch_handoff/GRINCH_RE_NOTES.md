# The Grinch (2000, PC) — reverse engineering notes

Working notes for TheGrinch.exe (the 16:9-widescreen-patched build). Keep this file up to date; it is the shared memory between sessions.

**Binary:** PE32 x86, image base 0x400000, 864,256 bytes, 4 sections, no packer seen. SHA-256 `dac292ce094ee9a9fac3e023586815a5eeebd7be2fac3c2823a0b7a275021b43`.
**Tooling used:** Ghidra 11.3.2 headless (JDK 21). 1,205 functions found, all decompiled (`decompiled.c`, `functions.tsv`).
**Names below are mine, not the game's.** Addresses are virtual addresses (VA). Confidence: **[V]** read directly in the decompiled code, **[L]** likely but unconfirmed, **[?]** guess. Nothing here has been confirmed at runtime yet.

## 1. Frame structure [V]

`FUN_004011c0` (call it `game_tick`) is the per-frame function. Each call does:

1. Pre-update helpers: `FUN_0045baa0`, `FUN_004018d0`, `FUN_00427100`, `FUN_004265b0`, `FUN_00406e90`, `FUN_00459a10`.
2. **Update**, once per player (1 or 2 players): `FUN_00459ac0` (per-player view/visible-list setup [L]) then **`FUN_0045ac40` (update all entities)**.
3. `FUN_00464040` — loops a small queue (`DAT_004d0cf0` entries) calling `FUN_00462d80`, then clears it. Purpose unknown [?].
4. **Render**: `FUN_00401380` (once for 1 player; once per player for split-screen, after re-running `FUN_00459ac0`).
5. `DAT_004d45a0++` (global frame counter, 16-bit).
6. `FUN_00401490`, `FUN_00414760`, then **`FUN_00414850` (frame scheduler)**.

**`game_tick` is NOT only the gameplay loop [V].** Direct callers (5 call sites):
- `0x4143EF`, main state machine `FUN_00413c30`, **state 1 = steady-state gameplay loop** (the only place a frame gate belongs).
- `0x4143CB`, same function, **state 6 = first frame after level setup** (follows `FUN_00401000`; must always run the update, because the update block is what sets `DAT_004d14a4` and the per-player pointers `DAT_004d45b0[]` that drawing uses).
- `0x401839`, `0x401855`: `FUN_00401810` (load / transition warm-up): calls `game_tick` 2 times with `DAT_004ceffc = 1` (skip draw), then 16 times. Reached from `FUN_00401490` (the pause/menu handler).
- `0x4018A9`: `FUN_00401880` (second warm-up): 16 calls. Also reached from `FUN_00401490`.
Because `FUN_00401490` is called from the tail of `game_tick`, the warm-up loops run **nested inside** a `game_tick`. Every call in them is expected to run the full update.
`FUN_00401000` and `FUN_00432d90` also call `FUN_00459ac0` / `FUN_0045ac40` directly: other update paths (level init, other modes) [?].

Functions in the update block that matter: `FUN_0045baa0` (input), `FUN_004018d0` (per-frame reset, `GetTickCount`), **`FUN_00427100` (sound-buffer service: DirectSound `GetCurrentPosition` over a channel table)**, **`FUN_004265b0` (music/stream state machine, state in `DAT_004d1222`)**, `FUN_00406e90`, `FUN_00459a10` (clears per-object flags). If the update block is skipped, sound buffers are not serviced for that iteration; a long stall leaves a short sound looping.

## 2. Frame scheduler / "limiter" (`FUN_00414850`) [V]

- Setup is `FUN_004146b0`: reads QueryPerformanceFrequency, computes **ticks per frame = frequency × the float at 0x47E628**. That float is **1/30** (bytes `89 88 08 3D` at file offset 0x7E628). It has exactly one reader.
- State: `DAT_00637df0/f4` = ticks per frame (64-bit). `DAT_00637e10/14` = scheduled time of the next frame, advanced by one frame period each call. `DAT_00637e20/24` = minus one frame period. `DAT_00637dd8/dc` = half a frame [L]. `DAT_00637df8/fc` = minus 30 frames.
- Behaviour each call:
  - Behind schedule by one frame or more and `DAT_004d08e0 == 0`: set `DAT_004ceffc = 1` (**skip rendering**) and count `DAT_004cf000++`. Max 2 skips in a row, or 4 if `DAT_004d1222` is set.
  - Behind by 30+ frames (only in the non-skip branch): resync the schedule to "now".
  - More than half a frame early: **busy-wait** on QueryPerformanceCounter until the scheduled time.
- Where `DAT_004ceffc` is checked: `FUN_00401380` takes an early path that does **no drawing** (`FUN_00460f70`, `FUN_00405540`). So the engine already supports "advance logic without rendering".
- **Patch tested by the user:** changing the float at 0x7E628 from 1/30 to 1/60 gives 60 FPS, but everything advances twice as fast per second, because logic runs once per `game_tick`.

## 3. Entity update (`FUN_0045ac40`) [V]

- Walks `DAT_004d14a4`: a pointer to an array of entity pointers, ended by 0. An entry of -1 is skipped.
- For each entity not yet flagged updated (`+0x04 & 8`), sets that flag, then calls **`PTR_LAB_004cc940[ entity+0x31 ](entity)`**: a per-type update function table, indexed by a type byte.
- Increments `entity+0x82` (16-bit per-entity age/frame counter) each update, unless `entity+0x28 & 0x20`.
- Decrements the global countdown `DAT_004d147c` each call.
- `DAT_004d1209` changes behaviour: when nonzero, only entities with `entity+0x0c & 0x40000000` are updated. Possibly a pause or cutscene mode [?].
- In split-screen (`DAT_004d14f4 == 2`), players are split via flags `entity+0x6e & 0x1000` / `0x2000`.
- Position looks like **16-bit shorts at entity+0xfc, +0xfe, +0x100** (x, y, z) [L]. `FUN_0045ab30(player+0xfc)` and `DAT_004d10b0[0x3f]` read them.
- **Movement and physics live inside the per-type update functions in the table at 0x4CC940.** Nothing in `game_tick` passes a time delta, so all movement is per-call.

## 4. Key globals

| Address | Meaning | Conf. |
|---|---|---|
| `DAT_004d14f4` | player count (1 or 2) | V |
| `DAT_004d45a8` | current player index | V |
| `DAT_004d45b0[p]` | player entity pointer | V |
| `DAT_004d14a4` | current entity pointer list | V |
| `DAT_004d45a0` | global frame counter | V |
| `DAT_004d147c` | countdown decremented per update | V |
| `DAT_004ceffc` | skip-render flag set by scheduler | V |
| `DAT_00638228` | view/camera struct (position fields at +0x30..+0x48) | L |
| `DAT_004cef70..004cef84` | renderer function-pointer table (`004cef70` is the final call that ends `FUN_00401380`, likely present/swap) | L |
| `DAT_004d3d34` | 0 to 0x1000 value used by `FUN_00460f70`, maybe a fade/transition | ? |

## 5. Other findings

- **Cutscene video player** (`0x409e40` clock, `0x409f30` frame draw via StretchDIBits) is clock-based: it syncs to `waveOutGetPosition`, or GetTickCount when no audio. So it is **not** the cause of fast cutscenes. The cutscenes the user saw run fast are therefore likely real-time scenes driven by the entity update [L], not video files.
- Only imports that use time: QueryPerformanceCounter/Frequency, GetTickCount, Sleep (two `Sleep(100)` calls, not per-frame), waveOutGetPosition. No timeGetTime.
- Renderers: OpenGL (loads opengl32.dll, 3dfx and SGI fallbacks), selected by `/opengl`; strings also show `*_ogl.dat` data files. Not yet traced which renderer is default.
- Crash lead (low confidence): `FUN_00459ac0` builds a list in a 500-entry stack array (`local_7d0[500]`). It is limited by the variable `DAT_004d45f8`. Worth checking that variable's value against 500 [?].

## 6. Plan for 60 FPS without 2x speed

The loop is already "update, then render", so the game can be split:

1. **Gate the update** (`game_tick` steps 1 to 3) so it runs on every second iteration, while rendering and the scheduler run every iteration at 1/60 s. Game speed should return to normal. Visual result is still 30 Hz content. This test validates the model before any interpolation work. Needs a small code patch in `0x4011c0` (a parity flag), not just a constant.
2. **Interpolate** for smoothness: at each logic tick, snapshot (previous, current) positions for entities in the lists and for the camera (`DAT_00638228`). On render-only frames, temporarily set them to the midpoint, render, then restore.
3. Check what else is tied to render frames and not logic: menu animations, the countdown `DAT_004d147c`, fades, sound triggers.

Risks: menus appeared to run at normal speed at 60, so some systems may already be time-based or driven elsewhere. Gating the update could slow those. Verify per system.

## 7. To verify at runtime (x32dbg / Cheat Engine)

- Break on `0x45ac40` and `0x401380` to confirm call order and rate at 30 and 60.
- Watch `entity+0xfc` on the player entity to confirm it holds position shorts.
- Confirm `DAT_004ceffc` really skips drawing in normal play (try slowing the PC or pausing the debugger).
- Find out what `DAT_004d08e0` and `DAT_004d1222` are.

## 8. Patch log

| Patch | Where | Change | Result |
|---|---|---|---|
| 60 FPS test | file offset 0x7E62A-B | `08 3D` to `88 3C` (1/30 to 1/60) | 60 FPS, but game speed 2x |
| Gated build (`TheGrinch_60fps_gated_TEST.exe`) | 1/60 change above, plus: hijack `call 0x45baa0` at VA 0x4011C1 to a jump into cave 1 (VA 0x47D260); hijack `call 0x401490` at VA 0x401352 to a jump into cave 2 (VA 0x47D280); toggle byte at VA 0x63BF00 | Update block and the pause/menu handler (`FUN_00401490`) run on every second iteration only; drawing, message pump and scheduler run every iteration | Verified by byte diff (57 bytes changed), disassembly and x86 emulation of both caves. **Not yet tested in the real game** |

**Result of the first gated build (v1): FAILED.** Menu loaded; loading a save began rendering, then froze with a short sound looping. Cause (most likely, not proven at runtime): v1 gated *every* call of `game_tick`, including the load warm-up loops and the state-6 first frame, so about half of those calls skipped the update and drawing used stale or uninitialised pointers.

| Gated build v2 (`TheGrinch_60fps_gated_v2_TEST.exe`) | 1/60 change, plus three caves. Toggle `T` at VA 0x63BF00 (frame parity), flag `G` at VA 0x63BF04 ("inside gameplay loop"). Cave 1 (VA 0x47D260) and cave 2 (VA 0x47D2A0) as in v1 but **inert when G = 0**. Cave 3 (VA 0x47D2E0) is a wrapper: sets G=1, calls `game_tick`, sets G=0. Only the state-1 call at VA 0x4143EF is redirected to the wrapper. Cave 2 clears G before calling `FUN_00401490` so nested load loops run as in the original. | Gate applies only in the steady-state gameplay loop; all load / setup paths are byte-for-byte original behaviour | 107 bytes changed; 35 emulator checks pass. **Not yet tested in the real game** |

**Result of v2: FAILED the same way** (save load starts rendering, freezes with a short sound looping, then crashes to desktop). Windows Application log: faulting module **`atioglxx.dll`** (AMD OpenGL driver, 32.0.31041.3013), exception 0xC0000005 (access violation), fault offset 0x00F428D7. The plain 60 FPS build (no gate) loads fine, so the gate is the trigger, and the fault is inside the OpenGL driver, i.e. the game handed the driver bad data. (The same driver module may also be behind the original "random crashes"; unconfirmed.)

**Why v1/v2 broke (hypothesis, strong but not proven at runtime):** `FUN_00459ac0` is the per-player **camera / view / visibility setup** (computes the view struct `DAT_00638228` from the player position, sets `DAT_004d10b0` / `DAT_004d10ac`, clears per-frame flags). The original runs it immediately before every draw (in 2-player mode it is called again right before each `FUN_00401380`), so drawing needs a fresh result every frame. v1/v2 jumped over it on draw-only frames, so the renderer drew from stale view/visibility state.

The OpenGL renderer lives **inside the exe** (table filled at `0x4237A0`: `DAT_004cef68 = FUN_00423c80`, `004cef6c = 0x423e40`, `004cef70 = 0x423450`, `004cef74 = 0x423460`, `004cef7c = 0x423490`, `004cef80 = 0x423e60`). The software renderer table is filled at `0x422110`. `0x423e40` only sets three colour-scale globals to 0x100 and jumps to `0x423490` (viewport / split-screen state); it is not a buffer reset.

| Gated build v3 (`TheGrinch_60fps_gated_v3_TEST.exe`) | 1/60 change plus seven caves at VA 0x47D260-0x47D373. Flags: `T` (0x63BF00) parity, `G` (0x63BF04) "inside gameplay loop", `D` (0x63BF08) "this iteration is draw-only". On a draw-only iteration inside the gameplay loop (state 1, wrapper at 0x4143EF) only these calls are skipped: input `0x45baa0`, sound service `0x427100`, stream state machine `0x4265b0`, `0x406e90`, **entity update `0x45ac40`**, menu handler `0x401490`. Everything else still runs: `frame_reset`, `clear_flags 0x459a10`, **`view_setup 0x459ac0`**, `queue_flush`, `RENDER`, present, scheduler. | Draw-only frames get a fresh camera/visibility pass but no world step | 15 patch sites. Full-function emulation of `game_tick` (1 and 2 players) with stubbed callees: with G=0 the call sequence is identical to the original; with G=1 it alternates as above. **Not yet tested in the real game** |

Risk to watch in v3: `view_setup` now runs at 60 Hz, so anything inside it that advances per call (camera smoothing, `FUN_004331d0` player handling) may still look fast.

**Result of v3 (user test):** loads saves and starts new games without crashing; animations correct speed; sound and cutscene video in sync. **Remaining artifacts:** (1) health HUD dots (bottom right) flicker rapidly, (2) subtitles flicker rapidly, (3) blur when the Grinch moves.

**Why the artifacts happen (inferred from the code, not yet traced at runtime):**
- The engine builds each frame's primitives in memory buffers and flushes them at present (`DAT_004cef68 = FUN_00423c80`, also used at shutdown). Cursor and counter state is reset every iteration by `FUN_004018d0` (`DAT_0063844c = DAT_00638074`, `DAT_004cf04c = DAT_004cf048`, `DAT_004cf050/54 = 0`, `DAT_00638070 = 0`, `DAT_004d0b8c = 0`, `DAT_004d1424 = 2`, `_DAT_004d1470 = DAT_004d1468`, then `(*DAT_004cef6c)()`).
- **`FUN_00462d80` is the 2D item layout / quad-append routine** (HUD and text). Callers: `0x44c410`, `0x463f60`, `0x464040` (the priority queue), `0x4640c0`. It appends 36-byte records at `DAT_0063844c` and advances four 16-bit layout counters: `DAT_004d4610`, `DAT_004d4772`, `DAT_004d460e`, `DAT_004d477c`. `FUN_00459a10` and `FUN_00459ac0` zero those counters each iteration. `FUN_00401380` reads `DAT_004d460e` / `DAT_004d477c` for the final overlay call `FUN_00462240` (a batch builder with no callees).
- Those items are submitted **while entities update** (`FUN_0045ac40`), and the buffers are reset at the start of every iteration. On my draw-only frames the update does not run, so the HUD / subtitle items (and probably anything else an entity draws while updating) are absent. They show on logic frames only, i.e. 50% duty at 60 Hz = flicker. The blur on the moving Grinch is probably the same effect (character parts drawn from the update), or the camera-follow routine `FUN_004331d0` (per-call counters such as `DAT_004d81fa`) running at 60 Hz; unconfirmed.
- Consequence: **a faithful draw-only frame needs the update-phase primitives replayed** (snapshot cursors / counters / buffer region after the update, restore before draw), and that is only the first step. Smoothing needs in-between pictures, but each tick's picture is baked into vertex buffers at logic time.

**Cave 1 (v1 description, still the core logic):** flips the toggle byte; on a logic frame runs the displaced `call 0x45baa0` and continues at 0x4011C6; on a draw-only frame sets `ebx = 0` and jumps to 0x4012A4 (skips the update block, still does `FUN_00464040` and the draw).
**Cave 2:** reads the toggle byte; on a logic frame calls `FUN_00401490` as before; on a draw-only frame returns `eax = 1` without calling it.

## 10. Screen fade state machine [V] (found while auditing an outside summary)

- `FUN_00460e60(mode, speed)` (fade to black start: `DAT_004d14a0 = mode`, `DAT_004d14ac = speed`, `DAT_004d142a = 0`, `DAT_004d3d34 = 0x1000`), `FUN_00460e90(mode, speed)` (reverse: progress `0x1000`, amount `0`), `FUN_00460ec0` (step forward: `DAT_004d3d34 = 0x1000 - DAT_004d142a; DAT_004d142a += DAT_004d14ac`), `FUN_00460f20` (step the other way), `FUN_00460f70` (the dispatcher).
- `DAT_004d14a0` = fade mode flags (1/2/4/8/0x10/0x20/0x40), `DAT_004d142a` = progress (0 to 0x1000), `DAT_004d14ac` = speed per step (0x100 = 16 steps), `DAT_004d3d34` = current fade amount.
- Consumers are **render-side**: `FUN_0044e320` (`0x1000 - DAT_004d3d34`), `FUN_004604c0` (stores it in a quad), and `FUN_00460f70` itself, which turns it into RGB colour multipliers (`_DAT_0048624c = (0x1000 - amount) * _DAT_0047e318`, applied to `_DAT_004863e0/e4/e8`, results in `DAT_004863ec/f0/f4`, which the GL renderer function `0x4251e0` reads). `FUN_00423e40` (called from `FUN_004018d0` every frame) resets `DAT_004863ec/f0/f4` to 0x100 (full brightness).
- **It is NOT a physics / movement time step.** No movement code reads these variables.
- Callers of `FUN_00460f70`: `FUN_004610d0` (normal render path) and `FUN_00401380` (skip-draw branch). **So the fade steps once per render pass.** In the gated builds RENDER runs every iteration (60 Hz), so fades probably run at 2x speed. Unverified. Suggested fix if confirmed: on draw-only frames, skip the stepping calls `FUN_00460ec0` / `FUN_00460f20` inside `FUN_00460f70` but still let it compute the colour multipliers.
- `FUN_00454ac0` (called from `FUN_00432d40` / `FUN_00432d90`) also writes `DAT_004d3d34` and `DAT_004d14a0` (probably starts level fades).

## 11. Audit of an outside summary (file `fb0df592-attachment.txt`) — do not rely on it

Names and addresses in it are real, and its C code for the fade state machine matches the decompile. Its conclusions are wrong:
- "`DAT_004d45a0` increments = logic updates": no, it is a frames-since-last-message-pump counter used by `FUN_00414760`.
- "`FUN_004018d0` is timer initialisation": no, it runs every frame (only caller is `game_tick`), refreshing `DAT_0063a860 = GetTickCount()` (read by `FUN_004052e0/4053e0/4054a0`) and resetting per-frame buffer cursors.
- "tick accumulator / time-step weight scales physics and movement": no, it is the screen fade (section 10).
- "halve `_DAT_004d14ac` / `_DAT_0048624c`" would only slow fades or dim the screen.
- "hook `game_tick` and feed dt into the movement scalar": there is no movement scalar. Entity handlers are called as `handler(entity)` with no time argument (see section 3).

## 9. Free space and patch hazards

- The widescreen patch already uses: a 48-byte code cave at VA 0x47D21B-0x47D24F (file 0x7D21B) and the data address **0x63BFF0** (written by that cave, read at file offsets 0x59D1, 0x5A2D, 0x1C530). **Do not reuse either.**
- The tail of `.text` is mapped even though it lies past the section's declared virtual size (the widescreen cave runs fine there). Free zero bytes: VA 0x47D250 onward, about 3.5 KB (0x47D260-0x47D29D now used by the gated build).
- Free data bytes: the unused tail of the last `.data` page, VA 0x63BD7C-0x63BFFF, apart from 0x63BFF0. 0x63BF00 is used by the gate toggle.
- Section table is unchanged in the gated build (no header edits needed).

## 12. Second decompile pass (function-pointer-only code) [V]

- New script `ghidra_scripts/FindPtrFuncs.java`: scans all non-code sections for 4-byte values pointing into .text, creates functions at those not already functions. 368 candidates, 285 new functions (about 41 KB). Total 1490 functions (was 1205). Prologue scan of uncovered .text found nothing more. `decompiled.c`, `functions.tsv`, `funcs.pkl` now include them; the old pass is `decompiled_pass1.c`.
- Entity handler table `PTR_LAB_004cc940` (41 entries, indexed by `entity+0x31`) is now decompiled. Most entries are `0x42eb20` (a stub); real handlers: 44bfa0, 4546a0, 448650, 44e9a0, 449100, 44c500, 44c570, 44ec40 (23 KB, 66 callees, probably the Grinch player handler), 44eb60, 448bf0, 4547d0, plus small 44c1xx-44c5xx ones.
- All handlers inspected take only `(entity)`, use no float locals, and call no timing function. They are state machines driven by animation/script data (`entity+0x180/0x184/0x188`, `FUN_00461da0` returning 0x100 on animation end) and fixed-point (shorts). Confirms: one logic step per tick, no dt anywhere. Time APIs are used only by: 409b40/409e40 (AVI), 41a0f0, 428840, 4265b0 (music), 413630/414850 (scheduler).

## 13. Render data path (first read) [V = read in decompile, not tested]

- `FUN_00401380` (render) order: `(*4cef74)()` begin; `FUN_0045ed70` (sky/background layers: walks list `*DAT_00638228`, sets projection scale via `FUN_00405bc0(400)`); `(*4cef70)()`; **`FUN_004610d0` = main entity draw pass**; `FUN_004614e0` (if DAT_004d1476); `FUN_0044ca90` (particle/effect list `DAT_004d5e78`, advances counters `DAT_004d5e7c` per call); `FUN_0044e320` (fade overlay); `FUN_004604c0`; `FUN_00461450`; `FUN_00454e20`; HUD via `FUN_00462240`.
- `FUN_004610d0` iterates entity list `DAT_004d14a4` AT RENDER TIME. For each entity (skipping flags 0x24&4, anim 0xfc/0x4d, 0x10&0x200000) it calls `FUN_004616d0(entity+0x9c ...)` (model/sub-object list head at entity+0x9c) or the general path. It also steps per-entity fade values (`entity+0x128/0x129`, by 2 per call) and calls `FUN_00460f70` (screen fade step). **Both of those advance per render call**, so in a 60 Hz-render build they run 2x fast unless gated.
- `FUN_0045ac40` (entity update) sets entity flag `+4 |= 8` ("updated this frame") and calls `PTR_FUN_004cc940[entity+0x31](entity)`; increments `entity+0x82` (age counter) when `entity+0x28 & 0x20` is clear. Then `FUN_00459870` for entities with `+0x20 & 0x2000`.
- Meaning: meshes are posed/drawn from entity state at render time, not baked during update. That makes render-side interpolation plausible: before the draw pass on an in-between frame, temporarily replace each entity's position/rotation (and pose data) with a blend of previous and current tick values, then restore. The open question is where pose/skeleton data lives (`+0x14c/+0x150` anim state, `FUN_00461da0`, model list at `+0x9c`, matrices via `FUN_004048d0`/`FUN_004043b0`).
- `FUN_00405540` (skip-draw path) only computes camera-target offsets (`DAT_004d3e44..58`) from `entity+0x9c` model nodes; it does no drawing.

## 14. Animation and transform data (read, untested) [V]

- Animation state is a small struct at `entity+0x14c` (shorts: [0]=last frame, [1]=current frame, [2]=anim id, [3]=flags 0x10/0x100/0x200/0x1000, +8/+0x10/+0x14 pointers to frame tables). `FUN_00461da0` (called from handlers, i.e. UPDATE phase) steps it and returns 0x100 at end of animation; `FUN_00461b60` then writes the chosen frame record into the model node (`entity+0x9c`): 16-byte records of 8-bit x,y, w-1, h-1 (+ a 16-bit value), copied to the node at +0xc/+0xd/+0x14/+0x15/+0x1c/+0x1d/+0x24/+0x25 = **four texture coordinates per frame**. Strong hypothesis: characters are textured quads whose frame is a discrete UV rectangle (sprite-sheet style), so the pose cannot be blended; only the position can.
- Transform: `FUN_0044a010(entity)` (13 callers, mostly handlers) builds the entity's matrix at `entity+0xa4` from the rotation/position struct pointed to by `entity+0xe4` (shorts at +8,+0xa,+0xc = angles; translation via `FUN_00404350(m, ptr+0x10)`). `FUN_004052e0` (render) walks the node chain and caches world matrices per frame stamp `DAT_0063a860` (GetTickCount, refreshed per game_tick), then `FUN_004047c0` loads the result into the float matrix `DAT_0063a4a0..` for the GL call. All state is 16-bit fixed point.
- So the draw reads the matrix from entity state written in UPDATE. Interpolation hook idea: keep a snapshot of each entity's translation (and matrix) from the previous tick; on a draw-only iteration, before `FUN_004610d0`, write the blend into `entity+0xa4..` translation (and camera `DAT_00638228` fields / `DAT_004d3e44..58` camera target), draw, restore. Not yet validated: whether `FUN_004052e0` caches stale matrices across the two renders in one tick (cache key `DAT_0063a860` is GetTickCount, which can stay equal across iterations; must force invalidation).

## 15. Third decompile pass and v4a [V = verified in emulation]

- `FindImmFuncs.java`: scans instruction immediates that point at unknown code (renderer setup code stores handler addresses with `mov [x], imm`). 95 more functions, total 1585 decompiled (`decompiled_pass2.c` = previous). A GL primitive submit function `FUN_0041c060` (DAT_0063a868) was only found this way. No call target in the decompile lacks a function.
- **Fade double speed confirmed [V]:** emulation of `FUN_00460f70` on the v3 exe steps the fade progress on both logic and draw-only iterations; v4a steps it only on logic iterations.
- v4a = v3 plus two 19-byte skip-caves at 0x47D380/0x47D3A0 hijacking the calls at 0x460FB3 (`FUN_00460f20`) and 0x460FBE (`FUN_00460ec0`). Colour multipliers still recomputed every render. Test: `scripts/emu_fade_test.py`.
- **HUD/subtitle flicker mechanism:** text/HUD quads (`FUN_00462d80` etc.) are submitted DURING the update phase (45ac40 / 464040). The submit (`FUN_0041c060` GL, `FUN_0041c8c0` other) writes a 0x90-byte record at cursor `DAT_0063844c`, allocates vertices from pool `DAT_004cf074`/counter `DAT_004cf050`, and links the record into a depth bucket table (`DAT_004d0b84`, 3 tables of 0x44e1c bytes at `DAT_004d0b88`), which is cleared each frame (`4cef6c`, called at the end of `FUN_004018d0`). Draw-only iterations skip the update, so those items are absent on every other frame. Fixing it means snapshotting (cursor, pool pointer/counters, bucket tables ~840 KB) after the update phase and restoring them on draw-only iterations. Not built yet.
- Per-render steppers still NOT gated: per-entity alpha fade (`entity+0x128/0x129`, +-2 per call, in `FUN_004610d0`) and effect counter `DAT_004d5e7c` in `FUN_0044ca90`.

## 16. Interpolation design and v5a (untested in game; emulation tests pass)

- HUD dots: v4c (keeping flag 0x4d0c74 set) did NOT fix the dot flicker; dropped from v5a. Dots are drawn from something else (not 454e20 flag path, not the 462240 text lists, which persist since v4b). Unresolved; candidates: effect/particle system `FUN_0044e320`->`FUN_0044deb0` (steps per render call), or entity-attached sprites.
- Entity position source of truth: shorts at `entity+0xfc/0xfe/0x100` (the `+0xe4` pointer points at `entity+0xec`; struct+0x10 == entity+0xfc). `FUN_0044a010` copies them into the entity local matrix translation ints at `entity+0xb8/0xbc/0xc0` (via `FUN_00404350`). Mesh draws use the matrix chain (`FUN_004052e0`, world cache per node, stamp `DAT_0063a860`), sprites use `entity+0xfc` via `FUN_0044a8f0`.
- Camera: `FUN_00405c50(P)` with `P = *(int**)0x4d3e40` (P[0..2] pos, P[3..5] target, P[6] angle, P[7] attach node) is pure: it sets `DAT_00638340` family and `DAT_00638380/84/88`. 459ac0 then calls `402ce0(&638660)`, `402ca0(&638674)`, `402db0(&638674)`.
- Blend scheme (latency +0.5 tick): logic iteration renders midpoint(prev tick, current tick); draw-only iteration renders the real current tick. Hooks: `0x401254` (before update: snapshot prev), `0x4012be` (single-player render call: apply, render, restore). `DAT_0063a860` stamp is now an incrementing counter (patch at 0x4018d0) so per-node world matrix caches can never be reused between iterations.
- Code lives in `interp/interp.c`, compiled with gcc -m32 freestanding and linked at 0x47D400 (about 1.2 KB). State block is VirtualAlloc'd (pointer at 0x63BF0C, stamp at 0x63BF14). Tunables: `TH_E=0x200`, `TH_C=0x800` (largest per-tick change still blended; larger = treated as a teleport / camera cut).
- Not blended: rotations, animation frames, particles, per-entity attached children with own transforms, 2-player mode.

## 17. HANDOFF STATUS (read this first)

Working style: minimal targeted changes, test-driven iteration, risks flagged before touching working code. Windows 11, widescreen-patched exe (`TheGrinch.exe`, SHA-256 dac292ce094ee9a9fac3e023586815a5eeebd7be2fac3c2823a0b7a275021b43; builds are made from this file). Tests the game personally and reports back; no access to the game from the agent side.

Build history (all in `scripts/`, each is a byte-patch of the original exe; test builds named `TheGrinch_60fps_*_TEST.exe`):
- 1/60 scheduler period (2 bytes at file 0x7E62A): 60 FPS but whole game runs 2x speed.
- v1, v2: crash on save load (see sections 6-8). v3 (`build_gate_v3.py`): logic every second iteration, render every iteration; loads and plays at correct speed. Defects: HUD health dots flicker, subtitles/text flicker, blur on the Grinch.
- v4a: v3 plus fade step gating (fades were running at 2x on draw-only frames, confirmed in emulation).
- **v4b (`build_gate_v4b.py`): best build so far.** v4a plus skipping `FUN_00459a10` and `FUN_00459ac0` on draw-only iterations (single-player only). Fixed blur and text/subtitle flicker; no crash. Remaining: HUD health dots flicker (every other frame), mild unexplained rendering glitches.
- v4c: tried keeping HUD flag 0x4d0c74 set; no effect on the dots.
- v5a (`build_v5a.py`, `interp/interp.c`): render interpolation of entity positions (+0xfc shorts, +0xb8 matrix ints) and camera, midpoint blend on the logic iteration. User result: NO visible smoothness gain and NEW blur around the Grinch when flying with the Grinch-copter (not present in the original 30 FPS). So v5a is a dead end as built: blending those fields is either not what the draw uses for the Grinch (he may be drawn from other state, e.g. the 0xe8 parent chain / sprite projection via FUN_0044a8f0), or the camera blend disagrees with entities. Do not assume v5a is correct; v4b is the safe base.
- The elevator camera loop glitch (camera animation repeating, cannot open menu) occurs in the ORIGINAL exe too (both OpenGL and DirectX). Not our bug.
- The game offers both OpenGL and DirectX renderers to the user (both were tested). The decompile found software and GL paths in the exe.

Unsolved/open: (1) HUD health dots flicker in all 60 FPS builds; (2) real smooth 60 FPS (needs interpolation done right; animation frames are discrete sprite-sheet style UV frames); (3) the random crashes (AMD `atioglxx.dll` 0xc0000005 at offset 0xf428d7 seen in the early gated builds; whether the original game's random crashes are related is unconfirmed); (4) modding support (loose file loading not examined at all yet).

Method notes: the decompile now has 1585 functions (three passes: normal analysis; data-pointer scan `FindPtrFuncs.java`; instruction-immediate scan `FindImmFuncs.java`). Run headless: `analyzeHeadless <proj> g -import TheGrinch.exe -scriptPath ghidra_scripts -postScript FindPtrFuncs.java -postScript FindImmFuncs.java -postScript ExportDecomp.java <outdir>` with Ghidra 11.3.2 and JDK 21 (not included, download from GitHub release assets). Emulation tests (unicorn) are in `scripts/emu_*`. Free code space in .text: 0x47D250 to 0x47E000 (caves up to about 0x47D9A0 are now used by v5a; v4b uses up to 0x47D420), data tail 0x63BD7C to 0x63BFFF (avoid 0x63BFF0, used by the widescreen patch). The user can only upload files up to 30 MB.

## 18. Splash skip, borderless window, scaled menu (DONE, user-tested working) and new base exe

**New base for all further patches: `builds/current/TheGrinch_borderlessMenu_TEST.exe`, SHA-256 `240312744dd5855d3e13b4ad11dbf8bcde5962a1011663fa30fe9619469df403`** (made from the widescreen exe by `scripts/build_combined.py`). The user will attach this (or a renamed copy) again. Verify the SHA, then patch on top of it. Frame-rate work (v4b/v5a) is parked and its caves overlap the ones below, so do not combine them without re-linking.

Findings (all verified in the decompile and disassembly, then in game):
- `FUN_00413c30` main state machine on `DAT_004cf004`: 10 = launch splash dispatcher (loads numbered intro files; video -> state 9, image -> state 4, else -> state 2), 2 = main menu (`FUN_0041a0f0`), 5 = start game, 6 = level setup/create window, 1 = gameplay loop, 4 = image splash (`FUN_00428840`), 9 = AVI video.
- `DAT_00488f94` = "intro enabled" flag. The command line switch `skip_intro` clears it, but the same flag also makes state 2 skip the menu and start a level, so it is not usable. Splash skip patch: at VA 0x414068 `0F 84` -> `90 E9` (state 10 jumps straight to "set state 2").
- Other command line switches parsed near `FUN_00413c30`: `/win` (windowed), `/full`, `/x` `/y` (window size into `DAT_00638470`, low word width, high word height, also the aspect source for the widescreen cave), `/b`, `/bze:`.
- `FUN_0042b210(hInst, ?, w, h, fullscreenFlag)` creates the window (class style 0x2023 includes CS_OWNDC, popup style 0x86000000, ex style topmost) and calls `thunk_FUN_0047d21b(w, h, 0x200, 0xf0)` (the widescreen cave at 0x47D21B) which stores the window size in `DAT_006383a4` (low word width, high word height). Splash/menu/exit call sites pass a hard-coded 640x480; gameplay call sites pass `DAT_00638470`.
- `FUN_0042ba10(w,h,bpp,flags)` is the display mode setter (ChangeDisplaySettings, 16 bpp). `_DAT_00637e0c`/`_DAT_00637e08` = desktop width/height from GetSystemMetrics at startup.
- Menu is pure GDI at 640x480 (`BitBlt` of 640x480 bitmaps in `FUN_0041a4e0` / `FUN_0041a550`, text via DrawTextA on `DAT_00637a60`, a CS_OWNDC window DC). Mouse input comes only through the WndProc `FUN_0042a960` (WM_MOUSEMOVE 0x200, WM_LBUTTONDOWN 0x201/0x203 -> `FUN_00419cf0(x, y, flag)`). WndProc stack at 0x42a97c: msg `[esp+0x864]`, wParam `[esp+0x868]`, lParam `[esp+0x86c]`.
- Image formats: the menu background is loaded as a fixed 640x480 bitmap; no menu art exists at higher resolution.

Patches in the base exe (all in `scripts/build_combined.py`):
1. Splash skip (2 bytes at 0x414068).
2. Borderless: `FUN_0042ba10` -> `mov eax,1; ret` (no mode change ever); in `FUN_0042b210` the width/height args fed to the widescreen thunk are replaced by the desktop size (`[0x637e0c]`, `[0x637e08]`) at 0x42b24d and 0x42b254. So menu and gameplay both run in a desktop-size borderless popup window; the renderer (user runs dgVoodoo DirectX) scales to it.
3. Menu scaling: hook at 0x41a13c (the `GetDC` in `FUN_0041a0f0`) calls cave 0x47D300 which sets the DC to MM_ANISOTROPIC, window ext 640x480, viewport ext = window size (gdi32 functions resolved with LoadLibraryA/GetProcAddress because the exe does not import them; GDI then stretches all menu BitBlt/text). Hook at 0x42a97c jumps to cave 0x47D400 which divides the mouse lParam coordinates to 640x480 space when state == 2.

Memory map now in use (do not reuse): code 0x47D300-0x47D3F0 and 0x47D400-0x47D4A0, strings 0x47D500-0x47D53A, data 0x63BE00-0x63BE13, plus the widescreen patch (code ~0x47D21B-0x47D24F, data 0x63BFF0). Suggested reserved ranges so parallel tasks can be merged later: egg cap = no cave needed (or 0x47D600-0x47D7FF), Whoville crash 0x47D800-0x47DBFF with data 0x63BE20-0x63BE7F, Powerplant crash 0x47DC00-0x47DFFF with data 0x63BE80-0x63BEDF.

Known untested: whether intro/attract AVI videos and cutscenes scale correctly in the borderless window (user played a bit and said gameplay felt good; menu works perfectly). Display scaling (DPI) on the 4K TV may change what GetSystemMetrics returns; not seen as a problem so far.

## 19. The user's "original" exe and the 16:9 exe are DIFFERENT BUILDS (found 2026-11-14)

Reference files in `builds/reference/`:
- `TheGrinchOriginal_build_2000-10-27.exe`: SHA-256 `afaad7fe00f22acecfeb8e26ba8f9d6c582112bcaebab1c85d933c2f9edf3a19`, 860160 bytes, PE timestamp 2000-10-27 02:02:40 UTC, .text VA 0x401000 size 0x7b7ab.
- `TheGrinch_16by9_build_2000-11-08.exe`: SHA-256 `dac292ce094ee9a9fac3e023586815a5eeebd7be2fac3c2823a0b7a275021b43` (the widescreen exe everything in this project is based on and the decompile was made from), 864256 bytes, PE timestamp 2000-11-08 18:56:57 UTC, .text size 0x7c21b (the widescreen cave at 0x47D21B-0x47D24F is appended to .text).
- They are two different compiles, 12 days apart, not an original plus a byte patch: only 3-4% of .text bytes are identical at the same offsets, every global/BSS address differs (e.g. window size `DAT_00638450` vs `0x636f70`, state variable `0x4cf004` vs `0x4cdf74`, flags like `0x4d3d1c` vs `0x4d2c5c`), though the strings/engine are the same (the code shape for the first functions matches but diverges, e.g. at 0x401a40). So `decompiled.c` addresses do NOT apply to the 2000-10-27 exe, and the two builds can only be compared function by function (match by strings, constants, call structure). `scripts/diffexe.py` does an instruction-level diff with address normalisation, but since data addresses all differ it is mostly noise.
- Whether the 16:9 exe's own base build is the retail build, a later patch, or something else is unknown. The 2000-10-27 build may be an earlier or different release.

User test result (Whoville, smashing gifts and snowmen): the Whoville crash did NOT happen with the 2000-10-27 exe run without dgVoodoo and without the 16:9 exe. Two variables changed at once (exe build and dgVoodoo/renderer), so this does not yet separate: (1) a bug in the 2000-11-08 build, (2) a bug added by the widescreen patch, (3) dgVoodoo/DirectX path, (4) timing. Cheap isolation matrix for the user (run the same Whoville smash sequence):
| exe | dgVoodoo | result |
| 2000-10-27 | off | no crash (done) |
| 2000-10-27 | on (DirectX) | ? |
| 16:9 (2000-11-08) | off (OpenGL) | ? |
| 16:9 (2000-11-08) | on (DirectX) | crashes (reported earlier) |
Run the same matrix for the Powerplant zoom crash. The renderer backends appear to be in the exe's own software/GL code plus external wrappers; note that the game's own OpenGL path calls `opengl32` dynamically and the user's "DirectX" mode is dgVoodoo (DirectDraw/D3D wrapper, probably Glide emulation) around the game; check which API the game actually requests in that mode.

### 19b. Isolation matrix RESULT (2026-11-14): inconclusive, crash is intermittent
The user ran: original 2000-10-27 exe with `/x 1920 /y 1080 /opengl` (game ran at 1080p but 4:3 art stretched to 16:9, expected as it has no widescreen code); original exe + dgVoodoo DirectX: fine; 16:9 exe without dgVoodoo: fine; 16:9 exe with dgVoodoo: fine. The user reports the crash "happens regularly when I play" but did not happen today, so it is not consistent; it did happen last night. So exe/renderer combinations cannot be separated by one-off runs; the cause needs evidence from real crashes. Intermittent suggests uninitialised memory, a pool/array overflow that depends on what was spawned or smashed, a race or timing dependency, or a driver issue. Next data: `crash_capture/` in this bundle (Windows Application event log records of past crashes, and minidump capture for future ones). Also ask which exe and renderer was running when it crashed last night.

## 20. Video menu rework: aspect toggle, modern resolutions, view distance (built 2026-11-15, NOT yet user-tested)

Build: `scripts/build_video_menu.py <base.exe> <out.exe> [menu_in.men menu_out.men]` -> `TheGrinch_videoMenu_TEST.exe` + new `menu.men`. Base is still the borderless base (SHA 240312...df403). Includes egg cap 800 and the draw-distance patch (now flag-driven). Emulation test: `scripts/emu_video.py <out.exe>` (Unicorn); host logic test: `video/test_video.c`.

Findings:
- Video page is data driven by `..\data\menu.men` (INI-like, `[SECTION]` with Texte (7 languages split by `~`), x, y, With, Height, TypeTexte, Group, ...). Parser `FUN_00415ed0` binds items by name prefix: `RESOLUTION_n` (5, table 0x636ec0, var DAT_00638470 = packed w/h), `RENDERER_n` (2, table 0x6378f8, var DAT_00638464 = renderer 1 soft / 2 OpenGL), `DETAILS_n` (3, table 0x637a20, var DAT_00638478), `LANGUAGE_n` (7, table 0x637a40, var 0x638468). Item struct: +0x8c callback(item,code), +0xa4 group (group+0xc = selected item), +0xa8 selected, +0xac enabled, +0x100 var ptr, +0x10c radio flag, +0x2c text (0x20).
- `FUN_004191d0` = radio click callback (item+0x90). `FUN_00417da0` = sync radio selection from config vars (on page open). Original resolution table was hard-coded 320..1024 wide and gated by per-renderer availability flags (greyed 320/512).
- Config file `..\bin\config.pc` = 0xF8-byte block at 0x638460 (version 0x14). +0x10 = DAT_00638470 (user: 1920x1080), +4 renderer=2, +0x18 details=2. Dword at +0xF4 (0x638554) is unreferenced -> used as our settings word FLAGS: bit0 = 4:3, bit1 = view distance NORMAL (0 = extended, default), bits4-6 = resolution slot (0 = Native/desktop). Zero (old config) = 16:9, extended, native = previous behaviour.
- Menu groups were REUSED: RENDERER_0/1 = aspect (Widescreen 16:9 / Original 4:3), DETAILS_0/1 = view distance (Normal / Extended), DETAILS_2 hidden off screen (x=2000), RESOLUTION_0..4 = Native, 720p, 1080p, 1440p, 2160p. Renderer var DAT_00638464 and details var DAT_00638478 are no longer written by the menu (renderer comes from command line/config).
- Resolution = game WINDOW size (borderless popup, centred), width = height*16/9 or *4/3, clamped to desktop. Native = desktop size. FOV aspect still comes from DAT_00638470 w/h via the widescreen cave (0x47D21B), which vm_choose_size updates before it runs, so 4:3 gives a true 4:3 projection. When smaller than the desktop a black STATIC popup (WS_EX_NOACTIVATE|TOOLWINDOW) covers the desktop behind the topmost game window (works for OpenGL and DirectX/dgVoodoo alike). Menu/splash (args 640x480) keep the desktop-size window.
- New code is in a NEW PE section `.gfix` (RVA 0x240000 = VA 0x640000, 0x2000 bytes, RWX), compiled from `video/video.c` with `video/link.sh 0x640000` (freestanding 32-bit, no libc). Hooks: 0x417da0 and 0x4191d0 (entry `jmp`), 0x42b24d (window size, `call` cave at 0x640600), 0x42b690 (final SetWindowPos -> cave 0x640640 centres + backdrop). Draw distance caves 0x47D600/0x47D640 test FLAGS bit1.
- menu.men as uploaded had its Latin-1 accents corrupted to U+FFFD; the builder repairs them (list in `FIX`) and writes cp1252. Ask the user for the original bytes if exactness matters.
- Untested in game: label drawing, backdrop behaviour on alt-tab, 4:3 in cutscenes/AVI, window recreated between menu and level.

## 20. Egg cap, draw distance, new video menu (built 2026-11-15, user-tested: egg cap OK, draw distance 2x OK)

- **Egg cap**: counter is a 16-bit script variable at player block `DAT_00638450 + 0x58`; only the HUD (`FUN_0045d9xx`, VA 0x45d9a4/0x45d9ab) clamps it to 200. Patched to 800 (`scripts/build_egg_cap.py`). Whole 0x2fc block is saved verbatim so it persists.
- **Draw distance**: `FUN_00459ac0` (entity list builder) culls/deactivates entities farther than their own `entity+0x76` limit (linear distance approx `FUN_00403c40`). Patch scales that limit at VA 0x459f6f (compare) and 0x45a072 (re-check cooldown). `scripts/build_draw_distance.py` = fixed 2x (user-tested better pop-in); `build_video_menu.py` makes it a level (0/1/2 = x1/x2/x3) read from `0x63847c`.
- **Menu**: `..\data\menu.men` (text, Windows-1252, CRLF; the copy the user uploaded had accents turned into U+FFFD, repaired by `scripts/build_video_menu_men.py`). Parsed by `FUN_00415ed0`; items bound by NAME: `RESOLUTION_n` -> `DAT_00638470`, `RENDERER_n` -> `DAT_00638464` (REAL renderer type, 1/2/4/5), `DETAILS_n` -> `DAT_00638478` (real LOD level used by `FUN_00404ae0`, `FUN_00409350`), `LANGUAGE_n` -> `DAT_00638468`. Slot arrays are fixed size: 5 resolutions (0x636ec0), 2 renderer (0x6378f8/fc), 3 details (0x637a20), 7 languages (0x637a40). `FUN_004191d0` = click handler, `FUN_00417da0` = restores ticks when the menu opens (called from `FUN_0041a0f0`).
- **Config**: `..\bin\config.pc` = raw 0xf8 byte dump of `0x638460`: +0x04 renderer, +0x08 language byte, +0x10 width/height (ushort x2), +0x14 fullscreen flag, +0x18 details/LOD, +0x1c UNUSED (now view distance level), +0x20/+0x28 doubles (brightness etc). Saved by `FUN_00414fa0` on every settings click. `/x /y` command line switches are parsed in `FUN_00414ba0` and override DAT_00638470.
- **New video menu** (`scripts/build_video_menu.py`, tests `scripts/emu_video_menu_test.py` and `_test2.py`, all pass): RESOLUTION slots now mean height 720/1080/1440/2160/desktop; aspect (RENDERER_0 = 16:9, RENDERER_1 = 4:3, re-bound to dummy `0x63be30` so the real renderer var is never written) sets width = h*16/9 or h*4/3; DETAILS_0..2 = view distance level. Aspect tick on menu open comes from DAT_00638470's ratio (w*9 >= h*14 -> 16:9). Gameplay window (CreateWindow args equal to DAT_00638470) = chosen size clamped to the desktop, centred, with a black `STATIC` (SS_BLACKRECT) popup behind it at desktop size (`0x63be3c` holds its handle, hidden for desktop-size windows). Menu and other windows stay desktop size.
- Caves used: 0x47d600/0x47d640 (draw distance), 0x47d700 (window size), 0x47d800 (placement/backdrop), 0x47da00 (res calc), 0x47db00/0x47db10 (strings/table), 0x47dc00 (menu restore). Data: 0x63be30 dummy, 0x63be34/38 w,h scratch, 0x63be3c backdrop handle. Untested in game at the time of writing: how dgVoodoo DirectX handles a window smaller than the desktop; whether the black backdrop shows correctly with each renderer.

### 20b. Video menu follow-up (black bars + live resolution labels)
- Backdrop now a registered window class "GrinchBars" (brush = GetStockObject(BLACK_BRUSH) via LoadLibrary/GetProcAddress, fallback COLOR_WINDOWTEXT+1); SS_BLACKRECT was gray on modern themes. Strings at 0x47DB30/0x47DB40.
- Resolution item labels (+0x2c, 16 bytes each) rewritten by routine 0x47DEA0 (tables 0x47DE00 for 16:9, 0x47DE50 for 4:3); called at end of menu-restore cave and via hook at 0x4193E3 (cave 0x47DF60). menu.men initial labels are the 16:9 ones. Limitation: a language change resets labels until the next click/menu open.
- **Menu text glitch root cause (20c):** item draw functions call `InvalidateRect(hwnd, &rect, 1)` + `UpdateWindow` with rects in 640x480 menu space, but InvalidateRect wants window pixels. With the menu DC scaled (MM_ANISOTROPIC) the repaint (`FUN_0041a4e0` BitBlt, clipped to the update region) restored the wrong area (top-left 640x480 px), erasing other items' text (first letter of headings, etc.). Fix: all 8 `call [InvalidateRect]` sites redirected to cave 0x47DB50, which scales the rect by W/640, H/480 when `[0x4cf004]==2`.
- Controls page exists in menu.men (PAGE_2, `Call(2)`, also PAGE_7 joystick) but PAGE_1 (settings) has no button for it; to add: `[CONTROLS_BUTTON]` on PAGE_1 at x~24,y=256, `Function=Call(2)`, Nopage=1, ISIMAGE with bmp names (need to match files in data).
- **Cheats page / egg limit (20d):** egg cap now a level var at config block +0x20 (0x638480): 0/1/2 -> 200/800/9999 (table 0x47D550). HUD clamp at 0x45d9a4 (cmp -> jmp cave 0x47D580) and 0x45d9ab (mov esi -> call cave 0x47D5A0), shared getter 0x47D560. HUD digit code (FUN_0045d220/d390) supports 4 digits. Parser hook at 0x41607b -> cave 0x47D670 binds `EGGCAP_n` items to 0x638480, slots at 0x63BE50. Click-hook cave 0x47DD40 writes the selected index; restore calls tick routine 0x47D930. menu.men: PAGE_9 (Call(9)) with EGGCAP_0..2 (Group=5), CHEATS_BUTTON on settings page (reuses video.bmp). Settings icons centres at 64/192/320/448/576.
- Tests: scripts/emu_cheats_test.py (all pass), emu_video_menu_test.py, emu_video_menu_test2.py.

## 20e. XInput controller support (scripts/build_xinput.py, emu_xinput_test.py)
- Joystick data enters the game only through FUN_0040e1a0 (x*, y*, mask*, buf*) -> FUN_0040def0 (in-game) and the menu bind loop (~0x4198xx). Replaced with an XInput poll (xinput1_4.dll, fallback xinput9_1_0.dll, loaded at runtime, ptr cached at 0x63BE60). Caves: 0x47DA3F loader, 0x47DAB0 strings, 0x47DEEA main (268 B), 0x47D250 button table, 0x47D290 stick helper.
- Original init also hard-disabled joystick on modern Windows ("Joystick are not supported in WinNT", sets DAT_00637f44=0). Bypassed by patching the two readers (0x40df3c, 0x4197db) to load 1.
- Menu bind loop only pumps messages if the poll returns nonzero, so with no pad the cave returns 1 for non-ingame callers (ret addr != 0x40df62) to avoid a hang.
- Button idx map (Joy_B1..12): Start,B,A,X,Y,RT,LB,RB,LS,Back,LT,RS. Matches menu.men defaults (jump B3=A, attack B4=X, sneak B2=B, gadget B5=Y, action B6=RT, cam B7/B8=LB/RB).
- Not verified on real hardware: DAT_004cf5a4/ac packet buffers are assumed always allocated (set by FUN_0040f0xx init at 10555).
- Joystick action slots (config 0x6384a0+k, value = button idx, identity by default): a0..a7 -> packet byte3 bits 8,10,40,80,4,20,1,2 (table words 0x4866a4..b2); a8/a9 were disabled (0x100/0x800 do not fit a byte); aa/ab -> byte2 bits from 0x4866b8/ba (were 0). Keyboard bits: P1_select (hero2) = byte2 0x01, P1_start (book) = byte2 0x08. Patches: slot a8 -> byte2 |= 0x01 (code 0x40e093 03->02, data 0x4866b4=1), slot ab -> byte2 |= 0x08 (0x4866ba=8). menu.men JOY_BOOK now KeyId=Joy_B12 (was P1_start = the locked keyboard var). MAP now: 0 RS,1 B,2 A,3 X,4 Y,5 RT,6 LB,7 RB,8 LS,9 Back,10 LT,11 Start. Verified end-to-end through FUN_0040def0 in emu_xinput_test.py.
- MAP revised: 0 LT(aim),1 B,2 A,3 X,4 Y,5 RT,6 LB,7 RB,8 Back(hero2),9 LS,10 RS,11 Start(book).
- Analog movement: def0's digital direction bits fired at x/y <0x10 or >200 and force full speed (FUN_0045b720 digital branch); analog branch (FUN_0045b5a0: deadzone 0x4d..0xb1, ramps to +-0x7f) is only used when no direction bits. Cave 0x47D786 replaces threshold block 0x40e0e3..0x40e120 with <4 / >0xfb so only D-pad/full push goes digital.
- Stick now converted to a full-speed unit vector (cave 0x47D983 + axis helper 0x47DD9B, x87): |stick|<9000 -> 0; else per-axis offset = sign*50 + 73.7*u (u<0.2 snaps to 0) so the game's analog branch (deadzone +-50, scale 128/78) yields ~121/axis at any angle. Digital direction bits only for D-pad (offset <2 / >0xfd).
- REVISED (analog ramp gave slow walk / asymmetric): stick is now digital 8-way, 45deg sectors (|u|<0.3827 -> axis 0, else -127/+128 like the D-pad), DZ 9000; always full speed or stopped. Cave 0x47D983 vec, 0x47DD9B axis. The free-angle analog variant (offset sign*50+73.7u) was dropped.
- Whoville crashes at load with view distance 3x (user-confirmed; normal and 2x fine). Levels now: 0 = 1x, 1 = 1.5x, 2 = 2x (mult = (level+2)/2, labels Normal / Far (1.5x) / Max (2x)).

## 21. Gift-smash freeze = slot pool exhaustion (2026-11-16)
- Hang/crash (picture frozen, music loops) is the game's own `jmp $` trap in FUN_00464130 (0x46413c) when FUN_0045af50 finds no free 0x78-byte slot (pool DAT_004d11e8; 580 slots in Whoville). Same family as the Whoville 3x hang (0x45bf53). Pre-existing for years; not caused by mods.
- Diagnostic: scripts/build_trap_int3.py (20 `EB FE` sites -> int3 so Windows reports fault offset); minidump gave exception 0x80000003 @0x46413c, chain 0x4646f0(FUN_004641b0) <- 0x46509c <- 0x4655f2 <- 0x4535c3 (FUN_0044ec40).
- Fix: scripts/build_pool_grow.py: hook 0x4316a9 -> cave 0x47d3e8 adds +200 to the pool count (later level tables are laid out from the count). User played all of Whoville with no crash. Arena is 0x600000 (FUN_00454c60); layout offsets +0x180000/+0x200000 fixed; arena size itself not the limit.
- Builds: TheGrinch_xinput_GL_POOL_TEST.exe (clean + pool), ..._GL_LOG_TRAP_POOL_TEST.exe (diagnostic).

## 22. Analog stick v2 (2026-11-17)
- Game natively scales locomotion by stick magnitude m=sqrt(x^2+y^2) (FUN_0044ec40): entity speed = base*m>>7 (0x57969..), animation phase += m, anim speed field psVar8[0xe]=smoothed m*4. Walk(0)/run(1) animation chosen by m<0x78 at 0x4496cf (FUN_004493b0), 0x45036b and 0x4503ca (FUN_0044ec40).
- Why the old analog attempt felt bad: FUN_0045b5a0 (analog branch of FUN_0045b720) has ~60% dead zone (bytes 0x4d..0xb1) and asymmetric x/y scaling, and walk anim below m=0x78.
- Now: build_xinput.py computes (x,y) itself: radial DZ 9000, speed ramps 18%->100% up to 70% deflection, free angle (C_VEC 0x47d983 + tail C_VT 0x47d6bf, floats at 0x47da88). C_DIR sets direction bits for any nonzero stick; digital branch of FUN_0045b720 (0x45b98e..0x45b9c7) replaced by C_DAX (0x47dd9b) that takes axes from packet bytes 6/7 (type 0x73 only). Thresholds 0x78 -> 0x08 so the run animation is used at every deflection. LT held (aim) halves x,y (sar 1). emu_xinput_test.py updated (model-based); 8-way version kept as build_xinput_8way_backup.py.

## 23. Direction bits from angle sectors; FINAL state (2026-11-18)
- Analog v2 set a direction bit for ANY non-zero stick component; the Octopus climbing device and ledge-drop read the digital flags, so a slightly off-axis full-left push also set up/down. Fix (C_DIR, 0x47D786): a bit is set only when that component >= 2/5 of the other (~22.5 deg sectors), axes stay analog. emu_xinput_test.py covers near-axis pushes. User then finished the whole game with no crashes on the final build.
- Reproduce the shipped files: `python3 -I scripts/build_all.py <outdir>` (outputs TheGrinch_final.exe, TheGrinch_final_DEBUG.exe, menu.men; byte-identical to the delivered TheGrinch_analog_POOL_TEST.exe / _POOL_LOG_TRAP_TEST.exe / menu_LOD.men). Needs builds/current base exe and builds/original_menu_as_uploaded.men.
- Save file format: Savegame<N>.dat = the 0x2fc-byte player block (DAT_00638450 points at it). Persistent flags = bit array at block+500 (0x1f4), ids 0..0x5e0 (1504). Entity flag id = short at entity+0x48; FUN_0044c2d0 removes an entity at spawn when its flag is set (collected). Egg counter = block+0x58. Level->flag-id ranges and gift entity records NOT decoded (needs the .bze level data; WLxxxx files probably = Who Lake).

## 24. Version 2: DPI, DualSense, prompts, vibration (2026-12-28, play-tested, released as v2.0)
- Source `pad/pad.c` (freestanding C), builder `scripts/build_pad.py` (last step of build_all.py), tests `scripts/emu_pad_test.py <new> <previous>`. New PE sections .gtxt (VA 0x640000, RX) and .gdat (0x644000, RW). Sections must stay contiguous: Windows rejects gaps, so .gtxt has VirtualSize 0x4000.
- **Menu text at >100% scaling**: FUN_00415860 sizes 5 fonts with GetDeviceCaps(LOGPIXELSY)*pt/72. DPI-virtualised process = 96 (menu OK, but GetSystemMetrics gives 1707x960 on 4K/225%, confirmed in two crash dumps); DPI-aware process = 216 -> 2.25x text over an unscaled layout. Why some PCs run the exe DPI-aware is unknown (compatibility setting is the usual cause). Fix: constant 96 + SetProcessDPIAware at the start of WinMain (0x413c87). Reproduced and verified in Wine at 3840x2160 / 216 DPI.
- **Pad**: cave C_LOAD (0x47da3f) now returns pad_get() (same signature as XInputGetState); C_XI/C_VEC/C_DIR/C_DAX untouched. DualSense is read by a worker thread through hid.dll/setupapi.dll and handed over as an XINPUT_STATE. Only devices with 054C + 0CE6/0DF2 in the path are opened. Reports: USB 0x01, Bluetooth 0x31 (after reading feature 0x05), Bluetooth simple 0x01. Rumble: 0x02 (USB) / 0x31 + CRC32 (Bluetooth); feature 0x20 offset 44 >= 0x0224 selects the newer rumble flag.
- **Help text**: FUN_00462d80 runs every frame; control code 0x14 + action number. 0x4634fc saves the action number, 0x4636b5 supplies the name, 0x4636bf skips the lower-casing for button names. Action -> joystick slot: 0 a3, 1 a5, 2 a1, 3 a2, 4 a4, 5 a6, 6 a0, 7 a7, 8 a8, 9 ab, 10-13 directions.
- **Vibration**: the PlayStation rumble sequencer survives (FUN_0045b3c0, state at 0x4d14e0: +4 frames, +5 strength, +6 fade length, +7 small motor, +8 big motor) but FUN_0040e4f0 (returns 0) said "no motors". Enabled at its call sites 0x45b3f6/0x45b4f2 only: 0x40e4f0 and 0x42eb20 are also script commands in the tables at 0x4cb5xx-0x4cb9b8. Script vibration commands exist (0x4cb6d0 table: 0x27, 0x28, 0x2f, 0x30, 0x7d) but none were found in WDCA01, WDSG01, WFCA01, so pad.c raises its own events in tick(): health (entity+0x3c, 120 = full), gifts (block+0x5a), eggs (block+0x58), action button edge. Any script vibration in other levels will also play.

### 24b. Flipped / missing objects at 4K (user-reported after v2; fixed 2026-12-28)
- View matrix DAT_00638340 (and the HUD matrix in FUN_004048d0) already contains the window scale DAT_006383ac/ae: 10237 at 1707x960, 23028 at 3840x2160 (4.12 fixed). FUN_00404440 multiplies it by the object matrix into shorts, so object scale > 32767/23028 = 1.42 wraps negative. Not seen before because the DPI-virtualised game really ran at 1707x960 (limit 3.2).
- Fix `pad/matfix.c`: wrappers at 0x404725 and 0x404914 keep the exact 32-bit product; the 5 calls of FUN_004047c0 (shorts -> floats 0x63a4a0) use it when the shorts overflowed. Bit-identical otherwise. Test: `emu_matrix_test.py <new> <previous>`.
- Not covered: FUN_0044e320 (particles attached to an object) and FUN_00454e20 load the 16-bit result into the GTE emulation directly; they could still be wrong on objects scaled > 1.42 at 4K. The base scale itself overflows above about 3070 lines (8K).
- Wine can run real levels: `TheGrinch.exe /skip_intro /bze:WFCA01` with only that .BZE, menu.men, stand-in fonts, the registry value HKCU\Software\The Grinch "installation path", and 0x42b9c0 stubbed to return 1 (16-bit mode check). Good for before/after screenshots.
- Vibration levels: kick() values in pad.c, output curve in worker().
