# The Grinch (2000, PC) — 2026 QoL Update

> **This project was made using [Claude Code](https://claude.com/claude-code).** All reverse engineering, patching and testing tools were written by Claude Code; the game was play-tested by hand on Windows 11.

A quality-of-life patch for the 2000 PC release of *The Grinch*: borderless widescreen at modern resolutions, Xbox and DualSense controller support with vibration, and a fix for the Whoville / Power Plant freeze.

![Whoville](screenshots/whoville.png)

## Download & install

1. Download **The Grinch 2026 QoL Update** from the [Releases](../../releases) page.
2. In your installed game folder, replace these two files with the ones from the download:
   - `bin\TheGrinch.exe`
   - `data\menu.men`

Back up your originals first. You need your own copy of the game; no game data is included.

## What's changed

### Menu & window
- Intro splash screens skipped.
- Borderless window at your desktop size — no display mode change.
- Menu scaled to fill the window, with the mouse position corrected to match.

### Video menu
- Aspect ratio toggle: **Widescreen 16:9** / **Original 4:3**.
- Modern resolutions: Desktop (native), 720p, 1080p, 1440p, 2160p.

### Egg limit cheat
- New menu option for the rotten egg limit: **200 / 800 / 9999**.

### Renderer
- Pinned to OpenGL; the software-renderer toggle is removed.
- If OpenGL can't start, the game still falls back to its software renderer.

### Xbox controller (XInput)
- Works out of the box, replacing the old joystick option (the "Joystick not supported on WinNT" block is bypassed).
- Buttons: **A** jump (and Pancake), **X** Bad Breath, **B** sneak, **Y** select gadget, **RT** action, **LT** aim, **LB / RB** camera left / right, **Back/View** call Max, **Start** Book (menu).
- Controls menu says "Controller" instead of "Joystick"; the Book button is rebindable and defaults to Start.
- Left stick: free-angle analog with a ~27% dead zone. Speed ramps smoothly up to full at 70% push, with the run animation at every speed.
- Stick directions use 22.5° sectors, so climbing (Octopus device) and letting go of ledges work like the D-pad.
- D-pad moves at full speed.

### DualSense (PlayStation 5) controller
- Works directly over USB or Bluetooth, no extra software needed. Same layout and stick feel as the Xbox controller: Cross = A, Circle = B, Square = X, Triangle = Y, Create = Back, Options = Start.
- If an Xbox controller is also connected, the game uses that one.

### Button prompts
- In-game help boxes show the key, Xbox button or PlayStation button for whichever device you used last, and switch live.

### Vibration
- Damage, death, the action button, smashing gifts and firing eggs (Xbox and DualSense). Off while playing on the keyboard.

### 4K and Windows display scaling
- Menu text no longer overlaps when Windows display scaling is above 100%.
- The game now renders at your real desktop resolution at any scaling setting.
- Fixed trees, gadget pictures and other large objects being upside down or missing at 4K.

### Crash / freeze fix
- Fixed the Whoville and Power Plant hang and the freeze when smashing gifts and snowmen. The game ran out of its fixed pool of 580 object slots and then deliberately looped forever; the pool is now 780 slots.

## Screenshots

| | |
|---|---|
| ![Video menu](screenshots/video_menu.jpg) | ![Egg counter](screenshots/egg_counter.jpg) |
| ![Grinch's lair](screenshots/grinch_lair.png) | ![Whoville](screenshots/whoville.png) |

## Tips
- Settings live in `bin\config.pc` (renderer, language, size, details). Delete it to reset.
- The `menu.men` from this update must be used with the patched exe so the menus match.

## Source files

[`source/`](source) holds everything Claude Code used to build the patch: Python build scripts that patch the exe byte-by-byte, emulator-based tests, Ghidra scripts and decompile output, reverse-engineering notes, crash-capture helpers, and the intermediate/test builds. Some of those notes and builds cover experiments that were dropped and are **not** part of the final update.

*The Grinch* is the property of its respective rights holders. This is an unofficial fan patch.
