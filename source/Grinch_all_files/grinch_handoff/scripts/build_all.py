"""Rebuild the final shipped files from the community 16:9 base exe + the user's original menu.men.
Run from any directory OTHER than scripts/ (scripts/dis.py shadows a stdlib module):  python3 -I /path/to/scripts/build_all.py <outdir>
Outputs: TheGrinch_final.exe (plain), TheGrinch_final_DEBUG.exe (log + freeze traps), menu.men
Chain: build_xinput.build (= build_video_menu.build + XInput/analog stick) -> build_pool_grow -> [build_diag_log -> build_trap_int3]"""
import os, subprocess, sys
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
S = os.path.join(H, "scripts"); out = sys.argv[1]; os.makedirs(out, exist_ok=True)
base = os.path.join(H, "builds", "current", "TheGrinch_borderlessMenu_TEST.exe")
menu_in = os.path.join(H, "builds", "original_menu_as_uploaded.men")
def run(*a): subprocess.check_call([sys.executable, "-I", *a])
t = os.path.join(out, "_t_xinput.exe")
run(os.path.join(S, "build_xinput.py"), base, t)
run(os.path.join(S, "build_pool_grow.py"), t, os.path.join(out, "TheGrinch_final.exe"), "200")
run(os.path.join(S, "build_diag_log.py"), os.path.join(out, "TheGrinch_final.exe"), t)
run(os.path.join(S, "build_trap_int3.py"), t, os.path.join(out, "TheGrinch_final_DEBUG.exe"))
os.remove(t)
for n in ("TheGrinch_final", "TheGrinch_final_DEBUG"):      # last step: pad / DualSense / vibration / prompts / DPI (see build_pad.py)
    run(os.path.join(S, "build_pad.py"), os.path.join(out, n + ".exe"), os.path.join(out, n.replace("final", "v2") + "_TEST.exe"))
run(os.path.join(S, "build_pad.py"), os.path.join(out, "TheGrinch_final.exe"), os.path.join(out, "TheGrinch_scaling_fix_only_TEST.exe"), "--dpi-only")
run(os.path.join(S, "build_video_menu_men.py"), menu_in, os.path.join(out, "menu.men"))
print("done ->", out)
