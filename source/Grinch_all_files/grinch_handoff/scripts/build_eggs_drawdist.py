"""Combined: egg cap 800 + draw distance on the borderless base. Usage: <base.exe> <out.exe> [factor=2]"""
import sys, os, hashlib, importlib.util
def load(name):
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), name + ".py")
    s = importlib.util.spec_from_file_location(name, p); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
egg, dd = load("build_egg_cap"), load("build_draw_distance")
src = open(sys.argv[1], "rb").read()
assert hashlib.sha256(src).hexdigest() == egg.BASE_SHA, "not the expected base exe"
k = int(sys.argv[3]) if len(sys.argv) > 3 else 2
open(sys.argv[2], "wb").write(dd.patch_draw_distance(egg.patch_egg_cap(src), k)); print("wrote", sys.argv[2])
