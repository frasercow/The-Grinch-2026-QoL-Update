"""Object matrices at high resolution: real game code in unicorn. Usage: python3 -I emu_matrix_test.py <new.exe> <previous.exe>"""
import sys, struct, math, random, os, importlib.util, pefile
from unicorn import *; from unicorn.x86_const import *
H = os.path.dirname(os.path.abspath(__file__)); sp = importlib.util.spec_from_file_location("bp", os.path.join(H, "build_pad.py")); bp = importlib.util.module_from_spec(sp); sp.loader.exec_module(bp); S = bp.compile_()[0]
STK, RET = 0x30008000, 0x30000000
class G:
    def __init__(s, exe, w, h):
        pe = pefile.PE(exe); s.mu = mu = Uc(UC_ARCH_X86, UC_MODE_32); mu.mem_map(0x400000, 0x300000); mu.mem_map(0x30000000, 0x10000); s.new = any(x.Name.startswith(b".gtxt") for x in pe.sections)
        for x in pe.sections: mu.mem_write(0x400000 + x.VirtualAddress, x.get_data())
        mu.mem_write(0x409270, b"\xc3"); mu.mem_write(0x638470, struct.pack("<HH", w, h)); s.call(0x47d21b, w, h, 0x200, 0xf0)
        s.ac, s.ae = struct.unpack("<hh", mu.mem_read(0x6383ac, 4))
    def call(s, a, *args):
        s.mu.mem_write(STK, struct.pack("<%dI" % (len(args) + 1), RET, *args)); s.mu.reg_write(UC_X86_REG_ESP, STK); s.mu.emu_start(a, RET)
    def floats(s): return struct.unpack("<12f", s.mu.mem_read(0x63a4a0, 48))
    def world(s, view, obj, pos=(100, -50, 3000)):            # as FUN_004052e0 + its callers do
        V = [round(v * k) for v, k in zip(view, [s.ac] * 3 + [s.ae] * 3 + [4096] * 3)]
        s.mu.mem_write(0x638340, struct.pack("<9hxx3i", *V, 0, 0, 0)); s.mu.mem_write(0x30001000, struct.pack("<9hxx3i", *obj, *pos))
        s.call(0x404710, 0x638340, 0x30001000); s.call(S["to_gl"] if s.new else 0x4047c0, 0x30001000); return s.floats()
    def hud(s, obj): s.mu.mem_write(0x30001000, struct.pack("<9hxx3i", *obj, 10, 20, 400)); s.call(0x4048d0, 0x30001000); return s.floats()
def rot(a, b, k=1.0, sc=1):
    ca, sa, cb, sb = math.cos(a), math.sin(a), math.cos(b), math.sin(b); return [round(x * k * 4096) / sc for x in (ca, 0, sa, sa * sb, cb, -ca * sb, -sa * cb, sb, ca * cb)]
new, old = sys.argv[1], sys.argv[2]; I = [1, 0, 0, 0, -1, 0, 0, 0, 1]
print("vertical scale of an upright object (sign = which way up)\n size   old 1707x960   old 3840x2160   new 3840x2160")
for k in (1, 1.4, 1.5, 2, 3):
    o = [round(4096 * k) if i % 4 == 0 else 0 for i in range(9)]; r = [G(e, w, h).world(I, o)[4] for e, w, h in ((old, 1707, 960), (old, 3840, 2160), (new, 3840, 2160))]
    print("%4.1fx %14.2f %15.2f %15.2f%s" % (k, *r, "   <- old one flipped" if r[0] * r[1] < 0 else "")); assert r[0] * r[2] > 0 and abs(r[2] / r[0] - 2.2495) < .01
random.seed(2); same = fixed = 0
for w, h in ((640, 480), (1707, 960), (1920, 1080), (2560, 1440), (3840, 2160), (2880, 2160), (5120, 2880)):
    n, p = G(new, w, h), G(old, w, h)
    for _ in range(400):
        k = random.choice((.5, 1, 1.2, 2, 3, 5)); v = rot(random.random() * 6.3, random.random() * 6.3, 1, 4096); ob = [int(x) for x in rot(random.random() * 6.3, random.random() * 6.3, k)]
        for f in ("world", "hud"):
            a, b = (n.world(v, ob), p.world(v, ob)) if f == "world" else (n.hud(ob), p.hud(ob))
            sc = [n.ac] * 3 + [n.ae] * 3 + [4096] * 3; V = [round(x * q) for x, q in zip(v, sc)] if f == "world" else None
            if a == b: same += 1
            else: fixed += 1
            if V: 
                t = [sum(V[r * 3 + j] * ob[j * 3 + c] for j in range(3)) / 4096 / 4096 for r in range(3) for c in range(3)]; assert all(abs(x - y) < .002 for x, y in zip(a, t)), (w, h, k, a, t)
                if all(abs(x) < 7.99 for x in t): assert a == b, (w, h, k)
            assert a[9:] == b[9:]
print("random matrices: %d identical to the old exe, %d corrected; all match exact arithmetic" % (same, fixed))
