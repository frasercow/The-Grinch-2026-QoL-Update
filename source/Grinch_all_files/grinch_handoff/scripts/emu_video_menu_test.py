"""Unicorn tests for the caves in build_video_menu.py. Usage: python3 -I emu_video_menu_test.py <patched.exe>"""
import sys, struct, pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import *

exe = sys.argv[1]
pe = pefile.PE(exe); base = pe.OPTIONAL_HEADER.ImageBase
raw = open(exe, "rb").read()

def fresh():
    mu = Uc(UC_ARCH_X86, UC_MODE_32)
    mu.mem_map(0x400000, 0x300000)
    for s in pe.sections:
        data = raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
        mu.mem_write(base + s.VirtualAddress, data)
    mu.mem_map(0x10000000, 0x100000)           # scratch for fake structs
    mu.mem_map(0x7ff00000, 0x100000)           # stack
    mu.reg_write(UC_X86_REG_ESP, 0x7ff80000)
    return mu

def w32(mu, a, v): mu.mem_write(a, struct.pack("<I", v & 0xffffffff))
def w16(mu, a, v): mu.mem_write(a, struct.pack("<H", v & 0xffff))
def r32(mu, a): return struct.unpack("<I", mu.mem_read(a, 4))[0]
RET = 0x10080000

ok = True
def check(name, got, want):
    global ok
    good = got == want
    ok &= good
    print(("PASS " if good else "FAIL ") + name, got if not good else "", want if not good else "")

# ---------- cave_rc (resolution calc): in ecx=slot, eax preserved, out edx=w ecx=h
def rescalc(slot, wide, deskh=1080):
    mu = fresh()
    item = 0x10000000
    w32(mu, 0x6378f8, item); w32(mu, item + 0xa8, 1 if wide else 0)
    w32(mu, 0x637e08, deskh)
    mu.reg_write(UC_X86_REG_ECX, slot); mu.reg_write(UC_X86_REG_EAX, 0xdeadbeef)
    esp = mu.reg_read(UC_X86_REG_ESP) - 4
    w32(mu, esp, RET); mu.reg_write(UC_X86_REG_ESP, esp)
    mu.mem_write(RET, b"\x90")
    mu.emu_start(0x47da00, RET)
    return mu.reg_read(UC_X86_REG_EDX), mu.reg_read(UC_X86_REG_ECX), mu.reg_read(UC_X86_REG_EAX)
for slot, h in enumerate((720, 1080, 1440, 2160)):
    check(f"res slot {slot} 16:9", rescalc(slot, True)[:2], (h * 16 // 9, h))
    check(f"res slot {slot} 4:3", rescalc(slot, False)[:2], (h * 4 // 3, h))
check("res desktop 1200 16:9", rescalc(4, True, 1200)[:2], (1200 * 16 // 9, 1200))
check("res eax preserved", rescalc(1, True)[2], 0xdeadbeef)

# ---------- cave_win: window size choice. stack: hook is a jmp, args at [esp+0xca4],[esp+0xca8]
def win(argw, argh, cfgw, cfgh, dw, dh):
    mu = fresh()
    esp = 0x7ff80000
    w32(mu, esp + 0xca4, argw); w32(mu, esp + 0xca8, argh)
    w16(mu, 0x638470, cfgw); w16(mu, 0x638472, cfgh)
    w32(mu, 0x637e0c, dw); w32(mu, 0x637e08, dh)
    mu.mem_write(0x42b25b, b"\xf4")
    mu.emu_start(0x47d700, 0x42b25b)
    return mu.reg_read(UC_X86_REG_EAX), mu.reg_read(UC_X86_REG_EDX)
check("win gameplay 1080p on 4K", win(1920, 1080, 1920, 1080, 3840, 2160), (1920, 1080))
check("win menu 640x480 -> desktop", win(640, 480, 1920, 1080, 3840, 2160), (3840, 2160))
check("win 4:3 1440x1080 on 1080p", win(1440, 1080, 1440, 1080, 1920, 1080), (1440, 1080))
check("win clamp 2160p on 1080p desktop", win(3840, 2160, 3840, 2160, 1920, 1080), (1920, 1080))
check("win clamp 4:3 2160p on 1080p desktop", win(2880, 2160, 2880, 2160, 1920, 1080), (1440, 1080))
check("win cfg zero -> desktop", win(0, 0, 0, 0, 1920, 1080), (1920, 1080))

# ---------- cave_restore: item ticks. Fake items and parents.
def restore(cfgw, cfgh, vd, deskh=1080):
    mu = fresh()
    mem = 0x10000000
    parent = mem + 0x8000
    items = {}
    def mk(i):
        a = mem + i * 0x200; w32(mu, a + 0xa4, parent); items[i] = a; return a
    for i in range(5): w32(mu, 0x636ec0 + 4 * i, mk(i))
    w32(mu, 0x6378f8, mk(10)); w32(mu, 0x6378fc, mk(11))
    for i in range(3): w32(mu, 0x637a20 + 4 * i, mk(20 + i))
    w16(mu, 0x638470, cfgw); w16(mu, 0x638472, cfgh); w32(mu, VD, vd); w32(mu, 0x637e08, deskh)
    for i in items.values(): w32(mu, i + 0xa8, 1)      # stale ticks that must be cleared
    mu.mem_write(0x417f6d, b"\xf4")
    mu.emu_start(0x47dc00, 0x417f6d)
    res = [r32(mu, items[i] + 0xa8) for i in range(5)]
    en = [r32(mu, items[i] + 0xac) for i in range(5)]
    asp = (r32(mu, items[10] + 0xa8), r32(mu, items[11] + 0xa8))
    det = [r32(mu, items[20 + i] + 0xa8) for i in range(3)]
    return res, en, asp, det, r32(mu, VD)
VD = 0x63847c
r = restore(1920, 1080, 0)
check("restore 1080p res ticks", r[0], [0, 1, 0, 0, 0]); check("restore all enabled", r[1], [1] * 5)
check("restore 16:9 aspect", r[2], (1, 0)); check("restore vd 0", r[3], [1, 0, 0])
r = restore(1440, 1080, 1); check("restore 4:3 aspect", r[2], (0, 1)); check("restore vd 1", r[3], [0, 1, 0])
r = restore(2560, 1440, 2); check("restore 1440p", r[0], [0, 0, 1, 0, 0]); check("restore vd 2", r[3], [0, 0, 1])
r = restore(3840, 2160, 9); check("restore 2160p", r[0], [0, 0, 0, 1, 0]); check("restore bad vd -> 0", (r[3], r[4]), ([1, 0, 0], 0))
r = restore(1920, 1200, 0, deskh=1200); check("restore desktop 1200", r[0], [0, 0, 0, 0, 1])
r = restore(1920, 1050, 0); check("restore unknown height -> none", r[0], [0, 0, 0, 0, 0])

# ---------- draw distance caves
def dd1(limit, dist, vd):
    mu = fresh()
    w32(mu, VD, vd); w32(mu, 0x10000000, dist)
    mu.reg_write(UC_X86_REG_EAX, limit); mu.reg_write(UC_X86_REG_ESI, 0x10000000)
    mu.mem_write(0x459f85, b"\xf4"); mu.mem_write(0x459f75, b"\xf4")
    mu.emu_start(0x47d600, 0x459f85) if False else None
    hit = []
    def hook(uc, addr, size, ud):
        if addr in (0x459f85, 0x459f75): hit.append(addr); uc.emu_stop()
    mu.hook_add(UC_HOOK_CODE, hook)
    mu.emu_start(0x47d600, 0x500000)
    return hit[0]
KEEP, CULL = 0x459f85, 0x459f75      # dist <= limit -> keep (jbe), else cull path
check("dd level0 dist<=limit keep", dd1(100, 100, 0), KEEP)
check("dd level0 dist 150 cull", dd1(100, 150, 0), CULL)
check("dd level1 dist 150 keep (1.5x)", dd1(100, 150, 1), KEEP)
check("dd level1 dist 151 cull", dd1(100, 151, 1), CULL)
check("dd level2 dist 200 keep (2x)", dd1(100, 200, 2), KEEP)
check("dd level2 dist 201 cull", dd1(100, 201, 2), CULL)
check("dd bad level -> normal", dd1(100, 150, 7), CULL)

# cooldown cave: ecx=dist, ebx=entity with +0x76 limit; result ecx = dist - limit*factor, edx preserved
def dd2(limit, dist, vd):
    mu = fresh()
    w32(mu, VD, vd); ent = 0x10000000; w16(mu, ent + 0x76, limit)
    mu.reg_write(UC_X86_REG_EBX, ent); mu.reg_write(UC_X86_REG_ECX, dist); mu.reg_write(UC_X86_REG_EDX, 0x1234)
    mu.mem_write(0x45a078, b"\xf4")
    mu.emu_start(0x47d640, 0x45a078)
    return mu.reg_read(UC_X86_REG_ECX), mu.reg_read(UC_X86_REG_EDX)
check("cooldown level0", dd2(100, 500, 0), (400, 0x1234))
check("cooldown level1", dd2(100, 500, 1), (350, 0x1234))
check("cooldown level2", dd2(100, 500, 2), (300, 0x1234))

print("ALL PASS" if ok else "SOME FAILED")
sys.exit(0 if ok else 1)
