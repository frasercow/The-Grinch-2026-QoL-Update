"""Unicorn tests: egg cap caves, EGGCAP_ menu binding, tick on open, click write. Usage: emu_cheats_test.py <patched.exe>"""
import sys, struct, pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import *
exe = sys.argv[1]; pe = pefile.PE(exe); base = pe.OPTIONAL_HEADER.ImageBase; raw = open(exe, "rb").read()
def fresh():
    mu = Uc(UC_ARCH_X86, UC_MODE_32); mu.mem_map(0x400000, 0x300000)
    for s in pe.sections: mu.mem_write(base + s.VirtualAddress, raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])
    mu.mem_map(0x10000000, 0x100000); mu.mem_map(0x7ff00000, 0x100000); mu.reg_write(UC_X86_REG_ESP, 0x7ff80000); return mu
def w32(mu, a, v): mu.mem_write(a, struct.pack("<I", v & 0xffffffff))
def r32(mu, a): return struct.unpack("<I", mu.mem_read(a, 4))[0]
ok = True
def check(n, g, w):
    global ok; good = g == w; ok &= good; print(("PASS " if good else "FAIL ") + n, "" if good else (g, w))
LV = 0x638480

# ---- HUD clamp. Run 0x45d9a4..0x45d9bd with si = count, eax = player block (+0x58 = count)
def egg(level, count):
    mu = fresh(); blk = 0x10000000
    w32(mu, LV, level); w32(mu, 0x638450, blk); mu.mem_write(blk + 0x58, struct.pack("<H", count))
    mu.reg_write(UC_X86_REG_EAX, blk); mu.reg_write(UC_X86_REG_ESI, count); mu.reg_write(UC_X86_REG_ECX, 0x77)
    mu.mem_write(0x45d9bd, b"\xf4")
    mu.emu_start(0x45d9a4, 0x45d9bd)
    return struct.unpack("<H", mu.mem_read(blk + 0x58, 2))[0], mu.reg_read(UC_X86_REG_ECX)
for lv, cap in ((0, 200), (1, 800), (2, 9999), (7, 200)):
    check(f"egg level {lv}: below cap kept", egg(lv, cap - 1)[0], cap - 1)
    check(f"egg level {lv}: at cap kept", egg(lv, cap)[0], cap)
    check(f"egg level {lv}: above cap clamped to {cap}", egg(lv, cap + 1)[0], cap)
check("egg level 2: 12000 clamped to 9999", egg(2, 12000)[0], 9999)
check("egg ecx preserved", egg(1, 900)[1], 0x77)

# ---- parser binding
def parse(name, bound_ebp=0x10002000):
    mu = fresh(); esp = 0x7ff80000 - 0x400
    mu.mem_write(esp + 0xe4, name.encode() + b"\0")
    mu.reg_write(UC_X86_REG_ESP, esp); mu.reg_write(UC_X86_REG_EBP, bound_ebp)
    sp = esp - 8                                   # as after the strstr(LANGUAGE_) call: two args still on stack
    mu.reg_write(UC_X86_REG_ESP, sp - 0)
    # emulate state after `call strstr(LANGUAGE_)` returned 0 (not found): stack holds 2 args
    mu.mem_write(esp + 0xe4 - 0, name.encode() + b"\0")
    mu.reg_write(UC_X86_REG_ESP, esp - 8 + 8 - 8)
    return mu, esp
def run_parse(name):
    mu = fresh(); esp = 0x7ff80000 - 0x400; ebp = 0x10002000
    # layout: esp at cave entry has 8 bytes of leftover args; local name sits at (esp+8)+0xe4 relative to that frame
    base_esp = esp
    frame = base_esp + 8                            # esp value after `add esp,8`
    mu.mem_write(frame + 0xe4, name.encode() + b"\0")
    mu.reg_write(UC_X86_REG_ESP, base_esp); mu.reg_write(UC_X86_REG_EBP, ebp); mu.reg_write(UC_X86_REG_EAX, 0)
    mu.mem_write(0x4160a3, b"\xf4"); mu.mem_write(0x416082, b"\xf4")
    stop = []
    def h(uc, a, s, u):
        if a in (0x4160a3, 0x416082): stop.append(a); uc.emu_stop()
    mu.hook_add(UC_HOOK_CODE, h)
    mu.emu_start(0x41607b, 0x500000)
    return mu, stop[0], ebp
mu, at, ebp = run_parse("EGGCAP_1"); check("EGGCAP_1 binds slot 1", (r32(mu, 0x63be54), r32(mu, ebp + 0x100), at), (ebp, LV, 0x4160a3))
mu, at, ebp = run_parse("EGGCAP_2"); check("EGGCAP_2 binds slot 2", r32(mu, 0x63be58), ebp)
mu, at, ebp = run_parse("JUMP_LABEL"); check("other names untouched", (r32(mu, 0x63be50), r32(mu, ebp + 0x100), at), (0, 0, 0x4160a3))
mu = fresh(); mu.reg_write(UC_X86_REG_EAX, 5); mu.reg_write(UC_X86_REG_ESP, 0x7ff80000 - 8); mu.mem_write(0x416082, b"\xf4")
mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: uc.emu_stop() if a == 0x416082 else None)
mu.emu_start(0x41607b, 0x500000); check("LANGUAGE_ match -> original continuation, esp fixed", mu.reg_read(UC_X86_REG_ESP), 0x7ff80000)

# ---- tick on open
def tick(level):
    mu = fresh(); mem = 0x10000000; parent = mem + 0x8000
    items = [mem + 0x200 * i for i in range(3)]
    for i, a in enumerate(items): w32(mu, EGGSLOT + 4 * i, a); w32(mu, a + 0xa4, parent); w32(mu, a + 0xa8, 1)
    w32(mu, LV, level); mu.reg_write(UC_X86_REG_EBX, 0x99)
    esp = 0x7ff80000 - 4; w32(mu, esp, 0x10080000); mu.reg_write(UC_X86_REG_ESP, esp); mu.mem_write(0x10080000, b"\xf4")
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: uc.emu_stop() if a == 0x10080000 else None)
    mu.emu_start(0x47d930, 0x10080000)
    return [r32(mu, a + 0xa8) for a in items], r32(mu, parent + 0xc) == items[min(level, 2) if level <= 2 else 0], r32(mu, LV), mu.reg_read(UC_X86_REG_EBX)
EGGSLOT = 0x63be50
check("tick level 0", tick(0)[:2], ([1, 0, 0], True)); check("tick level 1", tick(1)[:2], ([0, 1, 0], True))
check("tick level 2", tick(2)[:2], ([0, 0, 1], True)); r = tick(9); check("tick invalid -> level 0, written back", (r[0], r[2]), ([1, 0, 0], 0))
check("tick preserves regs", tick(1)[3], 0x99)
# ---- click hook writes the selected egg index to the variable
def clickhook(sel):
    mu = fresh(); mem = 0x10000000
    items = [mem + 0x200 * i for i in range(3)]
    for i, a in enumerate(items): w32(mu, EGGSLOT + 4 * i, a); w32(mu, a + 0x100, LV); w32(mu, a + 0xa8, 1 if i == sel else 0)
    w32(mu, LV, 0); mu.mem_write(0x418050, b"\xc3"); mu.reg_write(UC_X86_REG_EBX, 0x1000)
    mu.mem_write(0x4193eb, b"\xf4"); mu.hook_add(UC_HOOK_CODE, lambda uc, a, s_, u: uc.emu_stop() if a == 0x4193eb else None)
    mu.emu_start(0x47dd40, 0x500000)
    return r32(mu, LV), mu.reg_read(UC_X86_REG_EBX)
for i in range(3): check(f"click hook: item {i} selected -> level {i}", clickhook(i), (i, 0x1004))
print("ALL PASS" if ok else "SOME FAILED"); sys.exit(0 if ok else 1)
