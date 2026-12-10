"""Unicorn test for the XInput cave. Usage: emu_xinput_test.py <patched.exe>"""
import sys, struct, pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import *
exe = sys.argv[1]; pe = pefile.PE(exe); base = pe.OPTIONAL_HEADER.ImageBase; raw = open(exe, "rb").read()
ok = True
def check(n, g, w):
    global ok; good = g == w; ok &= good; print(("PASS " if good else "FAIL ") + n, "" if good else (g, w))
STUB_LL, STUB_GP, STUB_XI = 0x10010000, 0x10010010, 0x10010020
def run(pads, have_dll=True, ret=0x40df62, first_dll_ok=True):
    mu = Uc(UC_ARCH_X86, UC_MODE_32); mu.mem_map(0x400000, 0x300000)
    for s in pe.sections: mu.mem_write(base + s.VirtualAddress, raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])
    mu.mem_map(0x10000000, 0x100000); mu.mem_map(0x7ff00000, 0x100000)
    mu.mem_write(0x47e0c8, struct.pack("<I", STUB_LL)); mu.mem_write(0x47e0cc, struct.pack("<I", STUB_GP))
    X, Y, M, B = 0x10001000, 0x10001004, 0x10001008, 0x10002000
    mu.mem_write(B, b"\xcc" * 0x50)
    sp = 0x7ff80000
    for v in (B, M, Y, X, ret): sp -= 4; mu.mem_write(sp, struct.pack("<I", v))
    regs = {UC_X86_REG_EBX: 0x11, UC_X86_REG_ESI: 0x22, UC_X86_REG_EDI: 0x33, UC_X86_REG_EBP: 0x44}
    for r, v in regs.items(): mu.reg_write(r, v)
    mu.reg_write(UC_X86_REG_ESP, sp); log = []
    def hook(mu, addr, size, ud):
        esp = mu.reg_read(UC_X86_REG_ESP); r = struct.unpack("<I", mu.mem_read(esp, 4))[0]
        if addr == ret: mu.emu_stop(); return
        if addr == STUB_LL:
            name = bytes(mu.mem_read(struct.unpack("<I", mu.mem_read(esp + 4, 4))[0], 20)).split(b"\0")[0]; log.append(name)
            mu.reg_write(UC_X86_REG_EAX, 0x5000 if (have_dll and (name != b"xinput1_4.dll" or first_dll_ok)) else 0)
            mu.reg_write(UC_X86_REG_ESP, esp + 8); mu.reg_write(UC_X86_REG_EIP, r)
        elif addr == STUB_GP:
            nm = bytes(mu.mem_read(struct.unpack("<I", mu.mem_read(esp + 8, 4))[0], 20)).split(b"\0")[0]; log.append(nm)
            mu.reg_write(UC_X86_REG_EAX, STUB_XI); mu.reg_write(UC_X86_REG_ESP, esp + 12); mu.reg_write(UC_X86_REG_EIP, r)
        elif addr == STUB_XI:
            idx = struct.unpack("<I", mu.mem_read(esp + 4, 4))[0]; st = struct.unpack("<I", mu.mem_read(esp + 8, 4))[0]
            log.append(("xi", idx))
            if idx in pads: mu.mem_write(st, pads[idx]); res = 0
            else: res = 0x48f
            mu.reg_write(UC_X86_REG_EAX, res); mu.reg_write(UC_X86_REG_ESP, esp + 12); mu.reg_write(UC_X86_REG_EIP, r)
    mu.hook_add(UC_HOOK_CODE, hook, begin=0x10010000, end=0x10010100); mu.hook_add(UC_HOOK_CODE, hook, begin=ret, end=ret)
    mu.emu_start(0x40e1a0, ret)
    g = lambda a: struct.unpack("<i", mu.mem_read(a, 4))[0]
    return dict(x=g(X), y=g(Y), mask=g(M) & 0xffffffff, buf=bytes(mu.mem_read(B, 0x50)), eax=mu.reg_read(UC_X86_REG_EAX),
                regs={r: mu.reg_read(r) for r in regs}, esp=mu.reg_read(UC_X86_REG_ESP), sp0=sp, log=log, expect=regs, mu=mu)
def pad(btn=0, lt=0, rt=0, lx=0, ly=0): return struct.pack("<IHBBhhhh", 1, btn, lt, rt, lx, ly, 0, 0)
BT = lambda r, i: r["buf"][0x30 + i]
import math
def model(lx, ly, lt=False):   # lt kept for compatibility: LT no longer changes the stick
    """reference for the analog stick curve: returns (x, y) as the game sees them (y: up negative in the packet convention)"""
    r = math.hypot(lx, ly)
    if int(round(r)) < 9000: return (0, 0)
    t = min(1.0, (r - 9000) / (0.70 * 32767 - 9000)); f = (0.18 + 0.82 * t) * 127 / r
    x, y = int(round(lx * f)), -int(round(ly * f))
    return (x, y)
near = lambda a, b: all(abs(p - q) <= 1 for p, q in zip(a, b))
r = run({}, have_dll=False)
check("no dll: ingame poll returns 0", r["eax"], 0); check("no dll: x,y,mask 0", (r["x"], r["y"], r["mask"]), (0, 0, 0))
check("no dll: tried both dlls", r["log"], [b"xinput1_4.dll", b"xinput9_1_0.dll"])
r = run({}, have_dll=False, ret=0x4198a0); check("no dll: menu bind loop gets 1 (pumps messages)", r["eax"], 1)
r = run({}); check("no pad connected: ingame 0", r["eax"], 0); check("polled pads 0..3", [l[1] for l in r["log"] if isinstance(l, tuple)], [0, 1, 2, 3])
r = run({}, ret=0x4198a0); check("no pad: menu loop 1", r["eax"], 1)
r = run({1: pad(btn=0x1000 | 0x100, lt=200, lx=32767, ly=-32768)})
check("pad on slot 1 found", r["eax"], 1); check("A->idx2", BT(r, 2), 0x80); check("LB->idx6", BT(r, 6), 0x80); check("LT->idx0", BT(r, 0), 0x80)
check("others clear", [BT(r, i) for i in (1, 3, 4, 5, 7, 8, 9, 10, 11)], [0] * 9)
check("mask", r["mask"], (1 << 2) | (1 << 6) | 1); check("full stick right+down with LT held: unchanged", near((r["x"], r["y"]), model(32767, -32768)), True)
check("regs preserved", r["regs"], r["expect"]); check("esp balanced", r["esp"], r["sp0"] + 4)
check("buf rest zeroed", r["buf"][:0x30] + r["buf"][0x3c:], b"\0" * 0x30 + b"\0" * 0x14)
r = run({0: pad(btn=0x4 | 0x1 | 0x10 | 0x2000 | 0x4000 | 0x8000 | 0x20 | 0x40 | 0x80 | 0x200, rt=255, lt=255)})
check("dpad left+up with LT held: full", (r["x"], r["y"]), (-127, -127))
check("LT0 B1 X3 Y4 RT5 RB7 Back8 LS9 RS10 Start11", [BT(r, i) for i in (1, 3, 4, 5, 7, 8, 9, 10, 11)], [0x80] * 9)
r = run({0: pad(btn=0x2 | 0x8)}); check("dpad down+right", (r["x"], r["y"]), (128, 128))
r = run({0: pad(btn=0x1)}); check("dpad up, no LT: full", (r["x"], r["y"]), (0, -127))
r = run({0: pad(lx=5000, ly=-7000)}); check("deadzone", (r["x"], r["y"]), (0, 0))
for lx, ly in [(-16384, 16384), (20000, 0), (0, -30000), (10000, 3000), (22937, 0), (32767, 0), (-9500, 0), (12000, 12000)]:
    r = run({0: pad(lx=lx, ly=ly)}); check("analog curve %d,%d" % (lx, ly), near((r["x"], r["y"]), model(lx, ly)), True)
r = run({0: pad(lx=22937, ly=0)}); check("70% deflection = full speed (127)", r["x"], 127)
r = run({0: pad(lx=9100, ly=0)}); check("just past deadzone: slow (~23)", 20 <= r["x"] <= 26, True)
r = run({0: pad(lx=-32768, ly=0, lt=255)}); check("LT held: stick unchanged (full push = -127)", r["x"], -127)
r = run({0: pad()}, first_dll_ok=False)
check("fallback dll loaded", [l for l in r["log"] if isinstance(l, bytes)], [b"xinput1_4.dll", b"xinput9_1_0.dll", b"XInputGetState"])
# cached pointer: second call must not reload
mu = r["mu"]; check("slot cached", struct.unpack("<I", mu.mem_read(0x63be60, 4))[0], STUB_XI)

# ---- end to end through FUN_0040def0 (packet bytes), with the slot bindings the user set: aim(a0)=LT(10), hero2(a8)=Back(9), book(ab)=Start(11)
def packet(pad_state, slots):
    mu = Uc(UC_ARCH_X86, UC_MODE_32); mu.mem_map(0x400000, 0x300000)
    for sct in pe.sections: mu.mem_write(base + sct.VirtualAddress, raw[sct.PointerToRawData:sct.PointerToRawData + sct.SizeOfRawData])
    mu.mem_map(0x10000000, 0x100000); mu.mem_map(0x7ff00000, 0x100000); mu.mem_map(0x600000, 0x50000, 3) if False else None
    mu.mem_write(0x47e0c8, struct.pack("<I", STUB_LL)); mu.mem_write(0x47e0cc, struct.pack("<I", STUB_GP))
    P1, P2 = 0x10003000, 0x10003100
    mu.mem_write(0x4cf5a4, struct.pack("<I", P1)); mu.mem_write(0x4cf5ac, struct.pack("<I", P2))
    mu.mem_write(0x6384a0, bytes(slots))
    sp = 0x7ff80000 - 4; mu.mem_write(sp, struct.pack("<I", 0x10020000)); mu.reg_write(UC_X86_REG_ESP, sp)
    def hook(mu, addr, size, ud):
        esp = mu.reg_read(UC_X86_REG_ESP); r = struct.unpack("<I", mu.mem_read(esp, 4))[0]
        if addr == 0x10020000: mu.emu_stop(); return
        if addr == STUB_LL: mu.reg_write(UC_X86_REG_EAX, 0x5000); mu.reg_write(UC_X86_REG_ESP, esp + 8); mu.reg_write(UC_X86_REG_EIP, r)
        elif addr == STUB_GP: mu.reg_write(UC_X86_REG_EAX, STUB_XI); mu.reg_write(UC_X86_REG_ESP, esp + 12); mu.reg_write(UC_X86_REG_EIP, r)
        elif addr == STUB_XI:
            idx = struct.unpack("<I", mu.mem_read(esp + 4, 4))[0]; st = struct.unpack("<I", mu.mem_read(esp + 8, 4))[0]
            if idx == 0: mu.mem_write(st, pad_state); res = 0
            else: res = 0x48f
            mu.reg_write(UC_X86_REG_EAX, res); mu.reg_write(UC_X86_REG_ESP, esp + 12); mu.reg_write(UC_X86_REG_EIP, r)
    mu.hook_add(UC_HOOK_CODE, hook, begin=0x10010000, end=0x10010100); mu.hook_add(UC_HOOK_CODE, hook, begin=0x10020000, end=0x10020000)
    mu.emu_start(0x40def0, 0x10020000)
    return bytes(mu.mem_read(P1, 8))
SL = list(range(12))                                    # default (identity) slots: a0 aim, a8 hero2, ab book
pk = packet(pad(), SL); check("idle packet = all released", pk[2:4], b"\xff\xff")
pk = packet(pad(btn=0x20), SL); check("Back -> hero2: byte2 bit 1 pressed", (pk[2] ^ 0xff, pk[3] ^ 0xff), (0x01, 0x00))
pk = packet(pad(btn=0x10), SL); check("Start -> book: byte2 bit 8 pressed", (pk[2] ^ 0xff, pk[3] ^ 0xff), (0x08, 0x00))
pk = packet(pad(lt=255), SL); check("LT -> aim: byte3 bit 8 (not hero2)", (pk[2] ^ 0xff, pk[3] ^ 0xff), (0x00, 0x08))
pk = packet(pad(btn=0x1000), SL); check("A -> jump byte3 0x40", (pk[2] ^ 0xff, pk[3] ^ 0xff), (0x00, 0x40))
pk = packet(pad(btn=0x80), SL); check("RS click does nothing by default", (pk[2] ^ 0xff, pk[3] ^ 0xff), (0x00, 0x00))
BITS = lambda pk: (pk[6], pk[7], pk[2] ^ 0xff)
def pk_expect(lx, ly):
    x, y = model(lx, ly); h = x != 0 and 5 * abs(x) >= 2 * abs(y); v = y != 0 and 5 * abs(y) >= 2 * abs(x)
    b2 = ((0x80 if x < 0 else 0x20) if h else 0) | ((0x10 if y < 0 else 0x40) if v else 0)
    return (min(255, x + 0x80), min(255, y + 0x80), b2)
for lx, ly in [(16384, 0), (-16384, 0), (0, 16384), (0, -16384), (28377, -16384), (31650, -8500), (3000, -30000), (-20000, 20000), (9100, 0), (8000, 0), (0, 0), (32767, 4000), (-32767, -5000), (4000, 32767), (-3000, -32767), (30000, 12000), (20000, 20000)]:
    pk = packet(pad(lx=lx, ly=ly), SL); g = BITS(pk); w = pk_expect(lx, ly)
    check("packet %d,%d bytes/bits" % (lx, ly), (abs(g[0] - w[0]) <= 1 and abs(g[1] - w[1]) <= 1, g[2]), (True, w[2]))
pk = packet(pad(btn=0x8), SL); check("dpad right: digital 0x20", pk[2] ^ 0xff, 0x20)
pk = packet(pad(btn=0x4 | 0x1), SL); check("dpad left+up: digital 0x90", pk[2] ^ 0xff, 0x90)
print("ALL PASS" if ok else "FAILURES"); sys.exit(0 if ok else 1)
