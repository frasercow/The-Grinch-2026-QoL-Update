"""Unicorn test for the diag logger. Usage: emu_diag_log_test.py <diag.exe>"""
import sys, struct, pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import *
exe = sys.argv[1]; pe = pefile.PE(exe); base = pe.OPTIONAL_HEADER.ImageBase; raw = open(exe, "rb").read()
ok = True
def check(n, g, w):
    global ok; good = g == w; ok &= good; print(("PASS " if good else "FAIL ") + n, "" if good else (g, w))
def run(arg_ptr, count=0, handle=0x1234):
    mu = Uc(UC_ARCH_X86, UC_MODE_32); mu.mem_map(0x400000, 0x300000)
    for s in pe.sections: mu.mem_write(base + s.VirtualAddress, raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])
    mu.mem_map(0x10000000, 0x100000); mu.mem_map(0x7ff00000, 0x100000)
    for iat, stub in ((0x47e100, 0x10010000), (0x47e198, 0x10010010), (0x47e17c, 0x10010020)): mu.mem_write(iat, struct.pack("<I", stub))
    mu.mem_write(0x63be68, struct.pack("<I", count))
    sp = 0x7ff80000 - 8; mu.mem_write(sp, struct.pack("<II", 0x10020000, arg_ptr)); mu.reg_write(UC_X86_REG_ESP, sp)
    for r, v in ((UC_X86_REG_EBX, 1), (UC_X86_REG_ESI, 2), (UC_X86_REG_EDI, 3), (UC_X86_REG_EBP, 4), (UC_X86_REG_ECX, 5), (UC_X86_REG_EDX, 6)): mu.reg_write(r, v)
    out = {"calls": [], "data": b""}
    def hook(mu, addr, size, ud):
        esp = mu.reg_read(UC_X86_REG_ESP); r = struct.unpack("<I", mu.mem_read(esp, 4))[0]; a = struct.unpack("<6I", mu.mem_read(esp + 4, 24))
        if addr == 0x10020000: mu.emu_stop(); return
        if addr == 0x10010000:
            out["calls"].append(("create", bytes(mu.mem_read(a[0], 20)).split(b"\0")[0], a[1], a[2])); mu.reg_write(UC_X86_REG_EAX, handle); n = 28
        elif addr == 0x10010010:
            out["calls"].append(("write", a[0])); out["data"] += bytes(mu.mem_read(a[1], a[2])); n = 20; mu.reg_write(UC_X86_REG_EAX, 1)
        else: out["calls"].append(("close", a[0])); mu.reg_write(UC_X86_REG_EAX, 1); n = 4
        mu.reg_write(UC_X86_REG_ESP, esp + 4 + n); mu.reg_write(UC_X86_REG_EIP, r)
    mu.hook_add(UC_HOOK_CODE, hook, begin=0x10010000, end=0x10010100); mu.hook_add(UC_HOOK_CODE, hook, begin=0x10020000, end=0x10020000)
    mu.emu_start(0x42eb20, 0x10020000)
    out["regs"] = [mu.reg_read(r) for r in (UC_X86_REG_EBX, UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP, UC_X86_REG_ECX, UC_X86_REG_EDX)]
    out["esp"] = mu.reg_read(UC_X86_REG_ESP) - (sp + 4); out["cnt"] = struct.unpack("<I", mu.mem_read(0x63be68, 4))[0]
    return out
msg = 0x482140                                        # "Initialysing System"
o = run(msg)
s = bytes(pe.get_memory_mapped_image()[msg - base:msg - base + 40]).split(b"\0")[0]
check("string appended + CRLF", o["data"], s + b"\r\n"); check("file name / append access", o["calls"][0][:3], ("create", b"grinch_log.txt", 4))
check("handle closed", o["calls"][-1], ("close", 0x1234)); check("regs preserved", o["regs"], [1, 2, 3, 4, 5, 6]); check("esp balanced", o["esp"], 0)
check("counter bumped", o["cnt"], 1)
for name, p in (("non-image pointer ignored", 0x10000000), ("tiny value ignored", 5)):
    o = run(p); check(name + ": nothing written", (o["calls"], o["esp"], o["regs"]), ([], 0, [1, 2, 3, 4, 5, 6]))
o = run(msg, count=4000); check("cap reached: nothing written", o["calls"], [])
o = run(msg, handle=0xffffffff); check("create failure: no write, stack ok", ([c[0] for c in o["calls"]], o["esp"]), (["create"], 0))
print("ALL PASS" if ok else "FAILURES"); sys.exit(0 if ok else 1)
