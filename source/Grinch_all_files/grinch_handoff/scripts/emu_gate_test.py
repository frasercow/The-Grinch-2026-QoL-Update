import sys, struct, pefile
from unicorn import *
from unicorn.x86_const import *
EXE = sys.argv[1]
pe = pefile.PE(EXE); data = bytes(pe.__data__); base = pe.OPTIONAL_HEADER.ImageBase
T = 0x63bf00
mu = Uc(UC_ARCH_X86, UC_MODE_32)
mu.mem_map(base, 0x240000, UC_PROT_ALL)
for s in pe.sections:
    raw = data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
    mu.mem_write(base+s.VirtualAddress, raw)
STACK = 0x10000000; mu.mem_map(STACK-0x10000, 0x20000, UC_PROT_ALL)

def run(start, stop_set, esp0, regs=None, maxn=200):
    """run until eip hits an address in stop_set; return (eip, visited)"""
    mu.reg_write(UC_X86_REG_ESP, esp0)
    for r,v in (regs or {}).items(): mu.reg_write(r, v)
    visited=[]
    eip = start
    for _ in range(maxn):
        mu.emu_start(eip, 0, count=1)
        eip = mu.reg_read(UC_X86_REG_EIP); visited.append(eip)
        if eip in stop_set: return eip, visited
    raise RuntimeError("did not reach a stop address: %s" % [hex(v) for v in visited[-5:]])

ok = True
def check(cond, msg):
    global ok; print(("PASS " if cond else "FAIL ")+msg); ok &= bool(cond)

ESP0 = STACK - 0x100
def pop_ret():  # emulate 'ret' of the callee we stopped at
    esp = mu.reg_read(UC_X86_REG_ESP); ra = struct.unpack('<I', mu.mem_read(esp,4))[0]
    mu.reg_write(UC_X86_REG_ESP, esp+4); return ra

print("--- cave 1: update gate (entered after 'push ebx' at 0x4011c0) ---")
mu.mem_write(T, b"\x00")
for frame in range(1, 7):
    expect_logic = (frame % 2 == 1)
    mu.reg_write(UC_X86_REG_EBX, 0xdeadbeef)
    eip, vis = run(0x4011c1, {0x45baa0, 0x4012a4}, ESP0)
    t = mu.mem_read(T,1)[0]
    if expect_logic:
        check(eip == 0x45baa0, f"frame {frame}: logic frame calls 0x45baa0 (original first call)")
        ra = pop_ret()
        check(mu.reg_read(UC_X86_REG_ESP) == ESP0, f"frame {frame}: stack balanced after callee returns")
        eip2, _ = run(ra, {0x4011c6}, mu.reg_read(UC_X86_REG_ESP))
        check(eip2 == 0x4011c6 and mu.reg_read(UC_X86_REG_ESP) == ESP0, f"frame {frame}: resumes original code at 0x4011c6, stack unchanged")
        check(t == 1, f"frame {frame}: toggle byte = 1")
    else:
        check(eip == 0x4012a4, f"frame {frame}: draw-only frame skips update, lands at 0x4012a4")
        check(mu.reg_read(UC_X86_REG_EBX) == 0, f"frame {frame}: ebx == 0 as the code at 0x4012a4 expects")
        check(mu.reg_read(UC_X86_REG_ESP) == ESP0, f"frame {frame}: stack unchanged")
        check(t == 0, f"frame {frame}: toggle byte = 0")

print("--- cave 2: menu/pause handler gate (entered at the call site 0x401352) ---")
for tval, label in ((1, "logic frame"), (0, "draw-only frame")):
    mu.mem_write(T, bytes([tval]))
    mu.reg_write(UC_X86_REG_EAX, 0x1234)
    eip, vis = run(0x401352, {0x401490, 0x401357}, ESP0, {UC_X86_REG_ECX: 0xcafe})
    if tval == 1:
        check(eip == 0x401490, f"{label}: calls 0x401490 as before")
        ra = pop_ret(); mu.reg_write(UC_X86_REG_EAX, 7)
        eip2, _ = run(ra, {0x401357}, mu.reg_read(UC_X86_REG_ESP))
        check(eip2 == 0x401357 and mu.reg_read(UC_X86_REG_EAX) == 7 and mu.reg_read(UC_X86_REG_ESP) == ESP0, f"{label}: result passes through to 0x401357, stack balanced")
        check(mu.reg_read(UC_X86_REG_ECX) == 0xcafe, f"{label}: ecx (fastcall arg) preserved")
    else:
        check(eip == 0x401357 and 0x401490 not in vis, f"{label}: skips 0x401490")
        check(mu.reg_read(UC_X86_REG_EAX) == 1, f"{label}: eax = 1 ('continue running')")
        check(mu.reg_read(UC_X86_REG_ESP) == ESP0, f"{label}: stack balanced")
print("ALL PASS" if ok else "SOME FAILED")
sys.exit(0 if ok else 1)
