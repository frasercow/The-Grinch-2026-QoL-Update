import sys, struct, pefile
from unicorn import *
from unicorn.x86_const import *
EXE = sys.argv[1]
pe = pefile.PE(EXE); data = bytes(pe.__data__); base = pe.OPTIONAL_HEADER.ImageBase
T, G = 0x63bf00, 0x63bf04
mu = Uc(UC_ARCH_X86, UC_MODE_32); mu.mem_map(base, 0x240000, UC_PROT_ALL)
for s in pe.sections: mu.mem_write(base+s.VirtualAddress, data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData])
STACK = 0x10000000; mu.mem_map(STACK-0x10000, 0x20000, UC_PROT_ALL); ESP0 = STACK-0x100
ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ")+m); ok &= bool(c)
def run(start, stops, esp=ESP0, regs=None, maxn=300):
    mu.reg_write(UC_X86_REG_ESP, esp)
    for r,v in (regs or {}).items(): mu.reg_write(r, v)
    eip, vis = start, []
    for _ in range(maxn):
        mu.emu_start(eip, 0, count=1); eip = mu.reg_read(UC_X86_REG_EIP); vis.append(eip)
        if eip in stops: return eip, vis
    raise RuntimeError("no stop")
def ret_from_callee(val=None):
    esp = mu.reg_read(UC_X86_REG_ESP); ra = struct.unpack('<I', mu.mem_read(esp,4))[0]
    mu.reg_write(UC_X86_REG_ESP, esp+4)
    if val is not None: mu.reg_write(UC_X86_REG_EAX, val)
    return ra
def setv(t=None, g=None):
    if t is not None: mu.mem_write(T, bytes([t]))
    if g is not None: mu.mem_write(G, bytes([g]))

print("--- cave 1, G=0 (load loops, state-6 first frame, everything but gameplay loop): must behave exactly as original ---")
setv(t=0, g=0)
for n in range(1, 5):
    eip, _ = run(0x4011c1, {0x45baa0, 0x4012a4})
    check(eip == 0x45baa0, f"call {n}: always runs the update block (calls 0x45baa0)")
    ra = ret_from_callee(); eip2,_ = run(ra, {0x4011c6}, mu.reg_read(UC_X86_REG_ESP))
    check(eip2 == 0x4011c6 and mu.reg_read(UC_X86_REG_ESP) == ESP0, f"call {n}: continues at 0x4011c6, stack balanced")
check(mu.mem_read(T,1)[0] == 0, "toggle byte untouched while G=0")

print("--- cave 1, G=1 (gameplay loop): alternates ---")
setv(t=0, g=1)
for n in range(1, 7):
    mu.reg_write(UC_X86_REG_EBX, 0xdeadbeef)
    eip, _ = run(0x4011c1, {0x45baa0, 0x4012a4})
    if n % 2 == 1:
        check(eip == 0x45baa0, f"frame {n}: logic frame")
        ra = ret_from_callee(); eip2,_ = run(ra, {0x4011c6}, mu.reg_read(UC_X86_REG_ESP)); check(eip2 == 0x4011c6 and mu.reg_read(UC_X86_REG_ESP) == ESP0, f"frame {n}: resumes, stack balanced")
    else:
        check(eip == 0x4012a4 and mu.reg_read(UC_X86_REG_EBX) == 0 and mu.reg_read(UC_X86_REG_ESP) == ESP0, f"frame {n}: draw-only frame, ebx=0, stack unchanged")

print("--- cave 2 (call of FUN_00401490 at tail) ---")
for (t,g,label,expect_call) in ((0,0,"G=0 (non-gameplay)",True),(1,0,"G=0, T=1",True),(0,1,"G=1 draw-only frame",False),(1,1,"G=1 logic frame",True)):
    setv(t=t, g=g)
    eip, vis = run(0x401352, {0x401490, 0x401357}, regs={UC_X86_REG_ECX: 0xcafe, UC_X86_REG_EAX: 0x1234})
    if expect_call:
        check(eip == 0x401490, f"{label}: calls 0x401490")
        if g == 1: check(mu.mem_read(G,1)[0] == 0, f"{label}: G cleared before the call (nested load loops behave as original)")
        ra = ret_from_callee(7); eip2,_ = run(ra, {0x401357}, mu.reg_read(UC_X86_REG_ESP))
        check(eip2 == 0x401357 and mu.reg_read(UC_X86_REG_EAX) == 7 and mu.reg_read(UC_X86_REG_ESP) == ESP0 and mu.reg_read(UC_X86_REG_ECX) == 0xcafe, f"{label}: result/ecx preserved, stack balanced")
    else:
        check(eip == 0x401357 and mu.reg_read(UC_X86_REG_EAX) == 1 and mu.reg_read(UC_X86_REG_ESP) == ESP0, f"{label}: skips handler, eax=1")

print("--- nested load loop inside a gameplay logic frame ---")
setv(t=1, g=1)
run(0x401352, {0x401490})                      # outer tail enters handler; G is cleared
for k in range(4):                              # nested warm-up game_tick calls happen here (G=0)
    eip,_ = run(0x4011c1, {0x45baa0, 0x4012a4}, esp=STACK-0x400)
    check(eip == 0x45baa0, f"nested call {k+1}: runs the update (not gated)")
check(mu.mem_read(T,1)[0] == 1, "toggle byte unchanged by nested calls")

print("--- wrapper at the state-1 call site (0x4143ef -> 0x47d2e0) ---")
setv(t=0, g=0)
eip, _ = run(0x4143ef, {0x4011c0}, regs={UC_X86_REG_EAX: 0})
check(eip == 0x4011c0 and mu.mem_read(G,1)[0] == 1, "G=1 when game_tick is entered")
ra = ret_from_callee(0x55)                       # game_tick returns 0x55
eip2,_ = run(ra, {0x4143f4}, mu.reg_read(UC_X86_REG_ESP))
check(eip2 == 0x4143f4 and mu.reg_read(UC_X86_REG_EAX) == 0x55 and mu.reg_read(UC_X86_REG_ESP) == ESP0, "returns to 0x4143f4 with game_tick's result in eax, stack balanced")
check(mu.mem_read(G,1)[0] == 0, "G cleared after game_tick returns")
print("ALL PASS" if ok else "SOME FAILED"); sys.exit(0 if ok else 1)
