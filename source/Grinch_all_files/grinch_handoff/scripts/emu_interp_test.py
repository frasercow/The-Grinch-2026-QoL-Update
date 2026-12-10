import sys, struct, pefile
from unicorn import *
from unicorn.x86_const import *
exe = sys.argv[1]
pe = pefile.PE(exe); data = bytes(pe.__data__); base = pe.OPTIONAL_HEADER.ImageBase
SAVE, APPLY, RESTORE, STAMP = [int(x,16) for x in sys.argv[2:6]]
mu = Uc(UC_ARCH_X86, UC_MODE_32); mu.mem_map(base, 0x240000, UC_PROT_ALL)
for s in pe.sections: mu.mem_write(base+s.VirtualAddress, data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData])
mu.mem_map(0x10000000-0x10000, 0x20000, UC_PROT_ALL)   # stack
mu.mem_map(0x20000000, 0x1000, UC_PROT_ALL)            # stubs
mu.mem_map(0x30000000, 0x20000, UC_PROT_ALL)           # VirtualAlloc result + entities
mu.mem_write(0x20000000, b"\xb8\x00\x00\x00\x30\xc2\x10\x00")   # VirtualAlloc stub: eax=0x30000000 ; ret 16
mu.mem_write(0x20000010, b"\xb8\x78\x56\x34\x12\xc3")            # GetTickCount stub
mu.mem_write(0x47e140, struct.pack('<I', 0x20000000)); mu.mem_write(0x47e158, struct.pack('<I', 0x20000010))
CAMSTUB = 0x20000100
calls = []
for a in (0x405c40,0x402ce0,0x402ca0,0x402db0): mu.mem_write(a, b"\xc3")
mu.hook_add(UC_HOOK_CODE, lambda uc,addr,sz,u: calls.append((addr, struct.unpack('<I', uc.mem_read(uc.reg_read(UC_X86_REG_ESP)+4,4))[0])), begin=0x402ca0, end=0x405c41)
def W(a, fmt, *v): mu.mem_write(a, struct.pack(fmt, *v))
def R(a, fmt): return struct.unpack(fmt, mu.mem_read(a, struct.calcsize(fmt)))
E1, E2 = 0x30010000, 0x30010400
LIST = 0x30011000; CAM = 0x30012000
W(LIST, '<III', E1, 0xffffffff, E2); W(LIST+12, '<I', 0)
W(0x4d14a4, '<I', LIST); mu.mem_write(0x4d14f4, b"\x01"); W(0x4d3e40, '<I', CAM)
def setE(e, pos, mat): W(e+0xfc, '<hhh', *pos); W(e+0xb8, '<iii', *mat)
setE(E1, (100,200,300), (1000,2000,3000)); setE(E2, (0,0,0), (0,0,0))
W(CAM, '<7i', 5000,6000,7000, 8000,9000,10000, 0x100); W(CAM+28, '<I', 0)
def call(addr):
    SENT = 0x10001000; sp = 0x10000000-0x100
    mu.reg_write(UC_X86_REG_ESP, sp); W(sp, '<I', SENT)
    mu.reg_write(UC_X86_REG_EBX, 0x11); mu.reg_write(UC_X86_REG_ESI, 0x22)
    eip = addr
    for _ in range(100000):
        mu.emu_start(eip, 0, count=1); eip = mu.reg_read(UC_X86_REG_EIP)
        if eip == SENT: break
    else: raise RuntimeError("no return")
    assert mu.reg_read(UC_X86_REG_EBX)==0x11 and mu.reg_read(UC_X86_REG_ESI)==0x22, "callee-saved regs clobbered"
    assert mu.reg_read(UC_X86_REG_ESP)==sp+4, "stack unbalanced"
ok=True
def check(c,m):
    global ok; print(("PASS " if c else "FAIL ")+m); ok&=bool(c)
# tick 1: first save (no previous camera) -> no cam blend
call(SAVE); call(APPLY)
check(R(CAM,'<7i')==(5000,6000,7000,8000,9000,10000,0x100), "first tick: camera untouched (no previous state)")
call(RESTORE)
# tick 2: entities move, camera moves
W(CAM, '<7i', 5100,6000,7000, 8100,9000,10000, 0x110)   # camera for this tick is computed before the update
call(SAVE)
setE(E1, (140,200,260), (1040,2000,2960))                 # entities move during the update
sv = R(E1+0xfc,'<hhh'); sm = R(E1+0xb8,'<iii')
call(APPLY)
check(R(E1+0xfc,'<hhh')==(120,200,280), f"entity pos blended to midpoint: {R(E1+0xfc,'<hhh')}")
check(R(E1+0xb8,'<iii')==(1020,2000,2980), f"entity matrix translation blended: {R(E1+0xb8,'<iii')}")
check(R(E2+0xfc,'<hhh')==(0,0,0), "unmoved entity unchanged")
check(R(CAM,'<7i')==(5050,6000,7000,8050,9000,10000,0x108), f"camera blended: {R(CAM,'<7i')}")
n = len([c for c in calls if c[0]==0x405c40]); check(n==1, "camera matrix rebuild called during apply")
call(RESTORE)
check(R(E1+0xfc,'<hhh')==sv and R(E1+0xb8,'<iii')==sm, "restore: entity exactly back to current-tick values")
check(R(CAM,'<7i')==(5100,6000,7000,8100,9000,10000,0x110), "restore: camera exactly back")
check(len([c for c in calls if c[0]==0x405c40])==2, "camera matrices rebuilt again after restore")
# teleport guard
call(SAVE); setE(E1, (140+0x2000,200,260), (0,0,0)); call(APPLY)
check(R(E1+0xfc,'<hhh')==(140+0x2000,200,260), "teleport (huge jump): not blended")
call(RESTORE)
# camera attached to node -> untouched, no blend
W(CAM+28,'<I',0x1234); W(CAM,'<7i', 1,2,3,4,5,6,7); call(SAVE); call(APPLY); check(R(CAM,'<7i')==(1,2,3,4,5,6,7), "node-attached camera not blended"); call(RESTORE)
# 2 players -> nothing
mu.mem_write(0x4d14f4, b"\x02"); setE(E1,(1,1,1),(1,1,1)); call(SAVE); setE(E1,(9,9,9),(9,9,9)); call(APPLY); check(R(E1+0xfc,'<hhh')==(9,9,9), "2-player: no blending"); call(RESTORE)
# stamp
mu.mem_write(0x63bf14, b"\0\0\0\0")
call(STAMP); r1 = mu.reg_read(UC_X86_REG_EAX); call(STAMP); r2 = mu.reg_read(UC_X86_REG_EAX)
check(r1==0x12345679 and r2==0x1234567a, f"stamp: unique incrementing values {r1:#x} {r2:#x}")
print("ALL PASS" if ok else "SOME FAILED"); sys.exit(0 if ok else 1)
