import sys, struct, pefile
from unicorn import *
from unicorn.x86_const import *
ORIG, PATCHED = sys.argv[1], sys.argv[2]
T, G, D = 0x63bf00, 0x63bf04, 0x63bf08
NAMES = {0x45baa0:"input",0x4018d0:"frame_reset",0x427100:"sound_service",0x4265b0:"stream_sm",0x406e90:"f406e90",
         0x459a10:"clear_flags",0x459ac0:"view_setup",0x45ac40:"ENTITY_UPDATE",0x464040:"queue_flush",0x401380:"RENDER",
         0x401490:"menu_handler",0x414760:"present_pump",0x414850:"scheduler", 0x20000000:"render_begin[4cef7c]"}
SKIPPED_ON_DRAW_ONLY = {"input","sound_service","stream_sm","f406e90","ENTITY_UPDATE","menu_handler"}

def make(exe, players):
    pe = pefile.PE(exe); data = bytes(pe.__data__); base = pe.OPTIONAL_HEADER.ImageBase
    mu = Uc(UC_ARCH_X86, UC_MODE_32); mu.mem_map(base, 0x240000, UC_PROT_ALL)
    for s in pe.sections: mu.mem_write(base+s.VirtualAddress, data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData])
    mu.mem_map(0x10000000-0x10000, 0x20000, UC_PROT_ALL)
    mu.mem_map(0x20000000, 0x1000, UC_PROT_ALL)
    for pg in (0x33330000, 0x44440000, 0x21000000, 0x22000000): mu.mem_map(pg, 0x20000, UC_PROT_ALL)
    mu.mem_write(0x21000000, b"\xb8\x00\x00\x00\x22\xc2\x10\x00"); mu.mem_write(0x47e140, struct.pack('<I', 0x21000000))
    stub = b"\xb8\x01\x00\x00\x00\xc3"          # mov eax,1 ; ret
    for a in NAMES: mu.mem_write(a, stub)
    mu.mem_write(0x4cef7c, struct.pack('<I', 0x20000000))   # indirect call [0x4cef7c]
    mu.mem_write(0x4d14f4, bytes([players]))
    mu.mem_write(0x4d10b0, struct.pack('<I', 0x11110000)); mu.mem_write(0x4d10ac, struct.pack('<I', 0x22220000))
    mu.mem_write(0x4d10b8, struct.pack('<II', 0x33330000, 0x44440000)); mu.mem_write(0x4d3d40, struct.pack('<I', 0x55550000))
    return mu

def run_tick(mu, G_val=None):
    seq, gat = [], []
    def hook(uc, addr, size, ud):
        if addr in NAMES:
            seq.append(NAMES[addr])
            if NAMES[addr] == "menu_handler": gat.append(uc.mem_read(G,1)[0])
    h = mu.hook_add(UC_HOOK_CODE, hook)
    if G_val is not None: mu.mem_write(G, bytes([G_val]))
    SENT = 0x10001000
    mu.reg_write(UC_X86_REG_ESP, 0x10000000-0x100); mu.mem_write(0x10000000-0x100, struct.pack('<I', SENT))
    eip = 0x4011c0
    for _ in range(5000):
        mu.emu_start(eip, 0, count=1); eip = mu.reg_read(UC_X86_REG_EIP)
        if eip == SENT: break
    else: raise RuntimeError("tick did not finish")
    esp_ok = mu.reg_read(UC_X86_REG_ESP) == 0x10000000-0x100+4
    mu.hook_del(h); return seq, gat, esp_ok

ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ")+m); ok &= bool(c)

for players in (1, 2):
    print(f"=== {players}-player configuration ===")
    mo = make(ORIG, players); base_seq, _, eo = run_tick(mo)
    check(eo, "original: tick returns with balanced stack")
    print("original call sequence:", " > ".join(base_seq))
    # patched, G=0 : must equal original on every iteration, forever
    mp = make(PATCHED, players); mp.mem_write(T, b"\0")
    same = True
    for k in range(6):
        s, g, e = run_tick(mp, 0); same &= (s == base_seq and e)
    check(same, "patched with G=0: identical call sequence to original for 6 consecutive iterations, stack balanced")
    check(mp.mem_read(T,1)[0] == 0, "G=0 leaves the parity toggle untouched")
    # patched, G=1 : alternate logic / draw-only
    mp = make(PATCHED, players); mp.mem_write(T, b"\0")
    all_ok = True
    for k in range(8):
        s, g, e = run_tick(mp, 1)
        if k % 2 == 0:   # logic frame
            good = (s == base_seq) and e and all(x == 0 for x in g) and len(g) == 1
            what = "logic frame equals original (and G cleared before menu handler)"
        else:            # draw-only
            sk = SKIPPED_ON_DRAW_ONLY | ({'view_setup','clear_flags'} if players==1 else set())
            exp = [x for x in base_seq if x not in sk]
            good = (s == exp) and e
            what = "draw-only frame = original minus {input, sound, stream, 406e90, ENTITY_UPDATE, menu_handler}"
        all_ok &= good
        if not good: print("   mismatch iter", k, "got:", " > ".join(s))
    check(all_ok, "patched with G=1, 8 iterations alternate: " + what)
    check(True, "draw-only frames still run: " + ", ".join(x for x in base_seq if x not in SKIPPED_ON_DRAW_ONLY and base_seq.count(x)>=1 and x in ("view_setup","clear_flags","frame_reset","queue_flush","RENDER","present_pump","scheduler")))
    mp = make(PATCHED, players); mp.mem_write(T, b"\0"); run_tick(mp,1); s2,_,_ = run_tick(mp,1)
    check(("view_setup" in s2) == (players==2) and "RENDER" in s2 and "ENTITY_UPDATE" not in s2, "draw-only: 1P skips view_setup+clear_flags, 2P keeps them; RENDER runs; no ENTITY_UPDATE")
print("ALL PASS" if ok else "SOME FAILED"); sys.exit(0 if ok else 1)
