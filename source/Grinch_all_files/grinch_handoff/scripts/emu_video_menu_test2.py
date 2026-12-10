"""Unicorn tests: placement/backdrop cave and the full settings click handler. Usage: emu_video_menu_test2.py <patched.exe>"""
import sys, struct, pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import *
exe = sys.argv[1]; pe = pefile.PE(exe); base = pe.OPTIONAL_HEADER.ImageBase; raw = open(exe, "rb").read()
def fresh():
    mu = Uc(UC_ARCH_X86, UC_MODE_32); mu.mem_map(0x400000, 0x300000)
    for s in pe.sections: mu.mem_write(base + s.VirtualAddress, raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData])
    mu.mem_map(0x10000000, 0x100000); mu.mem_map(0x7ff00000, 0x100000); mu.reg_write(UC_X86_REG_ESP, 0x7ff80000); return mu
def w32(mu, a, v): mu.mem_write(a, struct.pack("<I", v & 0xffffffff))
def w16(mu, a, v): mu.mem_write(a, struct.pack("<H", v & 0xffff))
def r32(mu, a): return struct.unpack("<I", mu.mem_read(a, 4))[0]
def r16(mu, a): return struct.unpack("<H", mu.mem_read(a, 2))[0]
ok = True
def check(n, g, w):
    global ok; good = g == w; ok &= good; print(("PASS " if good else "FAIL ") + n, "" if good else (g, w))

# ---- placement cave
IAT = {0x47e290: ("SetWindowPos", 7), 0x47e294: ("CreateWindowExA", 12), 0x47e218: ("ShowWindow", 2),
       0x47e0b4: ("GetModuleHandleA", 1), 0x47e0c8: ("LoadLibraryA", 1), 0x47e0cc: ("GetProcAddress", 2),
       0x47e298: ("RegisterClassA", 1)}
WNDPROC = 0x10091000
RET_VAL = {"CreateWindowExA": 0xBD0001, "GetModuleHandleA": 0x400000, "LoadLibraryA": 0x77000000,
           "GetProcAddress": 0x100900f0, "RegisterClassA": 0xC1A5, "GetStockObject": 0xB1AC}
def place(w, h, dw, dh, bd=0):
    mu = fresh(); calls = []; wc = []
    stubs = {}
    for i, (iat, (name, n)) in enumerate(IAT.items()):
        a = 0x10090000 + i * 0x10; stubs[a] = (name, n); w32(mu, iat, a)
    stubs[0x100900f0] = ("GetStockObject", 1); w32(mu, 0x47e280, WNDPROC)
    strs = {}
    w16(mu, 0x6383a4, w); w16(mu, 0x6383a6, h); w32(mu, 0x637e0c, dw); w32(mu, 0x637e08, dh); w32(mu, 0x63be3c, bd)
    esp = 0x7ff80000; HW = 0x1234abcd
    w32(mu, esp + 0x10, HW)                       # hwnd slot as in the real function
    w32(mu, esp, 0x10080000); mu.mem_write(0x10080000, b"\xf4")   # return address after the call
    def hook(uc, addr, size, ud):
        if addr in stubs:
            name, n = stubs[addr]; sp = uc.reg_read(UC_X86_REG_ESP)
            args = [r32(uc, sp + 4 + 4 * i) for i in range(n)]; calls.append((name, args))
            if name == "RegisterClassA": wc.append([r32(uc, args[0] + 4 * i) for i in range(10)])
            for a_ in args:
                if 0x47d000 <= a_ < 0x47e000 and name in ("LoadLibraryA", "GetProcAddress", "CreateWindowExA", "RegisterClassA"): pass
            uc.reg_write(UC_X86_REG_EAX, RET_VAL.get(name, 1))
            ret = r32(uc, sp); uc.reg_write(UC_X86_REG_ESP, sp + 4 + 4 * n); uc.reg_write(UC_X86_REG_EIP, ret)
        elif addr == 0x407a10: uc.emu_stop()
    mu.hook_add(UC_HOOK_CODE, hook)
    esp2 = esp - 4; w32(mu, esp2, 0x42b6c0)
    # emulate "call cave" : push return, so [esp+4+0x10] = hwnd
    w32(mu, esp2 + 4 + 0x10, HW); mu.reg_write(UC_X86_REG_ESP, esp2)
    mu.emu_start(0x47d800, 0x407a10)
    place.wc = wc
    return calls, HW, r32(mu, 0x63be3c)
calls, HW, bd = place(1440, 1080, 1920, 1080)
check("place 4:3: first SetWindowPos centers", calls[0], ("SetWindowPos", [0x1234abcd, 0, 240, 0, 0, 0, 0x15]))
def cstr(a): 
    m = fresh(); b = bytes(m.mem_read(a, 24)); return b.split(b"\0")[0]
names = [c[0] for c in calls]
check("place 4:3: call sequence", names, ["SetWindowPos", "GetModuleHandleA", "LoadLibraryA", "GetProcAddress", "GetStockObject",
                                           "RegisterClassA", "CreateWindowExA", "SetWindowPos"])
check("gdi32 string", cstr(calls[2][1][0]), b"gdi32.dll")
check("GetProcAddress name", (calls[3][1][0], cstr(calls[3][1][1])), (0x77000000, b"GetStockObject"))
check("GetStockObject(BLACK_BRUSH=4)", calls[4][1], [4])
wc = place.wc[0]
check("wndclass: style,proc,extra,hInst,icon,cursor,brush,menu", wc[:9], [0, WNDPROC, 0, 0, 0x400000, 0, 0, 0xB1AC, 0])
check("wndclass class name", cstr(wc[9]), b"GrinchBars")
check("backdrop args", calls[6][1][:3] + calls[6][1][3:4] + calls[6][1][4:], [0x08000088, calls[6][1][1], 0, 0x80000000, 0, 0, 1920, 1080, 0, 0, 0x400000, 0])
check("backdrop class name matches", cstr(calls[6][1][1]), b"GrinchBars")
check("backdrop behind game", calls[7], ("SetWindowPos", [0xBD0001, 0x1234abcd, 0, 0, 0, 0, 0x53]))
check("place 4:3: handle saved", bd, 0xBD0001)
calls, HW, bd = place(1920, 1080, 1920, 1080)
check("place full, no backdrop yet: only centering call", [c[0] for c in calls], ["SetWindowPos"])
check("place full: x,y = 0", calls[0][1][2:4], [0, 0])
calls, HW, bd = place(1920, 1080, 1920, 1080, bd=0xBD0001)
check("place full, backdrop exists: hidden", calls[1], ("ShowWindow", [0xBD0001, 0]))
calls, HW, bd = place(1920, 1080, 3840, 2160, bd=0xBD0001)
check("place 1080p on 4K: centered 960,540", calls[0][1][2:4], [960, 540])
check("place 1080p on 4K: reuse backdrop (no class re-register)", [c[0] for c in calls], ["SetWindowPos", "SetWindowPos"])

# ---- full click handler (0x4191d0)
def click(clicked, res_sel, asp_sel, det_sel, cfg=(1920, 1080), lang=0, init_flag=0):
    mu = fresh(); mem = 0x10000000; STUB = 0x10090000; mu.mem_write(STUB, b"\xc3"); mu.mem_write(0x418050, b"\xc3"); w32(mu, 0x637a2c, 5); w32(mu, 0x63be40, init_flag)
    redraws = []
    items = {}; parents = {}
    def mk(key, group, var, enabled=1):
        a = mem + len(items) * 0x200; items[key] = a
        w32(mu, a + 0x8c, STUB); w32(mu, a + 0x10c, 1); w32(mu, a + 0xac, enabled); w32(mu, a + 0x100, var)
        w32(mu, a + 0xa4, mem + 0x20000 + group * 0x100); return a
    for i in range(5): w32(mu, 0x636ec0 + 4 * i, mk(("r", i), 1, 0x638470, 1))
    w32(mu, 0x6378f8, mk(("a", 0), 2, 0x63be30)); w32(mu, 0x6378fc, mk(("a", 1), 2, 0x63be30))
    for i in range(3): w32(mu, 0x637a20 + 4 * i, mk(("d", i), 3, 0x63847c))
    for i in range(7): w32(mu, 0x637a40 + 4 * i, mk(("l", i), 4, 0x638468))
    # initial selection state
    def sel(key, group):
        w32(mu, items[key] + 0xa8, 1); w32(mu, mem + 0x20000 + group * 0x100 + 0xc, items[key])
    sel(("r", res_sel), 1); sel(("a", asp_sel), 2); sel(("d", det_sel), 3); sel(("l", lang), 4)
    w16(mu, 0x638470, cfg[0]); w16(mu, 0x638472, cfg[1]); w32(mu, 0x637e08, 1080); w32(mu, 0x638464, 2)
    w32(mu, 0x63847c, det_sel); w32(mu, 0x638478, 2)
    esp = 0x7ff80000 - 8; w32(mu, esp, 0x10080000); w32(mu, esp + 4, items[clicked]); mu.mem_write(0x10080000, b"\xf4")
    mu.reg_write(UC_X86_REG_ESP, esp)
    def h(uc, a, s_, u):
        if a == 0x418050: redraws.append(r32(uc, uc.reg_read(UC_X86_REG_ESP) + 4))
        if a == 0x10080000: uc.emu_stop()
    mu.hook_add(UC_HOOK_CODE, h)
    mu.emu_start(0x4191d0, 0x10080000)
    click.redraws = redraws
    click.labels = [bytes(mu.mem_read(items[('r', i)] + 0x2c, 16)).split(b'\0')[0].decode() for i in range(5)]
    return (r16(mu, 0x638470), r16(mu, 0x638472)), r32(mu, 0x638464), r32(mu, 0x638478), r32(mu, 0x63847c), r32(mu, 0x63be30)
r = click(("r", 2), 1, 0, 0);  check("click 1440p w/ 16:9", r[0], (2560, 1440))
r = click(("r", 2), 1, 1, 0);  check("click 1440p w/ 4:3", r[0], (1920, 1440))
r = click(("a", 1), 1, 0, 0);  check("click 4:3 while 1080p selected", r[0], (1440, 1080))
r = click(("a", 0), 1, 1, 0, cfg=(1440, 1080)); check("click 16:9 while 1080p selected", r[0], (1920, 1080))
check("renderer type untouched by aspect click", (r[1], r[2]), (2, 2))
r = click(("d", 1), 1, 0, 0);  check("click view distance level 1", r[3], 1)
r = click(("d", 2), 1, 0, 0);  check("click view distance level 2", r[3], 2)
check("details LOD var untouched", r[2], 2)
r = click(("r", 4), 1, 0, 0);  check("click Desktop (h=1080) 16:9", r[0], (1920, 1080))
r = click(("r", 3), 0, 1, 0);  check("click 2160p w/ 4:3", r[0], (2880, 2160))
click(("a", 1), 1, 0, 0); check("labels after 4:3 click", click.labels, ["960 X 720", "1440 X 1080", "1920 X 1440", "2880 X 2160", "Desktop"])
click(("a", 0), 1, 1, 0, cfg=(1440, 1080)); check("labels after 16:9 click", click.labels, ["1280 X 720", "1920 X 1080", "2560 X 1440", "3840 X 2160", "Desktop"])
click(("a", 1), 1, 0, 0, init_flag=0x47de00); check("16:9->4:3 click redraws page 5", click.redraws, [5])
click(("a", 0), 1, 1, 0, cfg=(1440, 1080), init_flag=0x47de50); check("4:3->16:9 click redraws page 5", click.redraws, [5])
click(("r", 2), 1, 0, 0, init_flag=0x47de00); check("resolution click: no redraw", click.redraws, [])
# ---- InvalidateRect wrapper
def inv(rect, state, W=3840, H=2160):
    mu = fresh(); STUB = 0x10090000; seen = []
    w32(mu, 0x47e25c, STUB); w32(mu, 0x4cf004, state); w16(mu, 0x6383a4, W); w16(mu, 0x6383a6, H)
    rp = 0x10001000
    if rect: mu.mem_write(rp, struct.pack("<4i", *rect))
    esp = 0x7ff80000 - 16; w32(mu, esp, 0x10080000); w32(mu, esp + 4, 0xAA); w32(mu, esp + 8, rp if rect else 0); w32(mu, esp + 12, 1)
    mu.reg_write(UC_X86_REG_ESP, esp); mu.reg_write(UC_X86_REG_EBX, 0x1111); mu.reg_write(UC_X86_REG_ESI, 0x2222)
    def h(uc, a, s_, u):
        if a == STUB:
            sp = uc.reg_read(UC_X86_REG_ESP); p_ = r32(uc, sp + 8)
            seen.append((r32(uc, sp + 4), None if p_ == 0 else struct.unpack("<4i", bytes(uc.mem_read(p_, 16))), r32(uc, sp + 12)))
            uc.reg_write(UC_X86_REG_EAX, 1); ret = r32(uc, sp); uc.reg_write(UC_X86_REG_ESP, sp + 16); uc.reg_write(UC_X86_REG_EIP, ret)
        if a == 0x10080000: uc.emu_stop()
    mu.hook_add(UC_HOOK_CODE, h); mu.mem_write(0x10080000, b"\xf4")
    mu.emu_start(0x47db50, 0x10080000)
    return seen, mu.reg_read(UC_X86_REG_EBX), mu.reg_read(UC_X86_REG_ESI), mu.reg_read(UC_X86_REG_ESP), r32(mu, rp) if rect else 0
r = inv((95, 100, 173, 126), 2)
check("InvalidateRect menu rect scaled to window px", r[0], [(0xAA, (570, 450, 1038, 567), 1)])
check("InvalidateRect regs/stack preserved", r[1:4], (0x1111, 0x2222, 0x7ff80000 - 16 + 16))
check("InvalidateRect caller's rect untouched", r[4], 95)
r = inv((95, 100, 173, 126), 4); check("not menu state: passthrough", r[0], [(0xAA, (95, 100, 173, 126), 1)])
r = inv(None, 2); check("null rect passthrough", r[0], [(0xAA, None, 1)])
print("ALL PASS" if ok else "SOME FAILED"); sys.exit(0 if ok else 1)
