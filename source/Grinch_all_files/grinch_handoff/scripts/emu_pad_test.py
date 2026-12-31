"""Runs the patched exe's real code in unicorn against a mock Windows (kernel32/xinput/hid/setupapi). Usage: python3 -I emu_pad_test.py <new.exe> <previous.exe>"""
import sys, struct, zlib, os, importlib.util
import pefile
from unicorn import *; from unicorn.x86_const import *
H = os.path.dirname(os.path.abspath(__file__))
sp = importlib.util.spec_from_file_location("bp", os.path.join(H, "build_pad.py")); bp = importlib.util.module_from_spec(sp); sp.loader.exec_module(bp)
S = bp.compile_()[0]
API, RET, HEAP, STK = 0x10000000, 0x10010000, 0x20000000, 0x30000000
NARGS = dict(LoadLibraryA=1, GetProcAddress=2, Sleep=1, GetTickCount=0, GetLastError=0, CreateFileA=7, CloseHandle=1, ReadFile=5, WriteFile=5, GetKeyNameTextA=3, XInputGetState=2, XInputSetState=2,
    CreateThread=6, CreateEventA=4, WaitForSingleObject=2, GetOverlappedResult=4, CancelIo=1, HidD_GetHidGuid=1, HidD_GetFeature=3, HidD_GetPreparsedData=2, HidD_FreePreparsedData=1, HidP_GetCaps=2,
    SetupDiGetClassDevsA=4, SetupDiEnumDeviceInterfaces=5, SetupDiGetDeviceInterfaceDetailA=6, SetupDiDestroyDeviceInfoList=1, SetProcessDPIAware=0, GetDeviceCaps=2, CreateFontIndirectA=1, SelectObject=2, GetTextExtentPoint32A=4)
class M:
    def __init__(s, exe):
        pe = pefile.PE(exe); s.mu = mu = Uc(UC_ARCH_X86, UC_MODE_32); mu.mem_map(0x400000, 0x300000); mu.mem_map(API, 0x20000); mu.mem_map(HEAP, 0x100000); mu.mem_map(STK, 0x100000)
        for x in pe.sections: mu.mem_write(0x400000 + x.VirtualAddress, x.get_data())   # whole raw pages, as Windows maps them
        mu.mem_write(API, b"\xc3" * 0x20000); s.names = {}
        for e in pe.DIRECTORY_ENTRY_IMPORT:
            for i in e.imports:
                if i.name: mu.mem_write(i.address, struct.pack("<I", s.api(i.name.decode())))
        s.now = 1000; s.log = []; s.xi = None; s.ds = None; s.thread = 0; s.err = 0; s.reports = []; s.steps = None; s.noxi = 0; s.opened = []; s.ovl_n = 0; s.dpi = 216; s.ctx = None; s.halt = 0
        mu.hook_add(UC_HOOK_CODE, s.hook, begin=API, end=API + 0xffff); s.exc = None
        mu.mem_write(0x638450, struct.pack("<I", HEAP)); mu.mem_write(0x4d10b0, struct.pack("<I", HEAP + 0x1000)); s.w32(0x4cf004, 1); s.w16(HEAP + 0x103c, 120)
        mu.mem_write(0x6384a0, bytes(range(12))); mu.mem_write(HEAP + 0x99, b"\1")
        mu.mem_write(0x4866a4, bytes.fromhex("080010004000800004002000010002000100000800000800")) ; s.w32(0x4cf5a4, HEAP + 0x2000); s.w32(0x4cf5ac, HEAP + 0x2100)
    def api(s, n):
        if n not in s.names.values(): s.names[API + 16 * (len(s.names) + 1)] = n
        return next(a for a, v in s.names.items() if v == n)
    def w32(s, a, v): s.mu.mem_write(a, struct.pack("<I", v & 0xffffffff))
    def w16(s, a, v): s.mu.mem_write(a, struct.pack("<h", v))
    def r32(s, a): return struct.unpack("<I", s.mu.mem_read(a, 4))[0]
    def str(s, a): return bytes(s.mu.mem_read(a, 300)).split(b"\0")[0].decode("latin1")
    def hook(s, mu, pc, size, _):
        n = s.names.get(pc)
        if not n: return
        try:
            esp = mu.reg_read(UC_X86_REG_ESP); k = NARGS[n]; st = struct.unpack("<%dI" % (k + 1), mu.mem_read(esp, 4 * k + 4))
            r = getattr(s, n)(*st[1:]); mu.reg_write(UC_X86_REG_EAX, (r or 0) & 0xffffffff); mu.reg_write(UC_X86_REG_ESP, esp + 4 + 4 * k); mu.reg_write(UC_X86_REG_EIP, st[0])
            for q in (UC_X86_REG_ECX, UC_X86_REG_EDX): mu.reg_write(q, 0xDEADBEEF)          # volatile registers really are clobbered by Windows
            if s.halt: s.halt = 0; mu.emu_stop()
        except Exception as e: s.exc = e; mu.emu_stop()
    def call(s, a, *args, regs={}, esp=STK + 0xf0000, until=RET, count=0):
        esp -= 4 * len(args) + 4; s.mu.mem_write(esp, struct.pack("<%dI" % (len(args) + 1), RET, *[x & 0xffffffff for x in args])); s.mu.reg_write(UC_X86_REG_ESP, esp)
        for k, v in regs.items(): s.mu.reg_write(k, v)
        s.exc = None; s.mu.emu_start(a, until, count=count)
        if s.exc: raise s.exc
        return s.mu.reg_read(UC_X86_REG_EAX)
    # --- mock APIs
    def LoadLibraryA(s, p): n = s.str(p); return 0 if s.noxi and "xinput" in n else 0x700000
    def GetProcAddress(s, m, p): return s.api(s.str(p))
    def Sleep(s, ms): s.tickthread(ms)
    def GetTickCount(s): return s.now
    def GetLastError(s): return s.err
    def tickthread(s, ms):
        s.now += ms; s.steps -= 1
        if s.steps <= 0: s.halt = 1
    def XInputGetState(s, i, p):
        if s.xi is None or i != s.xi[0]: return 1167
        s.mu.mem_write(p, struct.pack("<IHBBhhhh", 1, *s.xi[1:], 0, 0)); return 0
    def XInputSetState(s, i, p): s.log.append(("xi", i) + struct.unpack("<HH", s.mu.mem_read(p, 4)))
    def CreateThread(s, a, b, f, c, d, e): s.thread = f; return 0x77
    def CreateEventA(s, *a): return 0x99
    def CloseHandle(s, h): s.log.append(("close", h)); return 1
    def CancelIo(s, h): return 1
    def SetProcessDPIAware(s): s.log.append("dpi"); return 1
    def HidD_GetHidGuid(s, p): s.mu.mem_write(p, b"G" * 16)
    def SetupDiGetClassDevsA(s, *a): assert a[3] == 0x12; return 0x55
    PATHS = {"usb": r"\\?\hid#vid_054c&pid_0ce6&mi_03#8&1#{4d1e55b2}", "bt": r"\\?\HID#{00001124-0000-1000-8000-00805f9b34fb}_VID&0002054c_PID&0ce6#9&2#{4d1e55b2}"}
    def paths(s): return [r"\\?\hid#vid_046d&pid_c52b&mi_00#7&0#{4d1e55b2}"] + ([s.PATHS[s.ds]] if s.ds else [])
    def SetupDiEnumDeviceInterfaces(s, h, z, g, i, p): assert s.r32(p) == 28; s.mu.mem_write(p + 4, struct.pack("<I", i)); return i < len(s.paths())
    def SetupDiGetDeviceInterfaceDetailA(s, h, i, p, n, a, b): assert s.r32(p) == 5; s.mu.mem_write(p + 4, s.paths()[s.r32(i + 4)].encode() + b"\0"); return 1
    def SetupDiDestroyDeviceInfoList(s, h): return 1
    def CreateFileA(s, p, *a): s.opened.append(s.str(p)); return 0x1234
    def HidD_GetPreparsedData(s, h, p): s.w32(p, 5); return 1
    def HidD_FreePreparsedData(s, p): return 1
    def HidP_GetCaps(s, p, c): s.mu.mem_write(c, struct.pack("<5H", 5, 1, *((64, 48, 64) if s.ds == "usb" else (78, 547, 64)))); return 0x110000
    fw = 0x0630
    def HidD_GetFeature(s, h, p, n):
        s.log.append(("feat", s.mu.mem_read(p, 1)[0]))
        if s.mu.mem_read(p, 1)[0] == 0x20: s.mu.mem_write(p + 44, struct.pack("<H", s.fw))
        return 1
    def ReadFile(s, h, b, n, c, o): s.rb = b, n; s.err = 1167 if s.ds is None else 997; return 0
    def WaitForSingleObject(s, h, ms):
        s.tickthread(4)
        if not s.reports and s.ds: s.now += ms; return 258      # an unplugged pad completes the pending read with an error
        return 0
    def GetOverlappedResult(s, h, o, n, w):
        if s.reports: r = s.reports.pop(0); s.mu.mem_write(s.rb[0], r); s.w32(n, len(r))
        elif s.ds is None: s.err = 1167; return 0
        return 1
    def WriteFile(s, h, b, n, c, o): s.log.append(("hid", bytes(s.mu.mem_read(b, n)))); return 1
    def GetKeyNameTextA(s, sc, b, n): s.mu.mem_write(b, b"KEY%d\0" % (sc >> 16))
    def GetDeviceCaps(s, d, i): return s.dpi
    def CreateFontIndirectA(s, p): s.log.append(("font", struct.unpack("<i", s.mu.mem_read(p, 4))[0])); return 1
    def SelectObject(s, *a): return 1
    def GetTextExtentPoint32A(s, *a): return 1
    # --- helpers
    def frame(s, ms=33):                              # one game frame: input packet + pad consumer (which runs the rumble sequencer)
        s.now += ms; s.call(0x40def0); p = bytes(s.mu.mem_read(HEAP + 0x2000, 8)); s.call(0x45b3c0, 0); return p
    def work(s, steps): 
        # the worker is one long-lived thread: resume it where it was, for `steps` waits/sleeps
        s.steps = steps; s.log.clear(); s.exc = None
        if s.ctx is None:
            s.mu.mem_write(STK + 0x80000, struct.pack("<II", RET, 0)); s.mu.reg_write(UC_X86_REG_ESP, STK + 0x80000); pc = s.thread
        else: s.mu.context_restore(s.ctx); pc = s.mu.reg_read(UC_X86_REG_EIP)
        s.mu.emu_start(pc, RET)
        if s.exc: raise s.exc
        s.ctx = s.mu.context_save(); s.steps = None; return list(s.log)
new, old = sys.argv[1], sys.argv[2]; ok = 0
def ck(n, a, b):
    global ok
    assert a == b, (n, a, b); ok += 1
X = lambda btn=0, lt=0, rt=0, lx=0, ly=0, i=0: (i, btn, lt, rt, lx, ly)
# 1. fonts: 225% and 100% give identical sizes; the old exe reproduces the 225% bug
def fonts(exe, dpi): m = M(exe); m.dpi = dpi; m.call(0x415860); return [x[1] for x in m.log if x[0] == "font"]
ck("fonts", fonts(new, 216), fonts(old, 96)); ck("fonts100", fonts(new, 96), fonts(old, 96)); f216 = fonts(old, 216); assert f216[0] == 60, f216; print("old exe font sizes at 100%/225%:", fonts(old, 96), f216, " new:", fonts(new, 216))
# 2. DPI call
m = M(new); m.call(S["_stub_start"], regs={UC_X86_REG_ECX: 5, UC_X86_REG_EDX: 6, UC_X86_REG_EBX: 7}); ck("dpi", (m.log, m.r32(0x637a30), m.mu.reg_read(UC_X86_REG_ECX), m.mu.reg_read(UC_X86_REG_EDX)), (["dpi"], 1, 5, 6))
# 3. Xbox pad: input packet is bit-identical to the previous exe for every button, trigger level and stick position
a, b = M(new), M(old); import random; random.seed(1)
cases = [X(1 << i) for i in range(16)] + [X(0, v, w) for v in (0, 127, 128, 255) for w in (0, 127, 128, 255)] + [X(0, 0, 0, x, y) for x in range(-32768, 32768, 4681) for y in range(-32768, 32768, 4681)]
cases += [X(random.getrandbits(16), random.getrandbits(8), random.getrandbits(8), random.randint(-32768, 32767), random.randint(-32768, 32767), random.randint(0, 3)) for _ in range(1500)] + [None]
for c in cases:
    a.xi = b.xi = c; ck(("packet", c), a.frame(), b.frame())
# 4. DualSense USB / BT full / BT simple give the same packets as the same input on an Xbox pad
def rep(mode, btn=(8, 0), l=(128, 128), t=(0, 0)):
    c = bytes([l[0], l[1], 128, 128]); 
    if mode == "simple": return bytes([1]) + c + bytes([btn[0], btn[1], 0, t[0], t[1]]) + b"\0" * 68
    body = c + bytes([t[0], t[1], 0, btn[0], btn[1], 0]); return (b"\x01" + body).ljust(64, b"\0") if mode == "usb" else (b"\x31\x00" + body).ljust(78, b"\0")
B = [((8, 0), 0), ((0, 0), 1), ((2, 0), 8), ((4, 0), 2), ((6, 0), 4), ((1, 0), 9), ((0x28, 0), 0x1000), ((0x48, 0), 0x2000), ((0x18, 0), 0x4000), ((0x88, 0), 0x8000), ((8, 1), 0x100), ((8, 2), 0x200), ((8, 0x10), 0x20), ((8, 0x20), 0x10), ((8, 0x40), 0x40), ((8, 0x80), 0x80)]
for mode in ("usb", "bt", "simple"):
    m, r = M(new), M(new); m.ds = "usb" if mode == "usb" else "bt"; m.noxi = mode == "bt"; m.frame()
    for raw, bit in B:
        m.reports = [rep(mode, raw)]; m.work(6); r.xi = X(bit); ck((mode, raw), m.frame(), r.frame())
    for l, t in (((0, 128), (0, 0)), ((255, 128), (0, 0)), ((128, 0), (255, 0)), ((128, 255), (0, 255)), ((60, 200), (127, 128)), ((131, 125), (0, 0))):
        m.reports = [rep(mode, l=l, t=t)]; m.work(6); r.xi = X(0, t[0], t[1], (l[0] - 128) * 256, (127 - l[1]) * 256); ck((mode, l, t), m.frame(), r.frame())
    ck("only Sony opened", all("054c" in p.lower() for p in m.opened), True)
    # unplug
    m.ds = None; m.reports = []; m.work(6); m.work(3); ck("unplugged", m.frame()[1], 0x41)
# 5. prompts follow the device; run the real help-text code from the action lookup to the finished string
def prompt(m, act):
    m.w32(0x4384d0, 0); m.mu.mem_write(0x638450, struct.pack("<I", HEAP)); m.call(0x4634f9, regs={UC_X86_REG_EAX: act}, until=0x4630c3); return m.str(0x4d4820)
XB = ["X", "RT", "B", "A", "Y", "LB", "LT", "RB", "Back", "Start", "Left", "Right", "Up", "Down"]; PS = ["Square", "R2", "Circle", "Cross", "Triangle", "L1", "L2", "R1", "Create", "Options", "Left", "Right", "Up", "Down"]
m = M(new); o = M(old)
for i in range(14): m.w32(0x6384ac + 4 * i, 30 + i); o.w32(0x6384ac + 4 * i, 30 + i)
m.frame(); ck("kbd", [prompt(m, i) for i in range(14)], [prompt(o, i) for i in range(14)])
m.xi = X(0x1000); m.frame(); ck("xbox", [prompt(m, i) for i in range(14)], ["'%s'" % x for x in XB])
m.xi = X(); m.frame(); ck("stays", prompt(m, 1), "'RT'"); m.mu.mem_write(0x637f60 + 30, b"\x80"); m.frame(); ck("back to keys", prompt(m, 1), prompt(o, 1)); m.mu.mem_write(0x637f60 + 30, b"\0"); m.frame(); ck("still keys", prompt(m, 1), prompt(o, 1))
m.xi = None; m.ds = "usb"; m.reports = [rep("usb", (0x28, 0))]; m.work(6); m.frame(); ck("ps", [prompt(m, i) for i in range(14)], ["'%s'" % x for x in PS])
# the button named in the text must produce the same packet bit as the key the text used to name (bits from FUN_0040d980)
m = M(new); BITS = [(3, 0x80), (3, 0x20), (3, 0x10), (3, 0x40), (3, 4), (3, 1), (3, 8), (3, 2), (2, 1), (2, 8)]
PRESS = dict(X=X(0x4000), Y=X(0x8000), A=X(0x1000), B=X(0x2000), LB=X(0x100), RB=X(0x200), LT=X(0, 255), RT=X(0, 0, 255), Back=X(0x20), Start=X(0x10))
for i, (byte, bit) in enumerate(BITS):
    m.xi = X(0x1000); m.frame(); n = prompt(m, i).strip("'"); m.xi = PRESS[n]; ck(("semantic", i, n), 0xff ^ m.frame()[byte], bit)
# 6. rumble: events -> sequencer -> motors
m = M(new); m.xi = X(); [m.frame() for _ in range(3)]; ck("quiet", [x for x in m.work(3) if x[0] == "xi"], [])
def play(m, n=60):
    seq = []
    for _ in range(n):
        m.frame(); seq += [x[2:] if x[0] == "xi" else x[1] for x in m.work(3) if x[0] in ("xi", "hid")]
    return seq
for name, f in (("damage 10", lambda: m.w16(HEAP + 0x103c, 110)), ("death", lambda: m.w16(HEAP + 0x103c, 0)), ("gift", lambda: m.w16(HEAP + 0x5a, 10)), ("egg shot", lambda: m.w16(HEAP + 0x58, -1)), ("action", lambda: setattr(m, "xi", X(0, 0, 255)))):
    f(); s = play(m); assert s and s[-1] == (0, 0) and max(v[0] for v in s) > 20000, (name, s); ok += 1; print("%-10s heavy %3d%% light %3d%%  %4.0f ms" % (name, max(v[0] for v in s) / 655.35, max(v[1] for v in s) / 655.35, 33 * (len(s) - 1)))
m.w16(HEAP + 0x103c, 120); ck("heal silent", play(m), [])
m.w16(HEAP + 0x103c, 60); m.frame(200 * 3); ck("load silent", play(m), [])
m.w16(HEAP + 0x103c, 20); m.frame(); m.frame(); assert m.work(2); m.now += 300; ck("watchdog", m.work(2)[-1][2:], (0, 0))
m.xi = X(); play(m); m.mu.mem_write(0x637f60 + 30, b"\x80"); m.frame(); m.w16(HEAP + 0x103c, 10); ck("keyboard silent", play(m), [])
for mode in ("usb", "bt"):
    m = M(new); m.ds = mode; m.reports = [rep(mode, (0x28, 0))] * 2; m.frame(); m.work(8); m.frame(); m.frame(); m.w16(HEAP + 0x103c, 70); s = play(m, 40)
    p = max(s, key=lambda q: q[4 if mode == 'usb' else 6]); ck(mode + " len", len(p), 48 if mode == "usb" else 547); c = p[1:] if mode == "usb" else p[3:]; ck("flags", (p[0], c[0], c[38]), (2 if mode == "usb" else 0x31, 2, 4)); assert c[3] > 200
    if mode == "bt": ck("crc", struct.unpack("<I", p[74:78])[0], zlib.crc32(b"\xa2" + p[:74]))
    ck("off", (s[-1][1:] if mode == "usb" else s[-1][3:])[2:4], b"\0\0")
# 7. two different script commands share the old "no motors" stub: it must still return 0
ck("shared stub", M(new).call(0x40e4f0), 0)
print("all pass:", ok, "checks")
