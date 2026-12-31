"""Pad / DPI update on top of the finished exe. Usage: python3 -I build_pad.py <in.exe> <out.exe> [--dpi-only]   (needs gcc -m32, ld, pefile)
Compiles pad/pad.c and pad/matfix.c (freestanding) into two new sections (.gtxt RX, .gdat RW) and patches:
  0x415880  menu fonts: GetDeviceCaps(LOGPIXELSY) -> constant 96 (Windows scaling no longer enlarges the text)
  0x413c87  WinMain: SetProcessDPIAware() before any window (the game sees the real desktop size at any scaling)
  0x404725, 0x404914, 5 calls of 0x4047c0: exact matrix products, fixes flipped objects at 4K (see pad/matfix.c)
  0x47da3f  XInput loader cave returns pad_get() instead of XInputGetState (the stick/button cave itself is unchanged)
  0x4634fc / 0x4636b5 / 0x4636bf  help text: button name of the device in use instead of the key name
  0x45b3f6 / 0x45b4e7 / 0x45b4f2  the original (PlayStation) rumble sequencer is told that motors exist
NOTE: FUN_0040e4f0 (the "no motors" stub) and FUN_0042eb20 are shared with script commands, so only these call sites are changed."""
import os, struct, subprocess, sys, tempfile, pefile
H = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CODE, DATA = 0x640000, 0x644000
def compile_():
    with tempfile.TemporaryDirectory() as t:
        o, e, l = (os.path.join(t, n) for n in ("pad.o", "pad.elf", "pad.ld"))
        open(l, "w").write("SECTIONS { . = %#x; .text : { *(.text*) *(.rodata*) } . = %#x; .data : { *(.data*) *(.bss*) *(COMMON) } /DISCARD/ : { *(*) } }" % (CODE, DATA))
        subprocess.check_call(["gcc", "-m32", "-march=i686", "-mno-sse", "-mno-mmx", "-Os", "-ffreestanding", "-fno-pic", "-fno-pie", "-fno-stack-protector", "-fcf-protection=none",
            "-fno-asynchronous-unwind-tables", "-fno-builtin", "-fno-tree-loop-distribute-patterns", "-fno-ident", "-Wall", "-Wextra", "-Wno-incompatible-pointer-types", "-Wno-missing-field-initializers",
            "-Wno-misleading-indentation", "-c", os.path.join(H, "pad", "pad.c"), "-o", o])
        flags = ["-m32", "-march=i686", "-mno-sse", "-mno-mmx", "-Os", "-ffreestanding", "-fno-pic", "-fno-pie", "-fno-stack-protector", "-fcf-protection=none", "-fno-asynchronous-unwind-tables", "-fno-builtin", "-fno-ident", "-Wall", "-Wextra"]
        subprocess.check_call(["gcc", *flags, "-c", os.path.join(H, "pad", "matfix.c"), "-o", o + "2"])
        subprocess.check_call(["ld", "-m", "elf_i386", "-T", l, "-e", "pad_get", o, o + "2", "-o", e])
        syms = {p[2]: int(p[0], 16) for p in (x.split() for x in subprocess.check_output(["nm", e], text=True).splitlines()) if len(p) == 3}
        import re
        secs = {}
        for x in subprocess.check_output(["readelf", "-SW", e], text=True).splitlines():
            m = re.match(r"\s*\[\s*\d+\]\s+(\.\w+)\s+(\w+)\s+(\w+)\s+(\w+)\s+(\w+)", x)
            if m: secs[m[1]] = (m[2], int(m[3], 16), int(m[4], 16), int(m[5], 16))
        raw = open(e, "rb").read(); out = {}
        for n in (".text", ".data"):
            ty, a, off, sz = secs[n]; out[n] = (a, raw[off:off + sz] if ty == "PROGBITS" else b"\0" * sz)
        assert set(k for k in secs if secs[k][1]) <= {".text", ".data"}, secs
        return syms, out
def apply(src, dpi_only=False):
    syms, sec = compile_(); d = bytearray(src); pe = pefile.PE(data=bytes(src)); base = 0x400000
    assert pe.OPTIONAL_HEADER.ImageBase == base and pe.OPTIONAL_HEADER.SizeOfImage == 0x240000
    A = 0x1000; pad = lambda b: b + b"\0" * (-len(b) % A)
    assert len(d) % A == 0 and sec[".text"][0] == CODE and sec[".data"][0] == DATA and len(sec[".text"][1]) <= DATA - CODE
    hdr = pe.sections[-1].get_file_offset() + 40
    assert not any(d[hdr:hdr + 80]) and hdr + 80 <= pe.sections[0].PointerToRawData
    # .gtxt must span up to .gdat: Windows rejects gaps between sections
    for i, (n, (va, b), ch) in enumerate(((b".gtxt", sec[".text"], 0x60000020), (b".gdat", sec[".data"], 0xC0000040))):
        r = pad(b); d[hdr + 40 * i:hdr + 40 * i + 40] = struct.pack("<8sIIIIIIHHI", n, DATA - CODE if i == 0 else len(b), va - base, len(r), len(d), 0, 0, 0, 0, ch); d += r
    coff = pe.FILE_HEADER.get_file_offset(); struct.pack_into("<H", d, coff + 2, len(pe.sections) + 2)
    opt = pe.OPTIONAL_HEADER.get_file_offset(); struct.pack_into("<I", d, opt + 56, (DATA - base + len(sec[".data"][1]) + A - 1) & -A)
    def patch(va, old, new):
        o = va - base; old = bytes.fromhex(old); assert bytes(d[o:o + len(old)]) == old and len(new) == len(old), (hex(va), d[o:o + len(old)].hex(), len(new)); d[o:o + len(new)] = new
    call = lambda at, to: b"\xe8" + struct.pack("<i", to - at - 5)
    patch(0x415880, "8b3580e04700", b"\xbe" + struct.pack("<I", syms["_stub_dpi96"]) + b"\x90")
    patch(0x413c87, "c705307a630001000000", call(0x413c87, syms["_stub_start"]) + b"\x90" * 5)
    # high-resolution matrix overflow (pad/matfix.c): 2 multiplies + every conversion of the result to float
    patch(0x404725, "e846ffffff", call(0x404725, syms["view_mul_pos"])); patch(0x404914, "e827fbffff", call(0x404914, syms["view_mul"]))
    n = 0
    for va in range(0x401000, 0x47d000):
        if d[va - base] == 0xe8 and va + 5 + struct.unpack_from("<i", d, va - base + 1)[0] == 0x4047c0: d[va - base:va - base + 5] = call(va, syms["to_gl"]); n += 1
    assert n == 5, n
    if dpi_only: return bytes(d), syms
    patch(0x47da3f, "a160be630085", b"\xb8" + struct.pack("<I", syms["pad_get"]) + b"\xc3")
    patch(0x4634fc, "c60520484d0000", call(0x4634fc, syms["_stub_action"]) + b"\x66\x90")
    patch(0x4636b5, "e8e6bafaff", call(0x4636b5, syms["key_name"]))
    patch(0x4636bf, "e8cc970100", call(0x4636bf, syms["key_lower"]))
    one = b"\xb8\x01\0\0\0"
    patch(0x45b3f6, "e8f530fbff", one); patch(0x45b4e7, "e83436fdff", b"\x90" * 5); patch(0x45b4f2, "e8f92ffbff", one)
    return bytes(d), syms
if __name__ == "__main__":
    out, syms = apply(open(sys.argv[1], "rb").read(), "--dpi-only" in sys.argv); open(sys.argv[2], "wb").write(out); print("wrote", sys.argv[2], len(out))
