"""Diagnostic only: turn the game's deliberate "out of memory/slots" infinite loops (`jmp $`, bytes EB FE) into `int3` (CC CC)
so a hit crashes immediately with exception 0x80000003 at a known address (Windows Event Viewer / WER shows the offset = VA - 0x400000)
instead of freezing silently. The 11 consecutive EB FE at 0x432829..0x43283d (inside FUN_00430720) are left alone (not an obvious trap).
Usage: python3 -I build_trap_int3.py <in.exe> <out.exe>"""
import sys, pefile
SITES = [0x409e11,0x448c41,0x449677,0x449742,0x44bfe6,0x44c120,0x44ea0e,0x44eb95,0x4512f3,0x454d22,0x45afe0,0x45bf53,
         0x45c02d,0x45c199,0x45c204,0x45c237,0x461441,0x461e20,0x46413c,0x46418d]
def apply(src):
    d = bytearray(src); pe = pefile.PE(data=bytes(src)); base = pe.OPTIONAL_HEADER.ImageBase
    def off(va):
        for s in pe.sections:
            a = base + s.VirtualAddress
            if a <= va < a + s.SizeOfRawData: return s.PointerToRawData + va - a
        raise Exception(hex(va))
    for va in SITES:
        o = off(va); assert d[o:o+2] == b"\xeb\xfe", hex(va); d[o:o+2] = b"\xcc\xcc"
    return bytes(d)
if __name__ == "__main__":
    open(sys.argv[2], "wb").write(apply(open(sys.argv[1], "rb").read())); print("wrote", sys.argv[2], len(SITES), "sites")
