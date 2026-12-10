"""Diagnostic only: revive the game's stripped debug log. FUN_0042eb20 (1 byte `ret`, 62 callers: "Beginning bouze ID %d loading", "Failed loading",
"Incapable d'allouer l'espace necessaire", "CheckPrimValidity failed", ...) is hooked to append its FIRST ARGUMENT (the raw, unformatted string) to grinch_log.txt
in the game's working directory. Capped at 4000 lines. Usage: python3 -I build_diag_log.py <in.exe> <out.exe>"""
import sys, struct, pefile
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
C_LOG, C_OUT, C_B, NAME, CNT = 0x47d280, 0x47d499, 0x47d49c, 0x47d5aa, 0x63be68
IAT_CreateFileA, IAT_WriteFile, IAT_CloseHandle = 0x47e100, 0x47e198, 0x47e17c
def apply(src):
    d = bytearray(src); pe = pefile.PE(data=bytes(src)); base = pe.OPTIONAL_HEADER.ImageBase
    def off(va):
        for s in pe.sections:
            a = base + s.VirtualAddress
            if a <= va < a + s.SizeOfRawData: return s.PointerToRawData + va - a
        raise Exception(hex(va))
    ks = Ks(KS_ARCH_X86, KS_MODE_32)
    o = off(0x42eb20); assert d[o] == 0xc3, d[o:o+8].hex()
    A = bytes(ks.asm(f"""
        pushad
        mov esi, dword ptr [esp+0x24]
        cmp esi, 0x400000
        jb {C_OUT:#x}
        cmp esi, 0x700000
        jae {C_OUT:#x}
        movzx eax, byte ptr [esi]
        cmp eax, 0x20
        jb {C_OUT:#x}
        cmp eax, 0x7e
        ja {C_OUT:#x}
        mov eax, dword ptr [{CNT:#x}]
        cmp eax, 4000
        jae {C_OUT:#x}
        inc eax
        mov dword ptr [{CNT:#x}], eax
        xor ebx, ebx
    sl: cmp byte ptr [esi+ebx], 0
        je sd
        inc ebx
        cmp ebx, 300
        jb sl
    sd: jmp {C_B:#x}""", C_LOG)[0])
    B = bytes(ks.asm(f"""
        sub esp, 8
        push 0
        push 0x80
        push 4
        push 0
        push 3
        push 4
        push {NAME:#x}
        call dword ptr [{IAT_CreateFileA:#x}]
        cmp eax, -1
        je fail
        mov edi, eax
        lea ecx, [esp]
        push 0
        push ecx
        push ebx
        push esi
        push edi
        call dword ptr [{IAT_WriteFile:#x}]
        lea ecx, [esp]
        mov dword ptr [esp+4], 0x0a0d
        lea edx, [esp+4]
        push 0
        push ecx
        push 2
        push edx
        push edi
        call dword ptr [{IAT_WriteFile:#x}]
        push edi
        call dword ptr [{IAT_CloseHandle:#x}]
    fail: add esp, 8
        popad
        ret""", C_B)[0])
    OUT = b"\x61\xc3"
    assert C_LOG + len(A) <= 0x47d280 + 128 and C_B + len(B) <= 0x47d499 + 103
    for va, blob in ((C_LOG, A), (C_OUT, OUT), (C_B, B), (NAME, b"grinch_log.txt\0")):
        o = off(va); assert not any(d[o:o+len(blob)]), hex(va); d[o:o+len(blob)] = blob
    o = off(0x42eb20); d[o:o+5] = b"\xe9" + struct.pack("<i", C_LOG - (0x42eb20 + 5))
    return bytes(d), len(A) + len(B)
if __name__ == "__main__":
    out, n = apply(open(sys.argv[1], "rb").read()); open(sys.argv[2], "wb").write(out); print("wrote", sys.argv[2], n, "bytes")
