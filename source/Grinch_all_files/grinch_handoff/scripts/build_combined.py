# Combined: no splash + borderless (no display-mode switch, desktop-size window) + menu stretched to fill window w/ scaled mouse.
import sys, hashlib, pefile, struct
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
SRC, DST = sys.argv[1], sys.argv[2]
d = bytearray(open(SRC,'rb').read())
assert hashlib.sha256(d).hexdigest()=='dac292ce094ee9a9fac3e023586815a5eeebd7be2fac3c2823a0b7a275021b43'
pe = pefile.PE(SRC); base = pe.OPTIONAL_HEADER.ImageBase
def off(va):
    for s in pe.sections:
        a = base+s.VirtualAddress
        if a <= va < a+max(s.Misc_VirtualSize, s.SizeOfRawData):
            assert va-a < s.SizeOfRawData, hex(va)   # must be backed by file bytes
            return s.PointerToRawData + va - a
    raise Exception(hex(va))
def patch(va, old, new):
    ob, nb = bytes.fromhex(old), bytes.fromhex(new); o = off(va)
    assert bytes(d[o:o+len(ob)]) == ob, (hex(va), d[o:o+len(ob)].hex()); assert len(nb)==len(ob)
    d[o:o+len(nb)] = nb
ks = Ks(KS_ARCH_X86, KS_MODE_32)
def asm(addr, src):
    enc, _ = ks.asm(src, addr); return bytes(enc)
def put(va, blob):
    o = off(va); assert not any(d[o:o+len(blob)]), hex(va)   # cave must be empty
    d[o:o+len(blob)] = blob

# ---- 1. skip splash
patch(0x414068, '0f84', '90e9')
# ---- 2. borderless: mode setter is a no-op, window size = desktop size
patch(0x42ba10, '81ec9c000000', 'b801000000c3')
patch(0x42b24d, '8b9424a80c0000', '8b15087e630090')
patch(0x42b254, '8b8424a40c0000', 'a10c7e63009090')
# ---- 3. menu scaling
SL = 0x63be00    # data slots (zero-init .data tail)
RET, HMOD, F1, F2, F3 = SL, SL+4, SL+8, SL+12, SL+16
C1, C2, S = 0x47d300, 0x47d400, 0x47d500   # caves: GetDC hook, mouse hook, strings
strs = b"gdi32.dll\0SetMapMode\0SetWindowExtEx\0SetViewportExtEx\0"
sg, sm, sw, sv = S, S+10, S+10+11, S+10+11+15
put(S, strs)
cave1 = asm(C1, f"""
  pop dword ptr [{RET:#x}]
  call dword ptr [0x47e230]
  push eax
  call setup
  pop eax
  push dword ptr [{RET:#x}]
  ret
setup:
  cmp dword ptr [{F1:#x}], 0
  jne have
  push {sg:#x}
  call dword ptr [0x47e0c8]
  test eax, eax
  jz fail
  mov dword ptr [{HMOD:#x}], eax
  push {sm:#x}
  push eax
  call dword ptr [0x47e0cc]
  mov dword ptr [{F1:#x}], eax
  push {sw:#x}
  push dword ptr [{HMOD:#x}]
  call dword ptr [0x47e0cc]
  mov dword ptr [{F2:#x}], eax
  push {sv:#x}
  push dword ptr [{HMOD:#x}]
  call dword ptr [0x47e0cc]
  mov dword ptr [{F3:#x}], eax
have:
  cmp dword ptr [{F1:#x}], 0
  je fail
  cmp dword ptr [{F2:#x}], 0
  je fail
  cmp dword ptr [{F3:#x}], 0
  je fail
  movzx edx, word ptr [0x6383a4]
  movzx ecx, word ptr [0x6383a6]
  test edx, edx
  jz fail
  test ecx, ecx
  jz fail
  push 8
  push dword ptr [esp+8]
  call dword ptr [{F1:#x}]
  push 0
  push 480
  push 640
  push dword ptr [esp+16]
  call dword ptr [{F2:#x}]
  movzx edx, word ptr [0x6383a4]
  movzx ecx, word ptr [0x6383a6]
  push 0
  push ecx
  push edx
  push dword ptr [esp+16]
  call dword ptr [{F3:#x}]
fail:
  ret
""")
assert len(cave1) < 0xff, len(cave1)
put(C1, cave1)
patch(0x41a13c, 'ff1530e24700', 'e8' + struct.pack('<i', C1-(0x41a13c+5)).hex() + '90')
# mouse hook: replaces the two loads of msg(edi)/wParam(ebx); scales lParam (x,y) on the stack in place at WndProc top
cave2 = asm(C2, f"""
  mov edi, dword ptr [esp+0x864]
  mov ebx, dword ptr [esp+0x868]
  cmp edi, 0x200
  je chk
  cmp edi, 0x201
  je chk
  cmp edi, 0x203
  je chk
back:
  jmp 0x42a98a
chk:
  cmp dword ptr [0x4cf004], 2
  jne back
  cmp word ptr [0x6383a4], 0
  je back
  cmp word ptr [0x6383a6], 0
  je back
  push eax
  push ecx
  push edx
  movzx eax, word ptr [0x6383a6]
  push eax
  mov eax, dword ptr [esp+0x87c]
  movsx eax, ax
  imul eax, eax, 640
  cdq
  movzx ecx, word ptr [0x6383a4]
  idiv ecx
  movzx ecx, ax
  mov eax, dword ptr [esp+0x87c]
  sar eax, 16
  imul eax, eax, 480
  cdq
  idiv dword ptr [esp]
  shl eax, 16
  or eax, ecx
  mov dword ptr [esp+0x87c], eax
  pop eax
  pop edx
  pop ecx
  pop eax
  jmp 0x42a98a
""")
assert len(cave2) < 0xff, len(cave2)
put(C2, cave2)
patch(0x42a97c, '8bbc2464080000' '8b9c2468080000', 'e9' + struct.pack('<i', C2-(0x42a97c+5)).hex() + '90'*9)
open(DST,'wb').write(d); print('ok', DST, len(cave1), len(cave2))
