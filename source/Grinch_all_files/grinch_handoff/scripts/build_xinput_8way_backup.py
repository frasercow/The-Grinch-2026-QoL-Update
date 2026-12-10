"""XInput controller support. Replaces the DirectInput joystick read with XInput (xinput1_4.dll, loaded at runtime).
Chain: build_video_menu.build(base) -> this patch. Usage: python3 -I build_xinput.py <base.exe> <out.exe>
 * FUN_0040e1a0 (x*, y*, mask*, buf*) is the only joystick data source: x,y (-127..128), 32-byte button array at
   buf+0x30 (0x80 = pressed) and a bit mask. Replaced by C_XI which polls XInput pads 0..3.
 * The legacy gate (WinNT message, no DirectInput joystick => DAT_00637f44 = 0) is bypassed at its 2 readers.
 * Button index map (Joy_B1..B12 = idx0..11), chosen so the menu.men default bindings match an Xbox layout:
   0 LT (aim), 1 B, 2 A, 3 X, 4 Y, 5 RT, 6 LB, 7 RB, 8 Back (hero2), 9 L-stick click, 10 R-stick click, 11 Start (book).
 * Action slots a8 (hero2) and ab (book) are made live: slot a8 -> packet byte2 bit 1 (the keyboard 'select' bit), slot ab -> byte2 bit 8
   (the keyboard 'start'/book bit). Originally a8 was disabled (bit 0x100 does not fit a byte) and book had no joystick slot.
 * Sticks: left stick (deadzone 7849) or D-pad -> x,y.
"""
import sys, struct, hashlib, importlib.util, os
import pefile
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
SLOT = 0x63be60                                 # XInputGetState ptr (0 = untried, -1 = unavailable)
C_LOAD, STRS = 0x47da3f, 0x47dab0
C_XI, TBL, C_VEC, C_DIR, C_AXIS = 0x47deea, 0x47d250, 0x47d983, 0x47d786, 0x47dd9b
IAT_LoadLibraryA, IAT_GetProcAddress = 0x47e0c8, 0x47e0cc
RET_DEF0 = 0x40df62                             # return address of the in-game poll call
MAP = [0x10000, 0x2000, 0x1000, 0x4000, 0x8000, 0x20000, 0x100, 0x200, 0x20, 0x40, 0x80, 0x10]

def apply(src):
    d = bytearray(src); pe = pefile.PE(data=bytes(src)); base = pe.OPTIONAL_HEADER.ImageBase
    def off(va):
        for s in pe.sections:
            a = base + s.VirtualAddress
            if a <= va < a + s.SizeOfRawData: return s.PointerToRawData + va - a
        raise Exception(hex(va))
    ks = Ks(KS_ARCH_X86, KS_MODE_32)
    def asm(a, c): return bytes(ks.asm(c, a)[0])
    def put(va, blob):
        o = off(va); assert not any(d[o:o+len(blob)]), "cave not free " + hex(va); d[o:o+len(blob)] = blob
    def patch(va, old, new):
        o = off(va); ob, nb = bytes.fromhex(old), bytes.fromhex(new)
        assert bytes(d[o:o+len(ob)]) == ob, (hex(va), d[o:o+len(ob)].hex()); assert len(ob) == len(nb); d[o:o+len(nb)] = nb
    def rel(f, t): return struct.pack("<i", t - (f + 5)).hex()
    sA, sB, sF = STRS, STRS + 16, STRS + 32
    put(sA, b"xinput1_4.dll\0"); put(sB, b"xinput9_1_0.dll\0"); put(sF, b"XInputGetState\0")
    load = asm(C_LOAD, f"""
        mov eax, dword ptr [{SLOT:#x}]
        test eax, eax
        jnz done
        push {sA:#x}
        call dword ptr [{IAT_LoadLibraryA:#x}]
        test eax, eax
        jnz gp
        push {sB:#x}
        call dword ptr [{IAT_LoadLibraryA:#x}]
        test eax, eax
        jz fail
    gp: push {sF:#x}
        push eax
        call dword ptr [{IAT_GetProcAddress:#x}]
        test eax, eax
        jnz store
    fail: mov eax, -1
    store: mov dword ptr [{SLOT:#x}], eax
    done: cmp eax, -1
        jne r
        xor eax, eax
    r:  ret""")
    assert C_LOAD + len(load) <= STRS; put(C_LOAD, load)
    # Stick -> (x,y): digital 8-way with 45-degree sectors, always full speed or stopped (the game's analog branch gives slow walking).
    # |stick| < DZ -> (0,0). Otherwise per axis: |u| < sin(22.5deg) -> 0, else -127 / +128 (identical to the D-pad, which the cave at C_DIR turns into the
    # digital direction bits). So a push within 22.5 deg of an axis runs straight; further off it runs diagonally.
    DZ = 9000
    C02 = 0x47da88
    put(C02, struct.pack("<f", 0.3827))
    put(C_VEC, asm(C_VEC, f"""
        movsx eax, word ptr [esp+0xc]
        movsx ecx, word ptr [esp+0xe]
        sub esp, 12
        mov dword ptr [esp], eax
        mov dword ptr [esp+4], ecx
        fild dword ptr [esp]
        fild dword ptr [esp+4]
        fld st(0)
        fmul st(0), st(0)
        fld st(2)
        fmul st(0), st(0)
        faddp st(1), st(0)
        fsqrt
        fist dword ptr [esp+8]
        cmp dword ptr [esp+8], {DZ}
        jb zero
        fxch st(2)
        fdiv st(0), st(2)
        fxch st(1)
        fdiv st(0), st(2)
        fstp st(2)
        call {C_AXIS:#x}
        mov dword ptr [esp+8], eax
        call {C_AXIS:#x}
        neg eax
        mov edx, eax
        mov eax, dword ptr [esp+8]
        add esp, 12
        ret
    zero: fstp st(0)
        fstp st(0)
        fstp st(0)
        xor eax, eax
        xor edx, edx
        add esp, 12
        ret"""))
    put(C_AXIS, asm(C_AXIS, f"""
        fld st(0)
        fabs
        fcomp dword ptr [{C02:#x}]
        fnstsw ax
        sahf
        jb snap
        fstp dword ptr [esp+4]
        mov eax, dword ptr [esp+4]
        test eax, eax
        js ng
        mov eax, 128
        ret
    ng: mov eax, -127
        ret
    snap: fstp st(0)
        xor eax, eax
        ret"""))
    code = f"""
        push ebx
        push esi
        push edi
        push ebp
        sub esp, 0x10
        mov edi, dword ptr [esp+0x24]
        mov dword ptr [edi], 0
        mov edi, dword ptr [esp+0x28]
        mov dword ptr [edi], 0
        mov esi, dword ptr [esp+0x30]
        mov edi, esi
        xor eax, eax
        mov ecx, 20
        rep stosd
        mov edi, dword ptr [esp+0x2c]
        mov dword ptr [edi], 0
        call {C_LOAD:#x}
        test eax, eax
        jz none
        mov ebp, eax
        xor esi, esi
    poll: push esp
        push esi
        call ebp
        test eax, eax
        jz got
        inc esi
        cmp esi, 4
        jb poll
    none: xor eax, eax
        cmp dword ptr [esp+0x20], {RET_DEF0:#x}
        je out
        inc eax
        jmp out
    got: movzx ebx, word ptr [esp+4]
        movzx eax, byte ptr [esp+6]
        shr eax, 7
        shl eax, 16
        or ebx, eax
        movzx eax, byte ptr [esp+7]
        shr eax, 7
        shl eax, 17
        or ebx, eax
        mov esi, dword ptr [esp+0x30]
        xor ebp, ebp
        xor ecx, ecx
    bll: test ebx, dword ptr [ecx*4+{TBL:#x}]
        jz nb
        mov byte ptr [esi+ecx+0x30], 0x80
        bts ebp, ecx
    nb: inc ecx
        cmp ecx, 12
        jb bll
        mov edi, dword ptr [esp+0x2c]
        mov dword ptr [edi], ebp
        call {C_VEC:#x}
        mov esi, edx
        test ebx, 4
        jz r1
        mov eax, -127
    r1: test ebx, 8
        jz r2
        mov eax, 128
    r2: mov edi, dword ptr [esp+0x24]
        mov dword ptr [edi], eax
        mov eax, esi
        test ebx, 1
        jz r3
        mov eax, -127
    r3: test ebx, 2
        jz r4
        mov eax, 128
    r4: mov edi, dword ptr [esp+0x28]
        mov dword ptr [edi], eax
        mov eax, 1
    out: add esp, 0x10
        pop ebp
        pop edi
        pop esi
        pop ebx
        ret"""
    blob = asm(C_XI, code); assert C_XI + len(blob) <= 0x47e000, hex(C_XI + len(blob)); put(C_XI, blob)
    put(TBL, b"".join(struct.pack("<I", m) for m in MAP))
    patch(0x40e1a0, "538b5c240c", "e9" + rel(0x40e1a0, C_XI))
    patch(0x40df3c, "a1447f6300", "b801000000")
    patch(0x4197db, "a1447f6300", "b801000000")
    # Digital direction bits (byte2 0x80/0x20/0x10/0x40) force the game's full-speed digital branch. Only fire them for the D-pad (offsets 0/255).
    old = bytes(d[off(0x40e0e3):off(0x40e120)]); assert old[:11].hex() == "8b0d10f14c00b810000000" and old[-4:].hex() == "804e0240", old.hex()
    put(C_DIR, asm(C_DIR, """
        mov ecx, dword ptr [0x4cf110]
        cmp ecx, 2
        jae a
        or byte ptr [esi+2], 0x80
    a:  cmp ecx, 0xfd
        jbe b
        or byte ptr [esi+2], 0x20
    b:  mov ecx, dword ptr [0x4cf114]
        cmp ecx, 2
        jae c
        or byte ptr [esi+2], 0x10
    c:  cmp ecx, 0xfd
        jbe e
        or byte ptr [esi+2], 0x40
    e:  jmp 0x40e120"""))
    d[off(0x40e0e3):off(0x40e0e3) + len(old)] = b"\xe9" + struct.pack("<i", C_DIR - (0x40e0e3 + 5)) + b"\x90" * (len(old) - 5)
    patch(0x40e093, "03", "02")                  # slot a8: or [esi+3],dl -> or [esi+2],dl
    patch(0x4866b4, "0001", "0100")              # slot a8 bit 0x100 (disabled) -> 0x01
    patch(0x4866ba, "0000", "0800")              # slot ab bit 0 -> 0x08 (book)
    return bytes(d), len(blob)

if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    s = importlib.util.spec_from_file_location("bvm", os.path.join(here, "build_video_menu.py"))
    m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
    src = open(sys.argv[1], "rb").read()
    assert hashlib.sha256(src).hexdigest() == m.BASE_SHA
    out, n = apply(m.build(src)); open(sys.argv[2], "wb").write(out); print("wrote", sys.argv[2], "xi bytes", n)
