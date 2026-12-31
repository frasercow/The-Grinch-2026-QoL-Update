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
C_XI, TBL, C_VEC, C_DIR, C_DAX, C_VT = 0x47deea, 0x47d250, 0x47d983, 0x47d786, 0x47dd9b, 0x47d6bf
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
    # Stick -> (x,y): analog with a radial deadzone and a speed curve. |stick| < DZ -> (0,0); then magnitude ramps linearly from MINV (just past the
    # deadzone) to full at KNEE (70% of max deflection) and stays full beyond; direction is the true (free) stick angle. The game's own locomotion
    # scales movement speed and animation phase by sqrt(x^2+y^2) (FUN_0044ec40), so this gives a slower run animation at partial deflection.
    # The game's analog branch (FUN_0045b5a0, huge dead zone) is bypassed: direction bits are set for any non-zero stick (C_DIR) and the digital
    # branch (patched at 0x45b98e, cave C_DAX) takes its axis values straight from the packet bytes instead of forcing +-127.
    DZ, KNEE, MINV = 9000, 0.70, 0.18
    F0 = 0x47da88
    put(F0, struct.pack("<5f", float(DZ), 1.0 / (KNEE * 32767 - DZ), MINV, 1.0 - MINV, 127.0))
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
        jb {C_VT:#x}
        fld st(0)
        fsub dword ptr [{F0:#x}]
        fmul dword ptr [{F0+4:#x}]
        fld1
        fcomp st(1)
        fnstsw ax
        sahf
        ja lt1
        fstp st(0)
        fld1
    lt1: fmul dword ptr [{F0+12:#x}]
        fadd dword ptr [{F0+8:#x}]
        fmul dword ptr [{F0+16:#x}]
        fdiv st(0), st(1)
        fxch st(1)
        fstp st(0)
        fmul st(1), st(0)
        fmulp st(2), st(0)
        jmp {C_VT+14:#x}"""))
    _z = asm(C_VT, """
    zero: fstp st(0)
        fstp st(0)
        fstp st(0)
        xor eax, eax
        xor edx, edx
        add esp, 12
        ret
        fistp dword ptr [esp+4]
        fistp dword ptr [esp]
        mov eax, dword ptr [esp]
        mov edx, dword ptr [esp+4]
        neg edx
        add esp, 12
        ret""")
    assert _z.index(b"\xdb\x5c\x24\x04") == 14, _z.hex(); put(C_VT, _z)
    # digital-branch axis cave: analog axis from packet bytes (type 0x73 only); where the analog axis is 0 the ORIGINAL forced +-127/128 from the direction bits (keyboard / D-pad) is used
    put(C_DAX, asm(C_DAX, f"""
        mov al, byte ptr [ebp+1]
        and al, 0x7f
        cmp al, 0x73
        jne dig
        mov al, byte ptr [ebp+6]
        sub al, 0x80
        mov byte ptr [esi+0xc], al
        movzx eax, byte ptr [ebp+7]
        neg eax
        add eax, 0x80
        cmp eax, 127
        jle ok
        mov eax, 127
    ok: mov byte ptr [esi+0xd], al
    done: jmp 0x45b9c8
    dig: mov al, 0x80
        test edi, 0x8000
        jnz sx
        xor eax, eax
        test edi, 0x2000
        jz sx
        mov al, 0x7f
    sx: mov byte ptr [esi+0xc], al
        mov al, 0x7f
        test edi, 0x1000
        jnz sy
        mov al, 0x80
        test edi, 0x4000
        jnz sy
        xor eax, eax
    sy: mov byte ptr [esi+0xd], al
        jmp done"""))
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
    # Direction bits (digital 8-way flags the game's climbing / ledge-drop code reads) come from sectors of the stick angle, not from "any non-zero
    # component": a component sets its bit only when it is >= tan(22.5deg) ~ 2/5 of the other one (so pure left/right/up/down stay pure). Axes stay analog.
    put(C_DIR, asm(C_DIR, """
        push eax
        push ebx
        push edx
        push edi
        mov eax, dword ptr [0x4cf110]
        sub eax, 0x80
        mov edx, dword ptr [0x4cf114]
        sub edx, 0x80
        mov ebx, eax
        neg ebx
        cmovl ebx, eax
        mov ecx, edx
        neg ecx
        cmovl ecx, edx
        test ebx, ebx
        jz vert
        lea edi, [ebx+ebx*4]
        sub edi, ecx
        sub edi, ecx
        jl vert
        test eax, eax
        js lft
        or byte ptr [esi+2], 0x20
        jmp vert
    lft: or byte ptr [esi+2], 0x80
    vert: test ecx, ecx
        jz fin
        lea edi, [ecx+ecx*4]
        sub edi, ebx
        sub edi, ebx
        jl fin
        test edx, edx
        js upb
        or byte ptr [esi+2], 0x40
        jmp fin
    upb: or byte ptr [esi+2], 0x10
    fin: pop edi
        pop edx
        pop ebx
        pop eax
        jmp 0x40e120"""))
    d[off(0x40e0e3):off(0x40e0e3) + len(old)] = b"\xe9" + struct.pack("<i", C_DIR - (0x40e0e3 + 5)) + b"\x90" * (len(old) - 5)
    # digital branch of FUN_0045b720: forced +-127 axes (0x45b98e..0x45b9c7) -> cave reading the packet
    o = off(0x45b98e); blk = bytes(d[o:o + 58]); assert blk[:2].hex() == "b080" and blk[-4:].hex() == "c6460d00", blk.hex()
    d[o:o + 58] = b"\xe9" + struct.pack("<i", C_DAX - (0x45b98e + 5)) + b"\x90" * 53
    # run/walk threshold (mag < 0x78 -> slow walk animation): lower to 8 so the run animation plays at any deflection above the dead zone
    patch(0x4496cf, "83f878", "83f808"); patch(0x45036b, "83ff78", "83ff08"); patch(0x4503ca, "6683ff78", "6683ff08")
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
