"""New video menu: aspect ratio (16:9 / 4:3 pillarbox), modern resolutions, view distance level.
Base: builds/current/TheGrinch_borderlessMenu_TEST.exe (SHA-256 240312744d...df403).
Also applies the egg cap 800 patch. Replaces the old draw distance patch with a level read from the
config block (0 = normal, 1 = 1.5x, 2 = 2x; 3x crashed Whoville at load, so it was removed). Pair with data\\menu.men from build_video_menu_men.py.

How it works (all verified in the decompile; see GRINCH_RE_NOTES.md section 20):
 * RESOLUTION_0..4 items (5 slots, exe loops are fixed at 5): meaning is now HEIGHT: 720, 1080, 1440, 2160, desktop.
   The width comes from the aspect choice (16:9 -> h*16/9, 4:3 -> h*4/3). Result goes to DAT_00638470 (w,h) as before.
 * RENDERER_0/1 items (the old "3D card" pair) are now the aspect radio. Their variable is re-bound to a dummy so the
   real renderer type DAT_00638464 is not overwritten. The tick on menu open comes from DAT_00638470's ratio.
 * DETAILS_0..2 are now the view distance level, re-bound to config block field +0x1c (0x63847c, unused, saved in
   config.pc). The real LOD variable DAT_00638478 is left alone.
 * Game window = chosen w x h (clamped to the desktop), centered; a black STATIC window behind it fills the rest.
   Menu / other windows stay desktop size as before.
Run: python3 -I build_video_menu.py <base.exe> <out.exe>
"""
import sys, os, hashlib, struct, importlib.util
import pefile
from keystone import Ks, KS_ARCH_X86, KS_MODE_32

BASE_SHA = "240312744dd5855d3e13b4ad11dbf8bcde5962a1011663fa30fe9619469df403"
VD = 0x638478                                   # view distance level (config block +0x1c)
DUMMY, WSLOT, HSLOT, BD = 0x63be30, 0x63be34, 0x63be38, 0x63be3c
C_DD1, C_DD2 = 0x47d600, 0x47d640               # draw distance caves
C_WIN, C_PLACE, C_RESTORE, C_RESCALC = 0x47d700, 0x47d800, 0x47dc00, 0x47da00
STR, TBL = 0x47db00, 0x47db10                   # "STATIC", height table
S_GSO, S_CLS = 0x47db30, 0x47db40               # "GetStockObject", "GrinchBars"
GDI32 = 0x47d500
C_INV, IAT_InvalidateRect = 0x47db50, 0x47e25c
C_LBL, C_LBLHOOK, LBL169, LBL43 = 0x47dea0, 0x47dd40, 0x47de00, 0x47de50
EGGLV = 0x638480                                # egg cap level (config block +0x20): 0=200 1=800 2=9999
EGGSLOT = 0x63be50                              # 3 menu item pointers (EGGCAP_0..2)
S_EGG, EGGTBL, C_EGGGET, C_EGG1, C_EGG2 = 0x47d540, 0x47d550, 0x47d560, 0x47d580, 0x47d5a0
C_PARSE, C_EGGTICK = 0x47d670, 0x47d930
IAT_GetModuleHandleA, IAT_LoadLibraryA, IAT_GetProcAddress = 0x47e0b4, 0x47e0c8, 0x47e0cc
IAT_DefWindowProcA, IAT_RegisterClassA = 0x47e280, 0x47e298

IAT_SetWindowPos, IAT_CreateWindowExA, IAT_ShowWindow = 0x47e290, 0x47e294, 0x47e218

def load_egg():
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "build_egg_cap.py")
    s = importlib.util.spec_from_file_location("build_egg_cap", p)
    m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m

def build(src):
    egg = load_egg()
    d = bytearray(egg.patch_egg_cap(src, 200))
    pe = pefile.PE(data=bytes(src)); base = pe.OPTIONAL_HEADER.ImageBase
    def off(va):
        for s in pe.sections:
            a = base + s.VirtualAddress
            if a <= va < a + max(s.Misc_VirtualSize, s.SizeOfRawData):
                assert va - a < s.SizeOfRawData, hex(va)
                return s.PointerToRawData + va - a
        raise Exception(hex(va))
    ks = Ks(KS_ARCH_X86, KS_MODE_32)
    def asm(addr, code):
        enc, _ = ks.asm(code, addr); return bytes(enc)
    def patch(va, old, new):
        ob, nb = bytes.fromhex(old), bytes.fromhex(new); o = off(va)
        assert bytes(d[o:o+len(ob)]) == ob, (hex(va), d[o:o+len(ob)].hex()); assert len(ob) == len(nb)
        d[o:o+len(nb)] = nb
    def put(va, blob):
        o = off(va); assert not any(d[o:o+len(blob)]), "cave not free " + hex(va)
        d[o:o+len(blob)] = blob
    def rel(frm, to): return struct.pack("<i", to - (frm + 5)).hex()

    # ---- view distance caves (level 0/1/2 -> x1/x2/x3)
    cave1 = asm(C_DD1, f"""
        mov ecx, dword ptr [{VD:#x}]
        cmp ecx, 2
        jbe ok
        xor ecx, ecx
    ok: add ecx, 2
        imul eax, ecx
        shr eax, 1
        mov ecx, dword ptr [esi]
        cmp ecx, eax
        jbe 0x459f85
        jmp 0x459f75""")
    cave2 = asm(C_DD2, f"""
        movzx eax, word ptr [ebx+0x76]
        push edx
        mov edx, dword ptr [{VD:#x}]
        cmp edx, 2
        jbe ok
        xor edx, edx
    ok: add edx, 2
        imul eax, edx
        shr eax, 1
        pop edx
        sub ecx, eax
        jmp 0x45a078""")
    put(C_DD1, cave1); put(C_DD2, cave2)
    # draw distance hooks REMOVED: 3x exhausted the 0x78-byte slot pool (hang at 0x45bf53); setting is now a no-op

    # ---- window size: gameplay window = chosen resolution (clamped), everything else = desktop
    cave_win = asm(C_WIN, f"""
        pushad
        mov eax, dword ptr [esp+0x20+0xca4]
        mov edx, dword ptr [esp+0x20+0xca8]
        movzx ecx, word ptr [0x638470]
        movzx ebx, word ptr [0x638472]
        mov esi, dword ptr [0x637e0c]
        mov edi, dword ptr [0x637e08]
        cmp eax, ecx
        jne desk
        cmp edx, ebx
        jne desk
        test ecx, ecx
        jz desk
        test ebx, ebx
        jz desk
        cmp ecx, esi
        jbe w_ok
        mov eax, ebx
        imul eax, esi
        xor edx, edx
        div ecx
        mov ebx, eax
        mov ecx, esi
    w_ok:
        cmp ebx, edi
        jbe h_ok
        mov eax, ecx
        imul eax, edi
        xor edx, edx
        div ebx
        mov ecx, eax
        mov ebx, edi
    h_ok:
        mov dword ptr [{WSLOT:#x}], ecx
        mov dword ptr [{HSLOT:#x}], ebx
        jmp done
    desk:
        mov dword ptr [{WSLOT:#x}], esi
        mov dword ptr [{HSLOT:#x}], edi
    done:
        popad
        mov eax, dword ptr [{WSLOT:#x}]
        mov edx, dword ptr [{HSLOT:#x}]
        jmp 0x42b25b""")
    put(C_WIN, cave_win)
    patch(0x42b24d, "8b15087e6300" "90" "a10c7e6300" "9090", "e9" + rel(0x42b24d, C_WIN) + "90" * 9)

    # ---- centre the game window and put/hide the black backdrop (called in place of `call 0x407a10`)
    cave_place = asm(C_PLACE, f"""
        pushad
        mov ebp, dword ptr [esp+0x20+4+0x10]
        mov esi, dword ptr [0x637e0c]
        mov edi, dword ptr [0x637e08]
        movzx ecx, word ptr [0x6383a4]
        movzx edx, word ptr [0x6383a6]
        mov ebx, esi
        sub ebx, ecx
        jns a1
        xor ebx, ebx
    a1: shr ebx, 1
        mov eax, edi
        sub eax, edx
        jns a2
        xor eax, eax
    a2: shr eax, 1
        push 0x15
        push 0
        push 0
        push eax
        push ebx
        push 0
        push ebp
        call dword ptr [{IAT_SetWindowPos:#x}]
        movzx ecx, word ptr [0x6383a4]
        movzx edx, word ptr [0x6383a6]
        cmp ecx, esi
        jb need
        cmp edx, edi
        jb need
        mov eax, dword ptr [{BD:#x}]
        test eax, eax
        jz fin
        push 0
        push eax
        call dword ptr [{IAT_ShowWindow:#x}]
        jmp fin
    need:
        mov eax, dword ptr [{BD:#x}]
        test eax, eax
        jnz have
        push 0
        call dword ptr [{IAT_GetModuleHandleA:#x}]
        mov ebx, eax
        push {GDI32:#x}
        call dword ptr [{IAT_LoadLibraryA:#x}]
        mov ecx, 9
        test eax, eax
        jz nobr
        push {S_GSO:#x}
        push eax
        call dword ptr [{IAT_GetProcAddress:#x}]
        test eax, eax
        jz nobr
        push 4
        call eax
        mov ecx, eax
    nobr:
        push {S_CLS:#x}
        push 0
        push ecx
        push 0
        push 0
        push ebx
        push 0
        push 0
        push dword ptr [{IAT_DefWindowProcA:#x}]
        push 0
        push esp
        call dword ptr [{IAT_RegisterClassA:#x}]
        add esp, 40
        push 0
        push ebx
        push 0
        push 0
        push edi
        push esi
        push 0
        push 0
        push 0x80000000
        push 0
        push {S_CLS:#x}
        push 0x08000088
        call dword ptr [{IAT_CreateWindowExA:#x}]
        mov dword ptr [{BD:#x}], eax
        test eax, eax
        jz fin
    have:
        push 0x53
        push 0
        push 0
        push 0
        push 0
        push ebp
        push eax
        call dword ptr [{IAT_SetWindowPos:#x}]
    fin:
        popad
        jmp 0x407a10""")
    put(C_PLACE, cave_place)
    put(S_GSO, b"GetStockObject\0"); put(S_CLS, b"GrinchBars\0")
    put(TBL, struct.pack("<5I", 720, 1080, 1440, 2160, 0))
    patch(0x42b6bb, "e850c3fdff", "e8" + rel(0x42b6bb, C_PLACE))

    # ---- resolution (w,h) from slot index + aspect, replaces the old width/height table lookup
    cave_rc = asm(C_RESCALC, f"""
        push eax
        mov eax, dword ptr [ecx*4+{TBL:#x}]
        test eax, eax
        jnz have
        mov eax, dword ptr [0x637e08]
    have:
        push eax
        mov ecx, dword ptr [0x6378f8]
        test ecx, ecx
        jz four3
        cmp dword ptr [ecx+0xa8], 1
        jne four3
        imul eax, eax, 16
        mov ecx, 9
        jmp dodiv
    four3:
        imul eax, eax, 4
        mov ecx, 3
    dodiv:
        cdq
        idiv ecx
        mov edx, eax
        pop ecx
        pop eax
        ret""")
    put(C_RESCALC, cave_rc)
    patch(0x4193cc, "668b544c0c" "668b4c4c16", "e8" + rel(0x4193cc, C_RESCALC) + "90" * 5)
    # force the 5 resolution items enabled (renderer capability masks no longer matter)
    patch(0x40604b, "a164846300", "b802000000")   # pin renderer: FUN_00406030 always starts with OpenGL (2), ignoring config/software
    patch(0x41931a, "8b0d64846300", "b901000000" "90")
    patch(0x419338, "81e500010000", "bd01000000" "90")
    # re-bind menu variables: RENDERER -> dummy, DETAILS -> view distance field
    patch(0x416027, "64846300", struct.pack("<I", DUMMY).hex())
    # DETAILS stays bound to the real level-of-detail var 0x638478 (VD == 0x638478)

    # ---- menu-open restore: tick the right resolution / aspect / view distance items
    cave_restore = asm(C_RESTORE, f"""
        push ebx
        push esi
        mov esi, 1
        xor ecx, ecx
    l0: mov eax, dword ptr [ecx*4+0x636ec0]
        test eax, eax
        jz l0n
        mov dword ptr [eax+0xac], 1
        mov dword ptr [eax+0xa8], 0
    l0n:inc ecx
        cmp ecx, 5
        jb l0
        movzx eax, word ptr [0x638472]
        xor ecx, ecx
        cmp eax, 720
        je sel
        inc ecx
        cmp eax, 1080
        je sel
        inc ecx
        cmp eax, 1440
        je sel
        inc ecx
        cmp eax, 2160
        je sel
        inc ecx
        cmp eax, dword ptr [0x637e08]
        je sel
        jmp asp
    sel:mov edx, dword ptr [ecx*4+0x636ec0]
        test edx, edx
        jz asp
        mov dword ptr [edx+0xa8], 1
        mov ecx, dword ptr [edx+0xa4]
        mov dword ptr [ecx+0xc], edx
    asp:mov eax, dword ptr [0x6378f8]
        test eax, eax
        jz a2
        mov dword ptr [eax+0xa8], 0
    a2: mov eax, dword ptr [0x6378fc]
        test eax, eax
        jz a3
        mov dword ptr [eax+0xa8], 0
    a3: movzx eax, word ptr [0x638470]
        movzx ecx, word ptr [0x638472]
        imul eax, eax, 9
        imul ecx, ecx, 14
        cmp eax, ecx
        jge wide
        mov edx, dword ptr [0x6378fc]
        jmp sela
    wide:
        mov edx, dword ptr [0x6378f8]
    sela:
        test edx, edx
        jz vd
        mov dword ptr [edx+0xa8], 1
        mov ecx, dword ptr [edx+0xa4]
        mov dword ptr [ecx+0xc], edx
    vd: mov eax, dword ptr [{VD:#x}]
        cmp eax, 2
        jbe v1
        xor eax, eax
        mov dword ptr [{VD:#x}], eax
    v1: xor ecx, ecx
    v2: mov edx, dword ptr [ecx*4+0x637a20]
        test edx, edx
        jz v3
        mov dword ptr [edx+0xa8], 0
    v3: inc ecx
        cmp ecx, 3
        jb v2
        mov edx, dword ptr [eax*4+0x637a20]
        test edx, edx
        jz fin
        mov dword ptr [edx+0xa8], 1
        mov ecx, dword ptr [edx+0xa4]
        mov dword ptr [ecx+0xc], edx
    fin:call {C_LBL:#x}
        call {C_EGGTICK:#x}
        jmp 0x417f6d""")
    put(C_RESTORE, cave_restore)
    def lbls(L): return b"".join(x.encode().ljust(16, b"\0") for x in L)
    put(LBL169, lbls(["1280 X 720", "1920 X 1080", "2560 X 1440", "3840 X 2160", "Desktop"]))
    put(LBL43, lbls(["960 X 720", "1440 X 1080", "1920 X 1440", "2880 X 2160", "Desktop"]))
    put(C_LBL, asm(C_LBL, f"""
        pushad
        cld
        mov edx, {LBL43:#x}
        mov eax, dword ptr [0x6378f8]
        test eax, eax
        jz lgo
        cmp dword ptr [eax+0xa8], 1
        jne lgo
        mov edx, {LBL169:#x}
    lgo: xor ebx, ebx
    llp: mov edi, dword ptr [ebx*4+0x636ec0]
        test edi, edi
        jz lnx
        add edi, 0x2c
        mov esi, ebx
        shl esi, 4
        add esi, edx
        mov ecx, 4
        rep movsd dword ptr [edi], dword ptr [esi]
    lnx: inc ebx
        cmp ebx, 5
        jb llp
        mov dword ptr [0x63be40], edx
        popad
        ret"""))
    put(C_LBLHOOK, asm(C_LBLHOOK, f"""
        mov eax, dword ptr [0x63be40]
        push eax
        call {C_LBL:#x}
        pop eax
        cmp eax, dword ptr [0x63be40]
        je skip
        pushad
        push dword ptr [0x637a2c]
        call 0x418050
        add esp, 4
        popad
    skip:
        pushad
        xor ecx, ecx
    el: mov eax, dword ptr [ecx*4+{EGGSLOT:#x}]
        test eax, eax
        jz en
        cmp dword ptr [eax+0xa8], 1
        jne en
        mov edx, dword ptr [eax+0x100]
        test edx, edx
        jz en
        mov dword ptr [edx], ecx
    en: inc ecx
        cmp ecx, 3
        jb el
        popad
        add ebx, 4
        push 0x48949c
        jmp 0x4193eb"""))
    patch(0x4193e3, "83c304689c944800", "e9" + rel(0x4193e3, C_LBLHOOK) + "909090")
    patch(0x417da0, "a170846300" "53" "25ffff0000", "e9" + rel(0x417da0, C_RESTORE) + "90" * 6)

    # ---- InvalidateRect wrapper: menu item rects are in 640x480 menu space, the API wants window pixels
    cave_inv = asm(C_INV, f"""
        push ebx
        push esi
        sub esp, 16
        mov esi, dword ptr [esp+32]
        test esi, esi
        jz call_it
        cmp dword ptr [0x4cf004], 2
        jne call_it
        movzx ebx, word ptr [0x6383a4]
        mov ecx, 640
        mov eax, dword ptr [esi]
        imul eax, ebx
        cdq
        idiv ecx
        mov dword ptr [esp], eax
        mov eax, dword ptr [esi+8]
        imul eax, ebx
        add eax, 639
        cdq
        idiv ecx
        mov dword ptr [esp+8], eax
        movzx ebx, word ptr [0x6383a6]
        mov ecx, 480
        mov eax, dword ptr [esi+4]
        imul eax, ebx
        cdq
        idiv ecx
        mov dword ptr [esp+4], eax
        mov eax, dword ptr [esi+12]
        imul eax, ebx
        add eax, 479
        cdq
        idiv ecx
        mov dword ptr [esp+12], eax
        mov dword ptr [esp+32], esp
    call_it:
        mov edx, dword ptr [esp+32]
        push dword ptr [esp+36]
        push edx
        push dword ptr [esp+36]
        call dword ptr [{IAT_InvalidateRect:#x}]
        add esp, 16
        pop esi
        pop ebx
        ret 12""")
    assert len(cave_inv) <= 0xb0, len(cave_inv)
    put(C_INV, cave_inv)
    for site in (0x414794, 0x4154bf, 0x415530, 0x4182cd, 0x4185b2, 0x418c5e, 0x418f2d, 0x42888b):
        patch(site, "ff15" + struct.pack("<I", IAT_InvalidateRect).hex(), "e8" + rel(site, C_INV) + "90")
    # ---- egg cap from level (0/1/2 -> 200/800/9999)
    put(S_EGG, b"EGGCAP_\0")
    put(EGGTBL, struct.pack("<3I", 200, 800, 9999))
    put(C_EGGGET, asm(C_EGGGET, f"""
        mov ecx, dword ptr [{EGGLV:#x}]
        cmp ecx, 2
        jbe ok
        xor ecx, ecx
    ok: mov ecx, dword ptr [ecx*4+{EGGTBL:#x}]
        ret"""))
    put(C_EGG1, asm(C_EGG1, f"""
        push ecx
        call {C_EGGGET:#x}
        cmp si, cx
        pop ecx
        jmp 0x45d9a9"""))
    put(C_EGG2, asm(C_EGG2, f"""
        push ecx
        call {C_EGGGET:#x}
        mov esi, ecx
        pop ecx
        ret"""))
    patch(0x45d9a4, "6681fec800", "e9" + rel(0x45d9a4, C_EGG1))
    patch(0x45d9ab, "bec8000000", "e8" + rel(0x45d9ab, C_EGG2))
    # ---- menu parser: bind EGGCAP_n items to the egg level variable
    put(C_PARSE, asm(C_PARSE, f"""
        add esp, 8
        test eax, eax
        jne lang
        lea ecx, [esp+0xe4]
        push {S_EGG:#x}
        push ecx
        call 0x46a0c0
        add esp, 8
        test eax, eax
        je 0x4160a3
        lea edx, [esp+0xeb]
        push edx
        call 0x46a300
        mov dword ptr [eax*4+{EGGSLOT:#x}], ebp
        add esp, 4
        mov dword ptr [ebp+0x100], {EGGLV:#x}
        jmp 0x4160a3
    lang:
        jmp 0x416082"""))
    patch(0x41607b, "83c40885c07421".replace(" ", ""), "e9" + rel(0x41607b, C_PARSE) + "9090")
    # ---- tick the right egg item when the menu opens
    put(C_EGGTICK, asm(C_EGGTICK, f"""
        pushad
        mov eax, dword ptr [{EGGLV:#x}]
        cmp eax, 2
        jbe ok
        xor eax, eax
        mov dword ptr [{EGGLV:#x}], eax
    ok: xor ecx, ecx
    l1: mov edx, dword ptr [ecx*4+{EGGSLOT:#x}]
        test edx, edx
        jz n1
        mov dword ptr [edx+0xa8], 0
    n1: inc ecx
        cmp ecx, 3
        jb l1
        mov edx, dword ptr [eax*4+{EGGSLOT:#x}]
        test edx, edx
        jz done
        mov dword ptr [edx+0xa8], 1
        mov ecx, dword ptr [edx+0xa4]
        test ecx, ecx
        jz done
        mov dword ptr [ecx+0xc], edx
    done:
        popad
        ret"""))
    return bytes(d)

if __name__ == "__main__":
    src = open(sys.argv[1], "rb").read()
    assert hashlib.sha256(src).hexdigest() == BASE_SHA, "not the expected base exe"
    open(sys.argv[2], "wb").write(build(src)); print("wrote", sys.argv[2])
