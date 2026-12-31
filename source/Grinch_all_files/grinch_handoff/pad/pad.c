/* Pad module for The Grinch (2000-11-08 build): XInput + native DualSense, vibration, live button prompts, DPI awareness.
 * Freestanding 32-bit code, no libc, no SSE. Linked at fixed addresses by scripts/build_pad.py into two new sections
 * (.gtxt = code, .gdat = data). The exe has no relocations and always loads at 0x400000, so absolute addresses are safe.
 *
 * The stick/button code used for the Xbox pad (cave C_XI) is NOT changed: pad_get() has the same signature as XInputGetState,
 * and a DualSense is presented to it as an XINPUT_STATE, so both pads share the same dead zone, curve and bindings. */
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef short s16; typedef int s32;
#define STD __attribute__((stdcall))
#define CDECL __attribute__((cdecl))
#define IAT(a, ret, ...) (*(ret (STD **)(__VA_ARGS__))(a))
#define LoadLibraryA_    IAT(0x47e0c8, void *, const char *)
#define GetProcAddress_  IAT(0x47e0cc, void *, void *, const char *)
#define Sleep_           IAT(0x47e0e8, void, u32)
#define GetTickCount_    IAT(0x47e158, u32, void)
#define GetLastError_    IAT(0x47e0bc, u32, void)
#define CreateFileA_     IAT(0x47e100, void *, const char *, u32, u32, void *, u32, u32, void *)
#define CloseHandle_     IAT(0x47e17c, s32, void *)
#define ReadFile_        IAT(0x47e104, s32, void *, void *, u32, u32 *, void *)
#define WriteFile_       IAT(0x47e198, s32, void *, const void *, u32, u32 *, void *)
#define GetKeyNameTextA_ IAT(0x47e21c, s32, s32, char *, s32)
#define game_strlwr      ((char *(CDECL *)(char *))0x47ce90)
/* game memory */
#define G8(a)  (*(volatile u8 *)(a))
#define G16(a) (*(volatile s16 *)(a))
#define G32(a) (*(volatile u32 *)(a))
#define GP(a)  (*(u8 *volatile *)(a))
#define PLAYER_BLOCK 0x638450           /* -> save block: +0x58 eggs, +0x5a gifts */
#define ACTIVE_ENT   0x4d10b0           /* -> entity being played: +0x3c health (0x78 = full) */
#define GAME_STATE   0x4cf004           /* 1 = gameplay loop */
#define KEYS         0x637f60           /* DirectInput key array, 0x80 = down */
#define JOY_SLOTS    0x6384a0           /* action slot -> button index */
#define VIB          0x4d14e0           /* pad 0 rumble sequencer: +4 frames, +5 strength, +6 fade length, +7 small out, +8 big out, +9 var */
#define SLOT_ACTION  5
#define DZ 9000

typedef struct { u32 pkt; u16 btn; u8 lt, rt; s16 lx, ly, rx, ry; } XSTATE;
typedef struct { u32 a, b, off, offh; void *ev; } OVL;

static const u32 MAP[12] = {0x10000, 0x2000, 0x1000, 0x4000, 0x8000, 0x20000, 0x100, 0x200, 0x20, 0x40, 0x80, 0x10}; /* same as build_xinput.MAP */
static const char *const NAME_XB[12] = {"LT", "B", "A", "X", "Y", "RT", "LB", "RB", "Back", "LS", "RS", "Start"};
static const char *const NAME_PS[12] = {"L2", "Circle", "Cross", "Square", "Triangle", "R2", "L1", "R1", "Create", "L3", "R3", "Options"};
static const char *const NAME_DIR[4] = {"Left", "Right", "Up", "Down"};
static const u8 ACT2SLOT[10] = {3, 5, 1, 2, 4, 6, 0, 7, 8, 11};      /* help-text action number -> joystick slot */

/* state shared between the game thread and the worker thread (single aligned words, no locks needed) */
static volatile s32 ds_ok;              /* DualSense connected and sending reports */
static volatile u32 ds_btn, ds_axes, ds_trig;
static volatile u32 want_big, want_small, last_game_tick;
static volatile s32 xi_idx = -1;        /* XInput pad in use, -1 = none */
static volatile s32 pad_kind;           /* 0 = Xbox/XInput, 1 = PlayStation */
static s32 inited, use_pad = -1, prompt_was_pad;
s32 help_action = -1;                   /* written by the asm stub */
static u32 prev_tick, prev_btn; static s32 prev_hp, prev_gifts, prev_eggs; static u8 *prev_ent, *prev_blk;
static u32 (STD *xi_get)(u32, XSTATE *); static u32 (STD *xi_set)(u32, u16 *);
static void *(STD *pCreateThread)(void *, u32, void *, void *, u32, u32 *);
static void *(STD *pCreateEventA)(void *, s32, s32, const char *);
static u32 (STD *pWait)(void *, u32); static s32 (STD *pOvr)(void *, void *, u32 *, s32); static s32 (STD *pCancelIo)(void *);
static void (STD *pHidGuid)(void *); static s32 (STD *pGetFeat)(void *, void *, u32);
static s32 (STD *pPrep)(void *, void **); static s32 (STD *pFreePrep)(void *); static s32 (STD *pCaps)(void *, void *);
static void *(STD *pDevs)(void *, void *, void *, u32); static s32 (STD *pEnum)(void *, void *, void *, u32, void *);
static s32 (STD *pDetail)(void *, void *, void *, u32, u32 *, void *); static s32 (STD *pDestroy)(void *);
static void *hd; static s32 hd_bt, hd_v2; static u32 inlen, outlen, outseq;
static OVL ovr, ovw; static u8 rbuf[1024], wbuf[1024], caps[64];
static struct { u32 cb; char path[600]; } det;

static void zero(void *p, u32 n) { volatile u8 *b = p; while (n--) *b++ = 0; }
static void copy(char *d, const char *s) { while ((*d++ = *s++)) ; }

/* ---------------------------------------------------------------- DualSense (worker thread only) */
static u32 crc32(u32 c, const u8 *p, u32 n) {
    while (n--) { c ^= *p++; for (s32 k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & -(c & 1)); }
    return c;
}
static u32 face(u8 a, u8 b) {
    static const u8 HAT[8] = {1, 9, 8, 10, 2, 6, 4, 5};              /* up, up-right, right ... -> XInput dpad bits */
    u32 r = (a & 15) < 8 ? HAT[a & 15] : 0;
    if (a & 0x10) r |= 0x4000;  if (a & 0x20) r |= 0x1000;  if (a & 0x40) r |= 0x2000;  if (a & 0x80) r |= 0x8000;
    if (b & 0x01) r |= 0x100;   if (b & 0x02) r |= 0x200;   if (b & 0x10) r |= 0x20;    if (b & 0x20) r |= 0x10;
    if (b & 0x40) r |= 0x40;    if (b & 0x80) r |= 0x80;
    return r;
}
static void parse(const u8 *r, u32 n) {
    const u8 *p; u8 a, b, l2, r2;
    if (r[0] == 0x31 && n >= 12) p = r + 2;                          /* Bluetooth, full report */
    else if (r[0] == 0x01 && !hd_bt && n >= 11) p = r + 1;           /* USB */
    else if (r[0] == 0x01 && hd_bt && n >= 10) {                     /* Bluetooth, simple report */
        p = r + 1; a = p[4]; b = p[5]; l2 = p[7]; r2 = p[8]; goto put;
    } else return;
    l2 = p[4]; r2 = p[5]; a = p[7]; b = p[8];
put:
    ds_axes = p[0] | p[1] << 8; ds_trig = l2 | r2 << 8; ds_btn = face(a, b); ds_ok = 1;
}
static void ds_close(void) {
    ds_ok = 0;
    if (hd) { u32 n; pCancelIo(hd); pOvr(hd, &ovr, &n, 1); CloseHandle_(hd); hd = 0; }
}
static void ds_rumble(u8 big, u8 small) {
    u8 *c; u32 n = 48;
    if (!hd || !outlen) return;
    zero(wbuf, sizeof wbuf);
    if (hd_bt) { wbuf[0] = 0x31; wbuf[1] = (u8)(outseq << 4); outseq = (outseq + 1) & 15; wbuf[2] = 0x10; c = wbuf + 3; n = 78; }
    else { wbuf[0] = 0x02; c = wbuf + 1; }
    c[0] = hd_v2 ? 0x02 : 0x03; c[2] = small; c[3] = big; if (hd_v2) c[38] = 0x04;
    if (hd_bt) {
        static const u8 seed = 0xA2; u32 k = ~crc32(crc32(0xFFFFFFFFu, &seed, 1), wbuf, 74);
        wbuf[74] = (u8)k; wbuf[75] = (u8)(k >> 8); wbuf[76] = (u8)(k >> 16); wbuf[77] = (u8)(k >> 24);
    }
    if (n < outlen) n = outlen;                                      /* Windows wants the longest report length */
    if (n > sizeof wbuf) return;
    { void *e = ovw.ev; zero(&ovw, sizeof ovw); ovw.ev = e; }
    if (!WriteFile_(hd, wbuf, n, 0, &ovw)) {
        if (GetLastError_() != 997) return;
        if (pWait(ovw.ev, 100)) pCancelIo(hd);
        pOvr(hd, &ovw, &n, 1);
    }
}
static s32 has(const char *s, const char *sub) {                     /* sub must be lower case */
    for (; *s; s++) { const char *a = s, *b = sub; while (*b && (*a == *b || (*a >= 'A' && *a <= 'Z' && *a + 32 == *b))) a++, b++; if (!*b) return 1; }
    return 0;
}
static void ds_scan(void) {
    u8 guid[16]; u32 ifd[7], n; void *set;
    pHidGuid(guid); set = pDevs(guid, 0, 0, 0x12);
    if (set == (void *)-1) return;
    for (u32 i = 0; i < 256 && !hd; i++) {
        void *h, *pp = 0; s32 edge;
        zero(ifd, sizeof ifd); ifd[0] = sizeof ifd;
        if (!pEnum(set, 0, guid, i, ifd)) break;
        det.cb = 5;
        if (!pDetail(set, ifd, &det, sizeof det, 0, 0)) continue;
        if (!has(det.path, "054c")) continue;                        /* Sony only: no other device is ever opened */
        edge = has(det.path, "0df2");
        if (!edge && !has(det.path, "0ce6")) continue;
        h = CreateFileA_(det.path, 0xC0000000u, 3, 0, 3, 0x40000000u, 0);
        if (h == (void *)-1) continue;
        zero(caps, sizeof caps);
        if (pPrep(h, &pp)) { pCaps(pp, caps); pFreePrep(pp); }
        inlen = *(u16 *)(caps + 4); outlen = *(u16 *)(caps + 6); n = *(u16 *)(caps + 8);
        if (caps[0] != 5 || caps[2] != 1 || inlen < 10 || inlen > sizeof rbuf) { CloseHandle_(h); continue; }
        hd_bt = inlen != 64;
        if (n < 64) n = 64; if (n > sizeof wbuf) n = sizeof wbuf;
        zero(wbuf, sizeof wbuf); wbuf[0] = 0x05; pGetFeat(h, wbuf, n); /* Bluetooth: switches the pad to full reports */
        zero(wbuf, sizeof wbuf); wbuf[0] = 0x20;                       /* firmware info: picks the rumble mode */
        hd_v2 = edge || (pGetFeat(h, wbuf, n) && (u32)(wbuf[44] | wbuf[45] << 8) >= 0x0224);
        hd = h;
    }
    pDestroy(set);
}
__attribute__((noreturn)) static u32 STD worker(void *unused) {
    u32 next = 0, cur = 0, big, small, n; s32 reading = 0, hid = pDestroy != 0, cx = -1;
    (void)unused;
    for (;;) {
        u32 now = GetTickCount_();
        if (!hd) {
            reading = 0;
            if (hid && (s32)(now - next) >= 0) { ds_scan(); next = now + 3000; if (hd) cur = 0; }
            if (!hd) Sleep_(10);
        } else {
            u32 e = 0;
            if (!reading) {
                void *ev = ovr.ev; zero(&ovr, sizeof ovr); ovr.ev = ev;
                if (ReadFile_(hd, rbuf, inlen, 0, &ovr) || (e = GetLastError_()) == 997) { reading = 1; e = 0; }
            }
            if (reading && !pWait(ovr.ev, 10)) {
                reading = 0;
                if (pOvr(hd, &ovr, &n, 0)) parse(rbuf, n); else if ((e = GetLastError_()) == 995) e = 0;
            }
            if (e) { ds_close(); next = now + 1000; continue; }
        }
        /* motors: this thread also stops them when the game stops asking (menu, loading, pause screens, movies) */
        big = want_big; small = want_small;
        if (GetTickCount_() - last_game_tick > 250) big = small = 0;
        /* output curve: hold near full, then fade; the light motor joins in so short pulses are felt (big motors need ~100 ms to spin up) */
        small = small ? 200 : big > 40 ? (big > 170 ? 255 : big * 3 / 2) : 0;
        big = big > 160 ? 255 : big * 8 / 5;
        n = big | small << 8 | (pad_kind ? 0x10000 : 0) | 0x80000000u;
        if (!pad_kind && xi_idx != cx) { cx = xi_idx; cur = 0; }
        if (n != cur) {
            u32 first = !cur; 
            if (!(first && !big && !small)) {
                if (pad_kind) ds_rumble((u8)big, (u8)small);
                else if (xi_set && xi_idx >= 0) { u16 v[2]; v[0] = (u16)(big * 257); v[1] = (u16)(small * 257); xi_set(xi_idx, v); }
            }
            cur = n;
        }
    }
}

/* ---------------------------------------------------------------- start-up */
static void init(void) {
    void *m;
    inited = 1;
    if ((m = LoadLibraryA_("xinput1_4.dll")) || (m = LoadLibraryA_("xinput9_1_0.dll"))) {
        xi_get = GetProcAddress_(m, "XInputGetState"); xi_set = GetProcAddress_(m, "XInputSetState");
    }
    if (!(m = LoadLibraryA_("kernel32.dll"))) return;
    pCreateThread = GetProcAddress_(m, "CreateThread"); pCreateEventA = GetProcAddress_(m, "CreateEventA");
    pWait = GetProcAddress_(m, "WaitForSingleObject"); pOvr = GetProcAddress_(m, "GetOverlappedResult"); pCancelIo = GetProcAddress_(m, "CancelIo");
    if (!pCreateThread || !pCreateEventA || !pWait || !pOvr || !pCancelIo) return;
    ovr.ev = pCreateEventA(0, 1, 0, 0); ovw.ev = pCreateEventA(0, 1, 0, 0);
    if ((m = LoadLibraryA_("hid.dll"))) {
        pHidGuid = GetProcAddress_(m, "HidD_GetHidGuid"); pGetFeat = GetProcAddress_(m, "HidD_GetFeature");
        pPrep = GetProcAddress_(m, "HidD_GetPreparsedData"); pFreePrep = GetProcAddress_(m, "HidD_FreePreparsedData");
        pCaps = GetProcAddress_(m, "HidP_GetCaps");
        if (pHidGuid && pGetFeat && pPrep && pFreePrep && pCaps && ovr.ev && ovw.ev && (m = LoadLibraryA_("setupapi.dll"))) {
            pDevs = GetProcAddress_(m, "SetupDiGetClassDevsA"); pEnum = GetProcAddress_(m, "SetupDiEnumDeviceInterfaces");
            pDetail = GetProcAddress_(m, "SetupDiGetDeviceInterfaceDetailA");
            if (pDevs && pEnum && pDetail) pDestroy = GetProcAddress_(m, "SetupDiDestroyDeviceInfoList");
        }
    }
    m = pCreateThread(0, 0, worker, 0, 0, 0);
    if (m) CloseHandle_(m);
}

/* ---------------------------------------------------------------- vibration events (once per game frame) */
static void kick(u32 frames, u32 strength) {                         /* fade-out rumble through the game's own sequencer */
    u32 left = G8(VIB + 4), len = G8(VIB + 6), cur = left ? (len ? G8(VIB + 5) * left / len : G8(VIB + 5)) : 0;
    if (strength < cur) return;                                      /* never cut a stronger rumble short */
    G8(VIB + 5) = (u8)strength; G8(VIB + 6) = (u8)frames; G8(VIB + 9) = 0; G8(VIB + 4) = (u8)frames;
}
static void tick(u32 btn, u32 now) {
    u8 *blk = GP(PLAYER_BLOCK), *ent = GP(ACTIVE_ENT); s32 hp, gifts, eggs, d;
    if (!blk || !ent) { want_big = want_small = 0; prev_ent = 0; return; }
    /* motor values the sequencer produced last frame; silent while playing on the keyboard */
    want_big = use_pad == 1 ? G8(VIB + 8) : 0; want_small = use_pad == 1 ? G8(VIB + 7) : 0; last_game_tick = now;
    hp = *(s16 *)(ent + 0x3c); eggs = *(s16 *)(blk + 0x58); gifts = *(s16 *)(blk + 0x5a);
    if (ent == prev_ent && blk == prev_blk && now - prev_tick < 400) {   /* skip the frame after a load / hero switch */
        d = prev_hp - hp;
        if (d > 0) { if (hp <= 0) kick(45, 255); else kick(14 + (d > 40 ? 10 : d / 4), d > 25 ? 255 : 205 + d * 2); }
        d = gifts - prev_gifts; if (d > 0 && d <= 200) kick(10, 200);
        d = prev_eggs - eggs;   if (d > 0 && d <= 10)  kick(7, 160);
        d = G8(JOY_SLOTS + SLOT_ACTION);
        if (d < 12 && (btn & ~prev_btn & MAP[d])) kick(8, 170);
    }
    prev_ent = ent; prev_blk = blk; prev_hp = hp; prev_gifts = gifts; prev_eggs = eggs; prev_tick = now;
}

/* ---------------------------------------------------------------- called by the existing pad cave instead of XInputGetState */
u32 STD pad_get(u32 idx, XSTATE *st) {
    u32 now, btn, i; s32 found = 0, act, x, y;
    if (idx) return 1167;                                            /* the cave asks for pads 0..3; all are handled at 0 */
    if (!inited) init();
    zero(st, sizeof *st);
    if (xi_get) for (i = 0; i < 4; i++) if (!xi_get(i, st)) { found = 1; xi_idx = i; pad_kind = 0; break; }
    if (!found) {
        xi_idx = -1; zero(st, sizeof *st);
        if (ds_ok) {
            u32 a = ds_axes, t = ds_trig;
            st->btn = (u16)ds_btn; st->lt = (u8)t; st->rt = (u8)(t >> 8);
            x = ((s32)(a & 255) - 128) * 256; y = (127 - (s32)(a >> 8 & 255)) * 256; /* pad Y grows downwards */
            st->lx = (s16)x; st->ly = (s16)y; found = 1; pad_kind = 1;
        }
    }
    btn = st->btn | (st->lt >> 7) << 16 | (st->rt >> 7) << 17;
    x = st->lx; y = st->ly;
    act = found && (btn || (u32)(x * x) + (u32)(y * y) >= (u32)DZ * DZ);
    if (act) use_pad = 1;
    else { for (i = 0; i < 256; i++) if (G8(KEYS + i) & 0x80) { use_pad = 0; break; } if (use_pad < 0 && found) use_pad = 1; }
    if (!found) use_pad = 0;
    now = GetTickCount_();
    if (G32(GAME_STATE) == 1) tick(found ? btn : 0, now);
    prev_btn = btn;
    return found ? 0 : 1167;
}

/* ---------------------------------------------------------------- help box text: key name -> button name */
void CDECL key_name(s32 scan, char *out) {
    s32 a = help_action; const char *s = 0;
    prompt_was_pad = 0;
    if (use_pad == 1 && a >= 0 && a < 14) {
        if (a >= 10) s = NAME_DIR[a - 10];
        else { u32 b = G8(JOY_SLOTS + ACT2SLOT[a]); if (b < 12) s = (pad_kind ? NAME_PS : NAME_XB)[b]; }
    }
    if (s) { copy(out, s); prompt_was_pad = 1; }
    else GetKeyNameTextA_(scan << 16, out, 15);
}
char *CDECL key_lower(char *s) { return prompt_was_pad ? s : game_strlwr(s); } /* the game lower-cases key names; keep "RT" as is */

/* ---------------------------------------------------------------- start of WinMain, before any window exists */
void CDECL dpi_aware(void) {
    void *m = LoadLibraryA_("user32.dll"); s32 (STD *f)(void) = m ? GetProcAddress_(m, "SetProcessDPIAware") : 0;
    if (f) f();
}

/* ---------------------------------------------------------------- asm stubs (addresses patched into the exe by build_pad.py) */
__asm__(
".globl _stub_start, _stub_dpi96, _stub_action\n"
"_stub_start:\n  pushal\n  pushfl\n  call dpi_aware\n  popfl\n  popal\n  movl $1, 0x637a30\n  ret\n"      /* replaces mov [0x637a30],1 in WinMain */
"_stub_dpi96:\n  movl $96, %eax\n  ret $8\n"                                                                /* GetDeviceCaps(dc, LOGPIXELSY) for the menu fonts */
"_stub_action:\n  movl %eax, help_action\n  movb $0, 0x4d4820\n  ret\n");                                   /* keeps eax and the cmp flags */
