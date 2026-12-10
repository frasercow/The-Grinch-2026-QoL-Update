/* Video menu rework for TheGrinch.exe (borderless base). Freestanding 32-bit C.
 * Settings word FLAGS (0x638554 = last dword of the 0xF8 config block, saved in config.pc):
 *   bit0 = 1: 4:3 aspect (0 = 16:9)      bit1 = 1: view distance NORMAL (0 = extended)
 *   bits4-6: resolution slot 0..4 (0 = Native/desktop)
 * Item struct offsets (menu engine): +0x8c cb(item,code) +0xa4 group(+0xc = selected item)
 *   +0xa8 selected +0xac enabled +0x10c radio-mode.
 */
typedef unsigned int u32; typedef unsigned short u16; typedef unsigned long long u64;
#ifdef TEST
extern unsigned char MEM[];
#define R32(a) (*(volatile u32*)(MEM+(a)))
#define R16(a) (*(volatile u16*)(MEM+(a)))
#else
#define R32(a) (*(volatile u32*)(a))
#define R16(a) (*(volatile u16*)(a))
#endif
#define FLAGS   0x638554u
#define DESK_W  0x637e0cu
#define DESK_H  0x637e08u
#define RESWH   0x638470u   /* config: low word width, high word height */
#define WINWH   0x6383a4u   /* window size (low word w, high word h) */
#define RES_TBL 0x636ec0u   /* 5 items  */
#define ASP_TBL 0x6378f8u   /* 2 items (RENDERER_n group, reused as aspect ratio) */
#define VIEW_TBL 0x637a20u  /* 3 items (DETAILS_n group, reused as view distance) */
#define LANG_TBL 0x637a40u  /* 7 items */
#define LANGVAR 0x638468u

static const u32 heights[5] = {0, 720, 1080, 1440, 2160};

static void compute_res(u32 f, u32 *pw, u32 *ph) {
    u32 slot = (f >> 4) & 7, dw = R32(DESK_W), dh = R32(DESK_H), w, h;
    if (slot > 4) slot = 0;
    h = slot ? heights[slot] : dh;
    if (f & 1) w = (h * 4) / 3;
    else       w = slot ? (h * 16) / 9 : dw;
    if (w > dw) { h = (h * dw) / w; w = dw; }
    if (h > dh) { w = (w * dh) / h; h = dh; }
    w &= ~1u; h &= ~1u;
    *pw = w; *ph = h;
}
static void store_res(u32 f) {
    u32 w, h; compute_res(f, &w, &h);
    R16(RESWH) = (u16)w; R16(RESWH + 2) = (u16)h;
}
static void select_in(u32 tbl, int n, int idx) {
    int i; u32 sel = 0;
    for (i = 0; i < n; i++) {
        u32 it = R32(tbl + 4 * i);
        if (!it) continue;
        R32(it + 0xa8) = (i == idx);
        if (i == idx) sel = it;
    }
    if (sel) R32(R32(sel + 0xa4) + 0xc) = sel;
}
static int is_sel(u32 tbl, int i) { u32 it = R32(tbl + 4 * i); return it && R32(it + 0xa8) == 1; }

/* replaces FUN_00417da0: set the radio buttons from the stored settings */
void vm_sync(void) {
    u32 f = R32(FLAGS), slot = (f >> 4) & 7;
    int i;
    if (slot > 4) slot = 0;
    for (i = 0; i < 5; i++) { u32 it = R32(RES_TBL + 4 * i); if (it) R32(it + 0xac) = 1; }
    store_res(f);
    select_in(RES_TBL, 5, (int)slot);
    select_in(ASP_TBL, 2, (int)(f & 1));
    select_in(VIEW_TBL, 3, (f & 2) ? 0 : 1);   /* item0 = Normal, item1 = Extended */
    for (i = 0; i < 7; i++) {
        u32 it = R32(LANG_TBL + 4 * i);
        if (it) {
            R32(it + 0xa8) = 0;
            if ((R32(LANGVAR) & 0xff) == (u32)i) { R32(it + 0xa8) = 1; R32(R32(it + 0xa4) + 0xc) = it; }
        }
    }
}

/* replaces FUN_004191d0: item click handler */
#ifdef TEST
extern void test_cb(u32, u32);
#define CALLCB(item, code) test_cb((item), (code))
#define PTRW(a) (*(volatile u32 *)(MEM + (a)))
#else
typedef void (*cbfn)(u32, u32);
#define CALLCB(item, code) ((cbfn)R32((item) + 0x8c))((item), (code))
#define PTRW(a) (*(volatile u32 *)(a))
#endif
void vm_apply(u32 item) {
    u32 f; int i;
    if (R32(item + 0xac) == 0) return;
    if (R32(item + 0x10c) == 1) {
        u32 g = R32(item + 0xa4), cur = R32(g + 0xc);
        if (cur) { R32(cur + 0xa8) = 0; CALLCB(cur, 0); }
        R32(item + 0xa8) = (R32(item + 0xa8) == 0);
        R32(g + 0xc) = item;
    }
    CALLCB(item, 2);
    for (i = 0; i < 7; i++) {
        u32 it = R32(LANG_TBL + 4 * i);
        if (it && R32(it + 0xa8) == 1) { PTRW(R32(it + 0x100)) = (u32)i; break; }
    }
    f = R32(FLAGS);
    if (is_sel(ASP_TBL, 1)) f |= 1; else if (is_sel(ASP_TBL, 0)) f &= ~1u;
    if (is_sel(VIEW_TBL, 0)) f |= 2; else if (is_sel(VIEW_TBL, 1)) f &= ~2u;
    for (i = 0; i < 5; i++) if (is_sel(RES_TBL, i)) { f = (f & ~0x70u) | ((u32)i << 4); break; }
    R32(FLAGS) = f;
    store_res(f);
}

/* called instead of the two "desktop size" loads in FUN_0042b210: returns eax=w, edx=h */
u64 vm_choose_size(u32 w, u32 h) {
    u32 W, H;
    if (w == 640 && h == 480) { W = R32(DESK_W); H = R32(DESK_H); }   /* menu / splash: desktop */
    else { compute_res(R32(FLAGS), &W, &H); R16(RESWH) = (u16)W; R16(RESWH + 2) = (u16)H; }
    return ((u64)H << 32) | W;
}

#ifndef TEST
typedef int (__attribute__((stdcall)) *cwex_t)(u32, const char *, const char *, u32, int, int, int, int, u32, u32, u32, u32);
static int backdrop_made;
static const char cls_static[] = "STATIC";
/* returns eax = x, edx = y for the game window (centred); creates a black backdrop if smaller than desktop */
u64 vm_window_pos(void) {
    u32 dw = R32(DESK_W), dh = R32(DESK_H), W = R16(WINWH), H = R16(WINWH + 2);
    int x = 0, y = 0;
    if (W < dw || H < dh) {
        x = (int)(dw - W) / 2; y = (int)(dh - H) / 2;
        if (!backdrop_made) {
            backdrop_made = 1;
            /* WS_POPUP|WS_VISIBLE|SS_BLACKRECT ; WS_EX_NOACTIVATE|WS_EX_TOOLWINDOW */
            ((cwex_t)R32(0x47e294))(0x08000080, cls_static, 0, 0x90000004, 0, 0, (int)dw, (int)dh, 0, 0, 0, 0);
        }
    }
    return ((u64)(u32)y << 32) | (u32)x;
}
#endif
