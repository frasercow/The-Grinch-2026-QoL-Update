/* 60 FPS render interpolation, injected into TheGrinch.exe (32-bit, cdecl, freestanding).
 * save():    pre-update on a logic iteration: snapshot previous-tick state.
 * apply():   before the render of the logic iteration: draw the midpoint between previous and current tick.
 * restore(): after that render: put the real current state back and rebuild the camera matrices.
 * stamp():   replaces GetTickCount() as the per-iteration cache stamp (DAT_0063a860).
 */
typedef unsigned int u32; typedef int s32; typedef short s16; typedef unsigned char u8;

#define PLAYERS   (*(volatile u8 *)0x4d14f4)
#define LISTP     (*(u32 **)0x4d14a4)          /* draw list: array of entity ptrs, 0-terminated, -1 skipped */
#define CAMP      (*(s32 **)0x4d3e40)          /* camera struct pointer for player 0 */
#define BLKP      (*(struct blk **)0x63bf0c)
#define STAMP     (*(u32 *)0x63bf14)

#define TH_E   0x200   /* max per-tick entity position change (short units) that is still blended */
#define TH_C   0x800   /* max per-tick camera change that is still blended */
#define MAXR   480

struct rec { u32 e; s16 pp[3]; s16 on; s32 pm[3]; s16 cp[3]; s16 pad; s32 cm[3]; };
struct blk { s32 n; s32 lastValid; s32 lastCam[7]; s32 prevCam[7]; s32 curCam[7]; s32 camOn; s32 pad[3]; struct rec r[MAXR]; };

static struct blk *get(void)
{
    struct blk *b = BLKP;
    if (!b) {
        typedef void *(__attribute__((stdcall)) *VA)(void *, u32, u32, u32);
        b = ((VA)*(u32 *)0x47e140)(0, 0x10000, 0x3000, 4);
        BLKP = b;
    }
    return b;
}
static s32 iabs(s32 v) { return v < 0 ? -v : v; }

static void cam_rebuild(s32 *cam)
{
    ((void (*)(s32 *))0x405c40)(cam);
    ((void (*)(u32))0x402ce0)(0x638660);
    ((void (*)(u32))0x402ca0)(0x638674);
    ((void (*)(u32))0x402db0)(0x638674);
}

void interp_save(void)
{
    struct blk *b = get();
    s32 *cam; int i, k; u32 *l;
    if (!b) return;
    b->n = 0; b->camOn = 0;
    if (PLAYERS != 1) { b->lastValid = 0; return; }
    cam = CAMP;
    if (cam && cam[7] == 0) {
        for (i = 0; i < 7; i++) b->curCam[i] = cam[i];
        if (b->lastValid) {
            for (i = 0; i < 7; i++) b->prevCam[i] = b->lastCam[i];
            b->camOn = 1;
            for (i = 0; i < 6; i++) if (iabs(b->curCam[i] - b->prevCam[i]) > TH_C) b->camOn = 0;
            if (iabs(b->curCam[6] - b->prevCam[6]) > 0x200) b->camOn = 0;
        }
        for (i = 0; i < 7; i++) b->lastCam[i] = cam[i];
        b->lastValid = 1;
    } else b->lastValid = 0;
    l = LISTP;
    if (!l) return;
    for (; *l && b->n < MAXR; l++) {
        u32 e = *l; struct rec *r;
        if (e == 0xffffffffu) continue;
        r = &b->r[b->n++];
        r->e = e; r->on = 0;
        for (k = 0; k < 3; k++) { r->pp[k] = *(s16 *)(e + 0xfc + 2*k); r->pm[k] = *(s32 *)(e + 0xb8 + 4*k); }
    }
}

static int inlist(u32 e)
{
    u32 *l = LISTP;
    if (!l) return 0;
    for (; *l; l++) if (*l == e) return 1;
    return 0;
}

void interp_apply(void)
{
    struct blk *b = BLKP;
    int i, k;
    if (!b) return;
    for (i = 0; i < b->n; i++) {
        struct rec *r = &b->r[i]; u32 e = r->e; int ok = 1;
        r->on = 0;
        if (!inlist(e)) continue;
        for (k = 0; k < 3; k++) { r->cp[k] = *(s16 *)(e + 0xfc + 2*k); r->cm[k] = *(s32 *)(e + 0xb8 + 4*k); }
        for (k = 0; k < 3; k++) if (iabs(r->cp[k] - r->pp[k]) > TH_E) ok = 0;
        if (!ok) continue;
        for (k = 0; k < 3; k++) {
            *(s16 *)(e + 0xfc + 2*k) = (s16)(((s32)r->pp[k] + (s32)r->cp[k]) >> 1);
            *(s32 *)(e + 0xb8 + 4*k) = (r->pm[k] + r->cm[k]) >> 1;
        }
        r->on = 1;
    }
    if (b->camOn && CAMP) {
        s32 *cam = CAMP;
        for (k = 0; k < 7; k++) cam[k] = (b->prevCam[k] + b->curCam[k]) >> 1;
        cam_rebuild(cam);
    }
}

void interp_restore(void)
{
    struct blk *b = BLKP;
    int i, k;
    if (!b) return;
    for (i = 0; i < b->n; i++) {
        struct rec *r = &b->r[i];
        if (!r->on) continue;
        for (k = 0; k < 3; k++) { *(s16 *)(r->e + 0xfc + 2*k) = r->cp[k]; *(s32 *)(r->e + 0xb8 + 4*k) = r->cm[k]; }
        r->on = 0;
    }
    if (b->camOn && CAMP) {
        s32 *cam = CAMP;
        for (k = 0; k < 7; k++) cam[k] = b->curCam[k];
        cam_rebuild(cam);
        b->camOn = 0;
    }
}

u32 interp_stamp(void)
{
    u32 v = STAMP;
    if (!v) v = ((u32 (__attribute__((stdcall)) *)(void))*(u32 *)0x47e158)();
    v++; STAMP = v; return v;
}
