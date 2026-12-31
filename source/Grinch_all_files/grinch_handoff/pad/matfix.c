/* Upside-down / garbled objects at high resolutions.
 * The game multiplies its view matrix (already scaled by window size: 23028 at 3840x2160, 10237 at 1707x960, in 4.12 fixed point) with every
 * object matrix and stores the result as 16-bit values. At 2160 lines anything scaled above 32767/23028 = 1.42x wraps to negative and is drawn flipped
 * (big trees, the gadget picture while it zooms). The wrapped values are only ever used to fill the float matrix at 0x63a4a0, so: remember the exact
 * 32-bit products next to the 16-bit ones and, when that same matrix is converted to float, use the exact ones. Without an overflow nothing changes. */
typedef short s16; typedef int s32;
#define CDECL __attribute__((cdecl))
#define mat_mul     ((void (CDECL *)(const s16 *, const s16 *, s16 *))0x404440)      /* 3x3 only */
#define mat_mul_pos ((s32 (CDECL *)(const s16 *, const s16 *, s16 *))0x404670)       /* 3x3 + translation */
#define mat_to_gl   ((void (CDECL *)(const s16 *))0x4047c0)
#define GLM ((volatile float *)0x63a4a0)
static s32 full[9], wide; static s16 key[9];
static void remember(const s16 *a, const s16 *b, const s16 *out) {
    s32 r, c, v;
    wide = 0;
    for (r = 0; r < 3; r++) for (c = 0; c < 3; c++) {
        v = (a[r * 3] * b[c] + a[r * 3 + 1] * b[c + 3] + a[r * 3 + 2] * b[c + 6]) >> 12;
        full[r * 3 + c] = v; key[r * 3 + c] = out[r * 3 + c];
        if (v != (s16)v) wide = 1;
    }
}
void CDECL view_mul(const s16 *a, const s16 *b, s16 *out)     { mat_mul(a, b, out); remember(a, b, out); }
s32  CDECL view_mul_pos(const s16 *a, const s16 *b, s16 *out) { s32 r = mat_mul_pos(a, b, out); remember(a, b, out); return r; }
void CDECL to_gl(const s16 *m) {
    s32 i;
    mat_to_gl(m);
    if (!wide) return;
    for (i = 0; i < 9; i++) if (m[i] != key[i]) return;                 /* a different matrix: leave it alone */
    for (i = 0; i < 9; i++) if (full[i] != key[i]) GLM[i] = (float)full[i] * (1.0f / 4096.0f);
}
