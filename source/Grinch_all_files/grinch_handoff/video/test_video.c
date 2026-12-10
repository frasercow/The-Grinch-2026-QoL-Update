#define TEST
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
unsigned char MEM[0x1000000];
#include "video.c"
#define W32(a,v) (*(unsigned int*)(MEM+(a))=(v))
static int cbcount; void test_cb(unsigned a, unsigned b){ cbcount++; }
static unsigned mkitem(unsigned addr, unsigned grp){ W32(addr+0xac,1); W32(addr+0xa4,grp); W32(addr+0x10c,1); return addr; }
int main(void){
  unsigned base=0x800000; int i; unsigned g_res=0x7f0000,g_asp=0x7f0100,g_view=0x7f0200,g_lang=0x7f0300;
  for(i=0;i<5;i++) W32(RES_TBL+4*i, mkitem(base+0x200*i,g_res));
  for(i=0;i<2;i++) W32(ASP_TBL+4*i, mkitem(base+0x2000+0x200*i,g_asp));
  for(i=0;i<3;i++) W32(VIEW_TBL+4*i, mkitem(base+0x3000+0x200*i,g_view));
  for(i=0;i<7;i++){ unsigned it=mkitem(base+0x4000+0x200*i,g_lang); W32(LANG_TBL+4*i,it); W32(it+0x100,LANGVAR);}  /* var ptr -> LANGVAR address (mem offset) */
  W32(DESK_W,3840); W32(DESK_H,2160);
  /* default (old config): all zero -> 16:9 native extended */
  vm_sync();
  unsigned w=R16(RESWH),h=R16(RESWH+2); printf("default res %ux%u (expect 3840x2160) slot0sel=%u asp0=%u view1=%u\n",w,h,R32(R32(RES_TBL)+0xa8),R32(R32(ASP_TBL)+0xa8),R32(R32(VIEW_TBL+4)+0xa8));
  /* click 4:3 aspect item */
  vm_apply(R32(ASP_TBL+4)); printf("after 4:3 click flags=%x res=%ux%u (expect 2880x2160)\n",R32(FLAGS),R16(RESWH),R16(RESWH+2));
  /* click 1080p slot */
  vm_apply(R32(RES_TBL+8)); printf("after 1080p click flags=%x res=%ux%u (expect 1440x1080)\n",R32(FLAGS),R16(RESWH),R16(RESWH+2));
  /* back to 16:9 */
  vm_apply(R32(ASP_TBL)); printf("after 16:9 click flags=%x res=%ux%u (expect 1920x1080)\n",R32(FLAGS),R16(RESWH),R16(RESWH+2));
  /* view normal */
  vm_apply(R32(VIEW_TBL)); printf("view normal flags=%x (bit1 set)\n",R32(FLAGS));
  vm_apply(R32(VIEW_TBL+4)); printf("view extended flags=%x (bit1 clear)\n",R32(FLAGS));
  /* 2160p on 1440p desktop clamps */
  W32(DESK_W,2560); W32(DESK_H,1440); vm_apply(R32(RES_TBL+16)); printf("2160p on 1440p desktop -> %ux%u (expect 2560x1440)\n",R16(RESWH),R16(RESWH+2));
  vm_apply(R32(ASP_TBL+4)); printf("4:3 2160p on 1440p -> %ux%u (expect 1920x1440)\n",R16(RESWH),R16(RESWH+2));
  /* sync re-selects consistent state */
  vm_sync(); printf("sync: sel res4=%u asp1=%u view1=%u lang0=%u\n",R32(R32(RES_TBL+16)+0xa8),R32(R32(ASP_TBL+4)+0xa8),R32(R32(VIEW_TBL+4)+0xa8),R32(R32(LANG_TBL)+0xa8));
  /* choose_size */
  unsigned long long r=vm_choose_size(640,480); printf("menu size %ux%u (desktop)\n",(unsigned)r,(unsigned)(r>>32));
  r=vm_choose_size(1920,1080); printf("game size %ux%u (flags %x)\n",(unsigned)r,(unsigned)(r>>32),R32(FLAGS));
  /* native 4:3 on 4K and 16:10 desktop */
  W32(DESK_W,1920); W32(DESK_H,1200); W32(FLAGS,0); vm_sync(); printf("16:10 native 16:9 -> %ux%u\n",R16(RESWH),R16(RESWH+2));
  W32(FLAGS,1); vm_sync(); printf("16:10 native 4:3 -> %ux%u (expect 1600x1200)\n",R16(RESWH),R16(RESWH+2));
  printf("callbacks %d\n",cbcount); return 0; }
