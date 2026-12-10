import sys, struct, pefile
from unicorn import *
from unicorn.x86_const import *
O=sys.argv[1]
pe=pefile.PE(O); base=pe.OPTIONAL_HEADER.ImageBase
mu=Uc(UC_ARCH_X86,UC_MODE_32)
for s in pe.sections:
    va=base+s.VirtualAddress; size=(max(s.Misc_VirtualSize,s.SizeOfRawData)+0xfff)&~0xfff
    mu.mem_map(va,size); mu.mem_write(va,s.get_data()[:s.SizeOfRawData])
STACK=0x7f000000; mu.mem_map(STACK-0x100000,0x200000)
STUB=0x640f00; mu.mem_write(STUB,b'\xc3')   # callback = ret
def w32(a,v): mu.mem_write(a,struct.pack('<I',v))
def r32(a): return struct.unpack('<I',mu.mem_read(a,4))[0]
def r16(a): return struct.unpack('<H',mu.mem_read(a,2))[0]
SYM={'vm_sync':0x6400d0,'vm_apply':0x6402a0,'vm_choose_size':0x640450,'vm_window_pos':0x6404b0}
calls=[]
def run(addr,args=(),ret_extra=0):
    sp=STACK-0x1000
    RET=0x640f10; mu.mem_write(RET,b'\xf4')  # hlt marker
    for a in reversed(args): sp-=4; w32(sp,a)
    sp-=4; w32(sp,RET)
    mu.reg_write(UC_X86_REG_ESP,sp)
    for r in (UC_X86_REG_EBX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_EBP): mu.reg_write(r,0x1111)
    mu.emu_start(addr,RET,count=200000)
    assert mu.reg_read(UC_X86_REG_ESP)==sp+4, 'stack imbalance'
    assert mu.reg_read(UC_X86_REG_EBX)==0x1111 and mu.reg_read(UC_X86_REG_ESI)==0x1111 and mu.reg_read(UC_X86_REG_EDI)==0x1111 and mu.reg_read(UC_X86_REG_EBP)==0x1111,'callee-saved clobbered'
    return mu.reg_read(UC_X86_REG_EAX), mu.reg_read(UC_X86_REG_EDX)
FLAGS=0x638554; RES=0x636ec0; ASP=0x6378f8; VIEW=0x637a20; LANG=0x637a40; RW=0x638470
IT=0x645000  # item memory (inside .gfix? use spare area of .data instead)
IT=0x630000
mu.mem_map  # items inside .data (writable)
grp={'res':0x631000,'asp':0x631100,'view':0x631200,'lang':0x631300}
def mk(addr,g):
    w32(addr+0xac,1); w32(addr+0xa4,g); w32(addr+0x10c,1); w32(addr+0x8c,STUB); return addr
for i in range(5): w32(RES+4*i,mk(IT+0x200*i,grp['res']))
for i in range(2): w32(ASP+4*i,mk(IT+0x2000+0x200*i,grp['asp']))
for i in range(3): w32(VIEW+4*i,mk(IT+0x3000+0x200*i,grp['view']))
for i in range(7):
    it=mk(IT+0x4000+0x200*i,grp['lang']); w32(LANG+4*i,it); w32(it+0x100,0x638468)
w32(0x637e0c,3840); w32(0x637e08,2160)
def show(t): print(t, 'flags=%#x res=%dx%d'%(r32(FLAGS),r16(RW),r16(RW+2)))
run(SYM['vm_sync']); show('sync default (expect native 3840x2160)')
run(SYM['vm_apply'],(r32(ASP+4),)); show('4:3 click (expect 2880x2160)')
run(SYM['vm_apply'],(r32(RES+8),)); show('1080p click (expect 1440x1080)')
run(SYM['vm_apply'],(r32(ASP),)); show('16:9 click (expect 1920x1080)')
run(SYM['vm_apply'],(r32(VIEW),)); show('view normal (flags bit1)')
run(SYM['vm_apply'],(r32(VIEW+4),)); show('view extended')
w32(0x638468,0); 
for i in range(7): pass
run(SYM['vm_sync']); print('sync selection:', [r32(r32(RES+4*i)+0xa8) for i in range(5)],[r32(r32(ASP+4*i)+0xa8) for i in range(2)],[r32(r32(VIEW+4*i)+0xa8) for i in range(3)], 'lang0',r32(r32(LANG)+0xa8))
# language click
run(SYM['vm_apply'],(r32(LANG+8),)); print('lang var after click item2 =',r32(0x638468))
# choose_size
a,d=run(SYM['vm_choose_size'],(640,480)); print('menu size',a,d)
w32(FLAGS,1|(1<<4)); a,d=run(SYM['vm_choose_size'],(1920,1080)); print('game 4:3 720 slot',a,d,'RW',r16(RW),r16(RW+2))
# cave2 (window size hook): emulate 'call cave2' with synthetic frame
CAVE2=0x640600
sp=STACK-0x3000; mu.mem_write(sp+0xca4,struct.pack('<I',1920)); mu.mem_write(sp+0xca8,struct.pack('<I',1080))
RET=0x640f20; mu.mem_write(RET,b'\xf4'); sp2=sp-4; w32(sp2,RET); mu.reg_write(UC_X86_REG_ESP,sp2)
w32(FLAGS,0x20|1)  # 4:3 1080p
mu.emu_start(CAVE2,RET,count=100000); print('cave2 -> eax(w)=%d edx(h)=%d esp ok=%s'%(mu.reg_read(UC_X86_REG_EAX),mu.reg_read(UC_X86_REG_EDX),mu.reg_read(UC_X86_REG_ESP)==sp2+4))
# cave3 (window pos hook): IAT SetWindowPos 0x47e290 / CreateWindowExA 0x47e294 -> hooks
def iat(addr,stub): mu.mem_write(stub,b'\xc2\x1c\x00') if addr==0x47e290 else mu.mem_write(stub,b'\xc2\x30\x00'); w32(addr,stub)
mu.mem_protect(0x47e000,0x4000,UC_PROT_ALL)
iat(0x47e290,0x640f40); iat(0x47e294,0x640f50)
log=[]
def hk(uc,addr,size,ud):
    esp=uc.reg_read(UC_X86_REG_ESP)
    if addr==0x640f40: log.append(('SetWindowPos',[r32(esp+4*i) for i in range(1,8)]))
    if addr==0x640f50: log.append(('CreateWindowExA',[r32(esp+4*i) for i in range(1,13)]))
mu.hook_add(UC_HOOK_CODE,hk,begin=0x640f40,end=0x640f60)
w32(0x6383a4,1440|(1080<<16)); w32(0x637e0c,1920); w32(0x637e08,1080)
EDX_HWND=0xABCD
sp=STACK-0x4000; RET=0x42b69a; mu.mem_write(0x640f30,b'\xf4')
# emulate: set up like the game: 3 pushes (flags,cy,cx), edx=hwnd, ebx=0
w32(sp-4,0); w32(sp-8,1080); w32(sp-12,1440); mu.reg_write(UC_X86_REG_ESP,sp-12)
mu.reg_write(UC_X86_REG_EDX,EDX_HWND); mu.reg_write(UC_X86_REG_EBX,0)
mu.emu_start(0x640640,0x42b69a,count=100000)
for l in log: print(l)
print('esp after cave3 equals before pushes?', mu.reg_read(UC_X86_REG_ESP)==sp-12)
