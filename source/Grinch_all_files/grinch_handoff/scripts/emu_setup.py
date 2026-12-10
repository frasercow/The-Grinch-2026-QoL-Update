import pefile, struct
from unicorn import *; from unicorn.x86_const import *
pe=pefile.PE('out/TheGrinch_borderlessMenu_TEST.exe'); b=pe.OPTIONAL_HEADER.ImageBase
d=pe.__data__; off=lambda va: pe.get_offset_from_rva(va-b)
mu=Uc(UC_ARCH_X86,UC_MODE_32)
mu.mem_map(0x400000,0x200000); mu.mem_map(0x600000,0x100000); mu.mem_map(0x10000,0x10000); mu.mem_map(0x700000,0x1000)
for va,n in ((0x47d300,0x300),):
    mu.mem_write(va,d[off(va):off(va)+n])
mu.mem_write(0x6383a4,struct.pack('<HH',3840,2160))
stubs={'GetDC':(0x47e230,0x700000,4),'LoadLibraryA':(0x47e0c8,0x700010,4),'GetProcAddress':(0x47e0cc,0x700020,8),
       'SetMapMode':(0,0x700030,8),'SetWindowExtEx':(0,0x700040,16),'SetViewportExtEx':(0,0x700050,16)}
for k,(iat,addr,n) in stubs.items():
    mu.mem_write(addr,b'\xc2'+struct.pack('<H',n))
    if iat: mu.mem_write(iat,struct.pack('<I',addr))
log=[]
def cs(a): 
    s=b''
    while True:
        c=mu.mem_read(a,1)
        if c==b'\0': return s.decode()
        s+=bytes(c); a+=1
def hook(uc,addr,size,ud):
    for k,(iat,a,n) in stubs.items():
        if addr==a:
            sp=uc.reg_read(UC_X86_REG_ESP); args=struct.unpack('<%dI'%(n//4),uc.mem_read(sp+4,n))
            if k=='LoadLibraryA': log.append((k,cs(args[0]))); uc.reg_write(UC_X86_REG_EAX,0x7e000000)
            elif k=='GetProcAddress':
                nm=cs(args[1]); log.append((k,hex(args[0]),nm)); uc.reg_write(UC_X86_REG_EAX,{'SetMapMode':0x700030,'SetWindowExtEx':0x700040,'SetViewportExtEx':0x700050}[nm])
            elif k=='GetDC': log.append((k,hex(args[0]))); uc.reg_write(UC_X86_REG_EAX,0xDC0DC0)
            else: log.append((k,)+tuple(args))
mu.hook_add(UC_HOOK_CODE,hook,begin=0x700000,end=0x700100)
def call():
    sp=0x1f000; mu.mem_write(sp,struct.pack('<II',0x41a141,0xABCDEF)) # ret addr, hwnd arg
    mu.mem_write(0x41a141,b'\xf4'); mu.reg_write(UC_X86_REG_ESP,sp)
    try: mu.emu_start(0x47d300,0x41a142)
    except UcError as e: print('ERR',e)
    print('eax',hex(mu.reg_read(UC_X86_REG_EAX)),'esp',hex(mu.reg_read(UC_X86_REG_ESP)),'(expect 0x1f004)','eip',hex(mu.reg_read(UC_X86_REG_EIP)))
call(); [print(' ',l) for l in log]; log.clear()
print('second call (cached pointers):'); call(); [print(' ',l) for l in log]
