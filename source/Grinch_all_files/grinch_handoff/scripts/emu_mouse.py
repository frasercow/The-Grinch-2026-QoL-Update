import pefile, struct
from unicorn import *; from unicorn.x86_const import *
pe=pefile.PE('out/TheGrinch_borderlessMenu_TEST.exe'); b=pe.OPTIONAL_HEADER.ImageBase
off=lambda va: pe.get_offset_from_rva(va-b)
d=pe.__data__
def run(W,H,msg,x,y,state=2):
    mu=Uc(UC_ARCH_X86,UC_MODE_32)
    mu.mem_map(0x400000,0x200000); mu.mem_map(0x600000,0x100000); mu.mem_map(0x10000,0x10000)
    mu.mem_write(0x47d400, d[off(0x47d400):off(0x47d400)+0x100])
    mu.mem_write(0x42a98a, b'\xf4')  # hlt marker
    mu.mem_write(0x6383a4, struct.pack('<HH',W,H)); mu.mem_write(0x4cf004, struct.pack('<I',state))
    sp=0x1f000
    mu.mem_write(sp+0x864, struct.pack('<I',msg)); mu.mem_write(sp+0x868, struct.pack('<I',0x1234)); mu.mem_write(sp+0x86c, struct.pack('<I',(y&0xffff)<<16|(x&0xffff)))
    for r,v in ((UC_X86_REG_ESP,sp),(UC_X86_REG_EAX,0x11111111),(UC_X86_REG_ECX,0x22222222),(UC_X86_REG_EDX,0x33333333)): mu.reg_write(r,v)
    try: mu.emu_start(0x47d400,0x42a98b)
    except UcError as e: print('ERR',e,hex(mu.reg_read(UC_X86_REG_EIP)))
    ebx=mu.reg_read(UC_X86_REG_EBX); ebx_w=ebx; ebx=struct.unpack('<I',mu.mem_read(sp+0x86c,4))[0]; st=ebx; assert ebx_w==0x1234 and struct.unpack('<I',mu.mem_read(sp+0x868,4))[0]==0x1234
    print('eip',hex(mu.reg_read(UC_X86_REG_EIP)),'esp',hex(mu.reg_read(UC_X86_REG_ESP)),'eax',hex(mu.reg_read(UC_X86_REG_EAX)),'ecx',hex(mu.reg_read(UC_X86_REG_ECX)),'edx',hex(mu.reg_read(UC_X86_REG_EDX)))
    assert mu.reg_read(UC_X86_REG_ESP)==sp and mu.reg_read(UC_X86_REG_EAX)==0x11111111 and mu.reg_read(UC_X86_REG_ECX)==0x22222222 and mu.reg_read(UC_X86_REG_EDX)==0x33333333
    sx=ebx&0xffff; sy=ebx>>16
    sx-= 65536 if sx>=32768 else 0; sy-=65536 if sy>=32768 else 0
    return sx,sy,st==ebx, mu.reg_read(UC_X86_REG_EDI)
for W,H in ((3840,2160),(2560,1440),(1920,1080)):
    for x,y in ((0,0),(W-1,H-1),(W//2,H//2),(1000,500)):
        r=run(W,H,0x200,x,y); print(W,H,(x,y),'->',r[:3], 'expect',(x*640//W,y*480//H))
print('state!=2 / other msg:', run(3840,2160,0x200,1000,500,state=1)[:3], run(3840,2160,0x100,1000,500)[:3])
