import sys, struct, pefile
from unicorn import *
from unicorn.x86_const import *
exe = sys.argv[1]
pe = pefile.PE(exe); data = bytes(pe.__data__); base = pe.OPTIONAL_HEADER.ImageBase
def run(mode, D, prog0):
    mu = Uc(UC_ARCH_X86, UC_MODE_32); mu.mem_map(base, 0x240000, UC_PROT_ALL)
    for s in pe.sections: mu.mem_write(base+s.VirtualAddress, data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData])
    mu.mem_map(0x10000000-0x10000, 0x20000, UC_PROT_ALL)
    mu.mem_write(0x4d14a0, bytes([mode])); mu.mem_write(0x4d142a, struct.pack('<H', prog0)); mu.mem_write(0x4d14ac, struct.pack('<H', 0x100))
    mu.mem_write(0x63bf08, bytes([D]))
    mu.mem_write(0x10000000, struct.pack('<I', 0x20000000)); mu.mem_map(0x20000000,0x1000,UC_PROT_ALL); mu.mem_write(0x20000000, b"\xf4")
    mu.reg_write(UC_X86_REG_ESP, 0x10000000)
    # stub __ftol
    mu.hook_add(UC_HOOK_CODE, lambda uc,a,s,u: None)
    try: mu.emu_start(0x460f70, 0x20000000, count=400)
    except UcError as e: pass
    return struct.unpack('<H', mu.mem_read(0x4d142a,2))[0], mu.mem_read(0x4d14a0,1)[0]
for mode,name in ((1,"fade fwd"),(2,"fade rev")):
    for D in (0,1):
        print(name, "D=%d"%D, "progress 0x400 ->", [hex(x) for x in run(mode,D,0x400)])
