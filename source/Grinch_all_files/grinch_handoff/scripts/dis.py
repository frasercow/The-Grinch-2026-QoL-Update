import sys, pefile, capstone
pe = pefile.PE(sys.argv[1]); base = pe.OPTIONAL_HEADER.ImageBase
iat = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for i in e.imports:
        if i.name: iat[i.address] = i.name.decode()
start = int(sys.argv[2],16); n = int(sys.argv[3],0)
rva = start - base
off = pe.get_offset_from_rva(rva)
code = pe.__data__[off:off+n]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
for i in md.disasm(code, start):
    s = f"{i.address:#x}: {i.bytes.hex():<18} {i.mnemonic} {i.op_str}"
    for a,nm in iat.items():
        if hex(a) in i.op_str: s += f"   ; {nm}"
    print(s)
