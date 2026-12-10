import sys, struct, pefile, capstone
pe = pefile.PE(sys.argv[1]); data = pe.__data__
base = pe.OPTIONAL_HEADER.ImageBase
iat = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for i in e.imports:
        if i.name: iat[i.address] = i.name.decode()
text = [s for s in pe.sections if s.Name.startswith(b'.text')][0]
raw = data[text.PointerToRawData: text.PointerToRawData+text.SizeOfRawData]
tbase = base + text.VirtualAddress
want = set(sys.argv[2].split(','))
# scan for FF 15 <iat> (call dword ptr) and FF 25 jmp thunks, and A1/8B mov reg,[iat]
hits = {}
for off in range(len(raw)-6):
    if raw[off]==0xFF and raw[off+1] in (0x15,0x25):
        a = struct.unpack('<I', raw[off+2:off+6])[0]
        if a in iat and iat[a] in want:
            hits.setdefault(iat[a], []).append(tbase+off)
    elif raw[off]==0x8B and raw[off+1] in (0x0D,0x15,0x1D,0x2D,0x35,0x3D):
        a = struct.unpack('<I', raw[off+2:off+6])[0]
        if a in iat and iat[a] in want: hits.setdefault(iat[a], []).append(tbase+off)
for k,v in hits.items(): print(k, [hex(x) for x in v])
