import sys, struct, pefile
pe = pefile.PE(sys.argv[1]); base = pe.OPTIONAL_HEADER.ImageBase
targets = [int(x,16) for x in sys.argv[2].split(',')]
text = [s for s in pe.sections if s.Name.startswith(b'.text')][0]
raw = pe.__data__[text.PointerToRawData: text.PointerToRawData+text.SizeOfRawData]
tb = base + text.VirtualAddress
for t in targets:
    pat = struct.pack('<I', t)
    hits = []; i = raw.find(pat)
    while i != -1:
        hits.append(tb+i-2); i = raw.find(pat, i+1)   # report ~instruction start
    print(hex(t), [hex(h) for h in hits])
