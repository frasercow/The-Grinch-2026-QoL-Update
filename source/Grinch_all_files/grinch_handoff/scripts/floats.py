import sys, struct, pefile
pe = pefile.PE(sys.argv[1]); base = pe.OPTIONAL_HEADER.ImageBase
d = pe.__data__
cands = {"1/30":1/30,"30.0":30.0,"33.333":100/3,"1/60":1/60,"60.0":60.0,"16.667":50/3,"0.03":0.03,"0.033":0.033,"0.034":0.034,"0.0333":0.0333, "1/15":1/15,"15.0":15.0,"66.67":200/3,"0.04":0.04,"0.05":0.05}
for s in pe.sections:
    nm = s.Name.rstrip(b'\0').decode()
    if nm == '.rsrc': continue
    raw = d[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
    for label,v in cands.items():
        for fmt,w in (('<f',4),('<d',8)):
            pat = struct.pack(fmt, v)
            i = raw.find(pat)
            while i!=-1:
                va = base+s.VirtualAddress+i
                print(f"{nm} {label} {'f32' if w==4 else 'f64'} @VA {va:#x} (file {s.PointerToRawData+i:#x})")
                i = raw.find(pat,i+1)
