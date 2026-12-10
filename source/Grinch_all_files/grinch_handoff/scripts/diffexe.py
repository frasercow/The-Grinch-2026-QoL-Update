import pefile, re, capstone, sys
def load(f):
    pe=pefile.PE(f); t=pe.sections[0]; return t.get_data(), 0x401000, pe
o,ob,_=load('o2000.exe'); w,wb,_=load('w169.exe')
OLDLIM=0x401000+0x7b7ab
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
def norm(s,shift):
    def f(m):
        v=int(m.group(0),16)
        return hex(v-0x1000) if shift and 0x47d000<=v<0x700000 else hex(v)
    return re.sub(r'0x[0-9a-f]+',f,s)
hunks=[]; a=0x401000; 
def dec(buf,base,addr):
    for i in md.disasm(buf[addr-base:addr-base+16],addr): return i
    return None
cur=None
while a<OLDLIM:
    io=dec(o,ob,a); iw=dec(w,wb,a)
    if io is None or iw is None: a+=1; continue
    same = io.size==iw.size and io.mnemonic==iw.mnemonic and norm(io.op_str,False)==norm(iw.op_str,True)
    # relative branches/calls into moved region: tolerate via same-size same-mnemonic and target equal after shift
    if not same and io.size==iw.size and io.mnemonic==iw.mnemonic and io.mnemonic in('call','jmp') :
        same = True  # check targets separately
    if same: a+=io.size
    else:
        hunks.append((a,io,iw)); a+=max(1,min(io.size,iw.size)) if io.size!=iw.size else io.size
print('differing instruction positions:',len(hunks))
# group
groups=[]
for h in hunks:
    if groups and h[0]-groups[-1][-1][0]<=24: groups[-1].append(h)
    else: groups.append([h])
print('groups:',len(groups))
for g in groups[:80]:
    print('--- 0x%x'%g[0][0])
    for a,io,iw in g[:6]: print('  orig: %-8x %s %s | wide: %s %s'%(a,io.mnemonic,io.op_str,iw.mnemonic,iw.op_str))
