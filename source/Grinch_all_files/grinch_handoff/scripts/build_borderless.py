# Borderless / no display-mode switch.
# (a) FUN_0042ba10 (the ChangeDisplaySettings mode setter) -> 'mov eax,1 ; ret'  (reports success, changes nothing)
# (b) FUN_0042b210 (window create): width/height args replaced by desktop size [0x637e0c]/[0x637e08] (GetSystemMetrics at startup)
import sys, hashlib, pefile
SRC, DST = sys.argv[1], sys.argv[2]
d = bytearray(open(SRC,'rb').read())
assert hashlib.sha256(d).hexdigest()=='dac292ce094ee9a9fac3e023586815a5eeebd7be2fac3c2823a0b7a275021b43'
pe = pefile.PE(SRC); base = pe.OPTIONAL_HEADER.ImageBase; t = pe.sections[0]
off = lambda va: t.PointerToRawData + (va - base - t.VirtualAddress)
def patch(va, old, new):
    ob = bytes.fromhex(old); n = bytes.fromhex(new); o = off(va)
    assert bytes(d[o:o+len(ob)]) == ob, (hex(va), d[o:o+len(ob)].hex())
    assert len(n)==len(ob); d[o:o+len(n)] = n
patch(0x42ba10, '81ec9c000000', 'b801000000c3')
patch(0x42b24d, '8b9424a80c0000', '8b1508 7e6300 90'.replace(' ',''))
patch(0x42b254, '8b8424a40c0000', 'a10c7e6300 9090'.replace(' ',''))
open(DST,'wb').write(d); print('ok', DST)
