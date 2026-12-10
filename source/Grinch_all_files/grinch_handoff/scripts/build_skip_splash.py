# Skip launch splash screens: state 10 gate  'cmp [0x488f94],ebp ; je 0x41414f'  ->  'cmp ; nop ; jmp 0x41414f'
# 0x41414f = "set state 2 (menu)". Only the 2 bytes at VA 0x414068 change (0F 84 -> 90 E9, same rel32).
import sys, hashlib, pefile
SRC, DST = sys.argv[1], sys.argv[2]
ORIG = 'dac292ce094ee9a9fac3e023586815a5eeebd7be2fac3c2823a0b7a275021b43'
d = bytearray(open(SRC,'rb').read())
h = hashlib.sha256(d).hexdigest()
if h != ORIG: print('NOTE: input is not the known widescreen exe (sha %s)' % h)
pe = pefile.PE(SRC); base = pe.OPTIONAL_HEADER.ImageBase; t = pe.sections[0]
off = t.PointerToRawData + (0x414068 - base - t.VirtualAddress)
assert bytes(d[off:off+6]) == bytes.fromhex('0f84e1000000'), d[off:off+6].hex()
d[off:off+2] = b'\x90\xe9'
open(DST,'wb').write(d); print('patched file offset', hex(off), '->', DST)
