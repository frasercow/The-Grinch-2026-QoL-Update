import sys, pefile
pe = pefile.PE(sys.argv[1])
print("ImageBase", hex(pe.OPTIONAL_HEADER.ImageBase), "Entry", hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
for s in pe.sections:
    print(s.Name.rstrip(b'\0').decode(), hex(s.VirtualAddress), hex(s.Misc_VirtualSize), hex(s.PointerToRawData), hex(s.SizeOfRawData))
for e in pe.DIRECTORY_ENTRY_IMPORT:
    names = [i.name.decode() if i.name else "ord%d"%i.ordinal for i in e.imports]
    print("\n==", e.dll.decode(), len(names))
    print(", ".join(names))
