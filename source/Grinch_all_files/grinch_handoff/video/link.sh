#!/bin/bash
# usage: link.sh BASE_VA -> video.bin + video.sym   (freestanding 32-bit, single flat blob)
set -e
cd "$(dirname "$0")"
gcc -m32 -ffreestanding -fno-pic -fno-pie -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables -fno-unwind-tables -mno-sse -O2 -fomit-frame-pointer -c video.c -o video.o
cat > video.ld <<LD
SECTIONS { . = $1; .all : { *(.text*) *(.rodata*) *(.data*) *(.bss*) } /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) } }
LD
ld -m elf_i386 -static -nostdlib -T video.ld -e vm_sync -o video.elf video.o
objcopy -O binary video.elf video.bin
nm video.elf | grep -E " [TtDdBb] " > video.sym
