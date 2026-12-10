#!/bin/bash
# usage: link.sh BASE  -> interp.bin + interp.sym
set -e
cd "$(dirname "$0")"
gcc -m32 -ffreestanding -fno-pic -fno-pie -fno-stack-protector -fno-builtin -fno-asynchronous-unwind-tables -fno-unwind-tables -mno-sse -O2 -fomit-frame-pointer -c interp.c -o interp.o
ld -m elf_i386 -static -nostdlib -Ttext=$1 -e interp_save --gc-sections -o interp.elf interp.o
objcopy -O binary -j .text interp.elf interp.bin
nm interp.elf | grep -E " T " > interp.sym
