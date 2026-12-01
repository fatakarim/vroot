CC = clang
CFLAGS = -O2 -fno-stack-protector -ffixed-x28 -Wall -Wextra -Isrc

SRCS = src/main.c src/vkernel.c src/overlayfs.c src/vproc.c src/vmeta.c src/vseccomp.c src/sandbox.c src/rewriter.c src/checkpoint.c src/elf_loader.c src/trampoline.S
HDRS = src/vroot.h

all: vroot vgpud

vroot: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) $(SRCS) -o vroot

vgpud: src/vgpud.c
	$(CC) -O2 -Wall -Wextra src/vgpud.c -ldl -o vgpud

clean:
	rm -f vroot vgpud

.PHONY: all clean
