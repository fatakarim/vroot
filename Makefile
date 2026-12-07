CC = clang
CFLAGS = -O2 -fno-stack-protector -ffixed-x28 -mgeneral-regs-only -fno-builtin -Wall -Wextra -Isrc
LDFLAGS ?= -Wl,-z,max-page-size=16384

SRCS = src/main.c src/vkernel.c src/overlayfs.c src/vproc.c src/vmeta.c src/vseccomp.c src/sandbox.c src/rewriter.c src/checkpoint.c src/elf_loader.c src/trampoline.S
HDRS = src/vroot.h

all: vroot vgpud vwake

vroot: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) $(SRCS) $(LDFLAGS) -o vroot

vgpud: src/vgpud.c
	$(CC) -O2 -Wall -Wextra src/vgpud.c $(LDFLAGS) -ldl -o vgpud

vwake: src/vwake.c
	$(CC) -O2 -Wall -Wextra src/vwake.c $(LDFLAGS) -o vwake

fuzz: tests/fuzz_vroot.c src/vseccomp.c $(HDRS)
	$(CC) -O2 -Wall -Wextra -Isrc tests/fuzz_vroot.c -o build_fuzz_vroot
	./build_fuzz_vroot
	rm -f build_fuzz_vroot

clean:
	rm -f vroot vgpud vwake build_fuzz_vroot

.PHONY: all fuzz clean
