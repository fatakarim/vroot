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

FUZZ_CFLAGS ?= -O2 -Wall -Wextra

fuzz: tests/fuzz_vroot.c tests/fuzz_elf.c tests/fuzz_sandbox.c src/vseccomp.c src/elf_loader.c src/sandbox.c $(HDRS)
	$(CC) $(FUZZ_CFLAGS) -Isrc tests/fuzz_vroot.c -o build_fuzz_vroot
	./build_fuzz_vroot
	$(CC) $(FUZZ_CFLAGS) -Isrc tests/fuzz_elf.c -o build_fuzz_elf
	./build_fuzz_elf
	$(CC) $(FUZZ_CFLAGS) -Isrc tests/fuzz_sandbox.c -o build_fuzz_sandbox -lpthread
	./build_fuzz_sandbox
	rm -f build_fuzz_vroot build_fuzz_elf build_fuzz_sandbox

clean:
	rm -f vroot vgpud vwake build_fuzz_vroot build_fuzz_elf build_fuzz_sandbox

.PHONY: all fuzz clean
