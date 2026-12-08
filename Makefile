CC = clang
CFLAGS = -O2 -fno-stack-protector -ffixed-x28 -mgeneral-regs-only -fno-builtin -Wall -Wextra -Isrc
LDFLAGS ?= -Wl,-z,max-page-size=16384

SRCS = src/main.c src/vkernel.c src/overlayfs.c src/vproc.c src/vmeta.c src/vseccomp.c src/sandbox.c src/rewriter.c src/checkpoint.c src/elf_loader.c src/trampoline.S
HDRS = src/vroot.h

all: vroot vgpud vwake libvulkan_vroot.so

vroot: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) $(SRCS) $(LDFLAGS) -o vroot

vgpud: src/vgpud.c src/vgpu_proto.h
	$(CC) -O2 -Wall -Wextra -Isrc src/vgpud.c $(LDFLAGS) -ldl -pthread -o vgpud

vwake: src/vwake.c
	$(CC) -O2 -Wall -Wextra src/vwake.c $(LDFLAGS) -o vwake

libvulkan_vroot.so: src/libvulkan_vroot.c src/vgpu_proto.h
	$(CC) -O2 -shared -fPIC -nostdlib -fno-stack-protector -fno-builtin -mno-outline-atomics -Wall -Wextra -Isrc src/libvulkan_vroot.c $(LDFLAGS) -Wl,--soname,libvulkan_vroot.so -o libvulkan_vroot.so

FUZZ_CFLAGS ?= -O2 -Wall -Wextra

fuzz: tests/fuzz_vroot.c tests/fuzz_elf.c tests/fuzz_sandbox.c src/vseccomp.c src/elf_loader.c src/sandbox.c $(HDRS)
	$(CC) $(FUZZ_CFLAGS) -Isrc tests/fuzz_vroot.c -o build_fuzz_vroot
	./build_fuzz_vroot
	$(CC) $(FUZZ_CFLAGS) -Isrc tests/fuzz_elf.c -o build_fuzz_elf
	./build_fuzz_elf
	$(CC) $(FUZZ_CFLAGS) -Isrc tests/fuzz_sandbox.c -o build_fuzz_sandbox -pthread
	./build_fuzz_sandbox
	rm -f build_fuzz_vroot build_fuzz_elf build_fuzz_sandbox

test-security:
	python3 -m unittest discover -s tests -p 'test_*.py' -v

clean:
	rm -f vroot vgpud vwake libvulkan_vroot.so build_fuzz_vroot build_fuzz_elf build_fuzz_sandbox

.PHONY: all fuzz test-security clean
