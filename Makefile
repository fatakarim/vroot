CC = clang
CFLAGS = -O2 -fno-stack-protector -Wall -Wextra -Isrc

SRCS = src/main.c src/vkernel.c src/overlayfs.c src/vproc.c src/sandbox.c src/elf_loader.c src/trampoline.S
HDRS = src/vroot.h

all: vroot

vroot: $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) $(SRCS) -o vroot

clean:
	rm -f vroot

.PHONY: all clean
