// SPDX-License-Identifier: MPL-2.0
// Copyright (c) 2026 Fata Fatikhul Karim (fatakarim)
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#include "vroot.h"

// --- ELF Loader ---
static void record_guest_map(void *addr, size_t len) {
    if (g_guest_map_count < MAX_GUEST_MAPS) {
        g_guest_maps[g_guest_map_count].addr = addr;
        g_guest_maps[g_guest_map_count].len = len;
        g_guest_map_count++;
    }
}

static int elf_parse_hex_u64(const char **pp, uint64_t *out) {
    const char *p = *pp;
    uint64_t v = 0;
    int any = 0;
    while (*p) {
        uint64_t d;
        if (*p >= '0' && *p <= '9') d = (uint64_t)(*p - '0');
        else if (*p >= 'a' && *p <= 'f') d = (uint64_t)(*p - 'a' + 10);
        else if (*p >= 'A' && *p <= 'F') d = (uint64_t)(*p - 'A' + 10);
        else break;
        v = (v << 4) | d;
        any = 1;
        p++;
    }
    *pp = p;
    *out = v;
    return any;
}

static void unmap_all_guest_maps(void) {
    // H-07: Stream /proc/self/maps and unmap EVERY non-protected guest VMA (heap/mmap/dlopen/pthreads),
    // closing the unbounded VMA leak across repeated in-process execve()!
    for (int pass = 0; pass < 32; pass++) {
        int mfd = (int)svc_maps_open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
        if (mfd < 0) break;
        uintptr_t lo_list[128], hi_list[128];
        int n_unmap = 0;
        char rbuf[4096], line[512];
        size_t lpos = 0;
        for (;;) {
            long nr = svc3(__NR_read, mfd, (long)rbuf, sizeof(rbuf));
            if (nr <= 0) break;
            for (long i = 0; i < nr; i++) {
                char c = rbuf[i];
                if (c == '\n') {
                    line[lpos] = '\0';
                    const char *p = line;
                    uint64_t lo = 0, hi = 0;
                    if (elf_parse_hex_u64(&p, &lo) && *p == '-' && (p++, elf_parse_hex_u64(&p, &hi)) && hi > lo) {
                        // Skip kernel special mappings ([vdso], [vvar], [vsyscall], [vectors])
                        int special = 0;
                        for (const char *q = p; *q; q++) {
                            if (q[0] == '[' && (k_strncmp(q, "[vdso]", 6) == 0 ||
                                                k_strncmp(q, "[vvar]", 6) == 0 ||
                                                k_strncmp(q, "[vsyscall]", 10) == 0 ||
                                                k_strncmp(q, "[vectors]", 9) == 0)) {
                                special = 1;
                                break;
                            }
                        }
                        if (!special && !vroot_vma_overlaps_protected((uintptr_t)lo, (uintptr_t)hi)) {
                            if (n_unmap < 128) {
                                lo_list[n_unmap] = (uintptr_t)lo;
                                hi_list[n_unmap] = (uintptr_t)hi;
                                n_unmap++;
                            }
                        }
                    }
                    lpos = 0;
                } else if (lpos + 1 < sizeof(line)) {
                    line[lpos++] = c;
                }
            }
        }
        svc1(__NR_close, mfd);
        if (n_unmap == 0) break;
        for (int i = 0; i < n_unmap; i++) {
            svc2(__NR_munmap, (long)lo_list[i], (long)(hi_list[i] - lo_list[i]));
        }
        if (n_unmap < 128) break;
    }
    for (int i = 0; i < g_guest_map_count; i++) {
        uintptr_t lo = (uintptr_t)g_guest_maps[i].addr;
        if (lo && !vroot_vma_overlaps_protected(lo, lo + g_guest_maps[i].len)) {
            svc2(__NR_munmap, (long)lo, (long)g_guest_maps[i].len);
        }
    }
    g_guest_map_count = 0;
}

struct loaded_elf {
    uintptr_t base;
    uintptr_t entry;
    uintptr_t phdr_vaddr;
    uint16_t phent;
    uint16_t phnum;
    char interp[256];
    int has_interp;
};

static long pread_all(int fd, void *buf, size_t count, off_t offset) {
    size_t done = 0;
    while (done < count) {
        long r = svc4(__NR_pread64, fd, (long)((uint8_t *)buf + done),
                      (long)(count - done), (long)(offset + (off_t)done));
        if (r < 0) {
            if (r == -EINTR) continue;
            return r;
        }
        if (r == 0) break;
        done += (size_t)r;
    }
    return (long)done;
}

// Pure, side-effect-free ELF header & PT_LOAD segment validator/planner (shared with fuzz_elf).
// Validates magic/arch/phnum, guards against 64-bit wraparound & non-power-of-2 p_align, and
// computes contiguous [min_v, max_v) span + page-overlap detection for 4K/16K/64K host pages.
static int elf_validate_plan(const Elf64_Ehdr *eh, const Elf64_Phdr *phdrs, size_t page_sz,
                             uintptr_t *min_v_out, uintptr_t *max_v_out, int *overlap_out) {
    if (!eh || !phdrs || page_sz < 4096 || (page_sz & (page_sz - 1)) != 0) return -ENOEXEC;
    if (eh->e_ident[EI_MAG0] != ELFMAG0 || eh->e_ident[EI_MAG1] != ELFMAG1 ||
        eh->e_ident[EI_MAG2] != ELFMAG2 || eh->e_ident[EI_MAG3] != ELFMAG3 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_machine != EM_AARCH64 ||
        (eh->e_type != ET_EXEC && eh->e_type != ET_DYN)) {
        return -ENOEXEC;
    }
    if (eh->e_phnum == 0 || eh->e_phnum > 256 || eh->e_phentsize != sizeof(Elf64_Phdr) ||
        eh->e_phoff > (uint64_t)0x7fffffffULL) {
        return -ENOEXEC;
    }

    uintptr_t pmask = (uintptr_t)(page_sz - 1);
    uintptr_t min_v = (uintptr_t)-1;
    uintptr_t max_v = 0;
    uintptr_t prev_hi = 0;
    uintptr_t prev_vaddr = 0;
    int have_load = 0;
    int overlap = 0;

    for (int i = 0; i < eh->e_phnum; i++) {
        if (phdrs[i].p_type != PT_LOAD) continue;
        if (phdrs[i].p_filesz > phdrs[i].p_memsz || phdrs[i].p_offset > (uint64_t)0x7fffffffULL) {
            return -ENOEXEC;
        }
        if (phdrs[i].p_offset + phdrs[i].p_filesz < phdrs[i].p_offset) {
            return -ENOEXEC;
        }
        if (phdrs[i].p_align > 1 && (phdrs[i].p_align & (phdrs[i].p_align - 1)) != 0) {
            return -ENOEXEC;
        }
        if (phdrs[i].p_memsz == 0) continue;
        // Guard against 64-bit address wraparound in vaddr + memsz or page-up rounding
        if (phdrs[i].p_vaddr > (uint64_t)0x00007ffffffff000ULL ||
            phdrs[i].p_memsz > (uint64_t)0x80000000ULL ||
            phdrs[i].p_vaddr + phdrs[i].p_memsz < phdrs[i].p_vaddr) {
            return -ENOEXEC;
        }
        // ELF requires PT_LOAD segments in ascending p_vaddr order (relied on by prev_hi overlap tracking).
        if (have_load && phdrs[i].p_vaddr < prev_vaddr) {
            return -ENOEXEC;
        }
        have_load = 1;
        prev_vaddr = phdrs[i].p_vaddr;
        uintptr_t lo = (uintptr_t)phdrs[i].p_vaddr & ~pmask;
        uint64_t end_raw = phdrs[i].p_vaddr + phdrs[i].p_memsz;
        if (end_raw > (uint64_t)UINTPTR_MAX - (uint64_t)pmask) return -ENOEXEC;
        uintptr_t hi = (uintptr_t)((end_raw + (uint64_t)pmask) & ~(uint64_t)pmask);
        if (hi <= lo) return -ENOEXEC;
        if (prev_hi > lo) overlap = 1;
        if (hi > prev_hi) prev_hi = hi;
        if (lo < min_v) min_v = lo;
        if (hi > max_v) max_v = hi;
    }

    if (min_v >= max_v || (max_v - min_v) > (size_t)0x80000000UL ||
        (eh->e_type == ET_EXEC && min_v < page_sz)) {
        return -ENOEXEC;
    }
    // M6: Validate e_entry lies inside mapped range and PT_PHDR has sane bounds
    if (eh->e_entry != 0 && (eh->e_entry < min_v || eh->e_entry >= max_v)) {
        return -ENOEXEC;
    }
    for (int i = 0; i < eh->e_phnum; i++) {
        if (phdrs[i].p_type == PT_PHDR) {
            if (phdrs[i].p_filesz > phdrs[i].p_memsz ||
                phdrs[i].p_vaddr + phdrs[i].p_memsz < phdrs[i].p_vaddr) {
                return -ENOEXEC;
            }
            int in_load = 0;
            uint64_t ph_end = phdrs[i].p_vaddr + phdrs[i].p_memsz;
            for (int j = 0; j < eh->e_phnum; j++) {
                if (phdrs[j].p_type != PT_LOAD || phdrs[j].p_memsz == 0) continue;
                uint64_t l_lo = phdrs[j].p_vaddr;
                uint64_t l_hi = phdrs[j].p_vaddr + phdrs[j].p_memsz;
                if (phdrs[i].p_vaddr >= l_lo && ph_end <= l_hi) {
                    in_load = 1;
                    break;
                }
            }
            if (!in_load) return -ENOEXEC;
        }
    }
    if (min_v_out) *min_v_out = min_v;
    if (max_v_out) *max_v_out = max_v;
    if (overlap_out) *overlap_out = overlap;
    return 0;
}

static int load_elf_file(const char *host_path, struct loaded_elf *out) {
    k_memset(out, 0, sizeof(*out));
    int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)host_path, O_RDONLY, 0);
    if (fd < 0) return fd;

    Elf64_Ehdr eh;
    if (pread_all(fd, &eh, sizeof(eh), 0) != (long)sizeof(eh)) {
        svc1(__NR_close, fd);
        return -ENOEXEC;
    }
    if (eh.e_ident[EI_MAG0] != ELFMAG0 || eh.e_ident[EI_MAG1] != ELFMAG1 ||
        eh.e_ident[EI_MAG2] != ELFMAG2 || eh.e_ident[EI_MAG3] != ELFMAG3 ||
        eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_machine != EM_AARCH64 ||
        (eh.e_type != ET_EXEC && eh.e_type != ET_DYN)) {
        svc1(__NR_close, fd);
        return -ENOEXEC;
    }
    if (eh.e_phnum == 0 || eh.e_phnum > 256 || eh.e_phentsize != sizeof(Elf64_Phdr) ||
        eh.e_phoff > (uint64_t)0x7fffffffULL) {
        svc1(__NR_close, fd);
        return -ENOEXEC;
    }

    Elf64_Phdr phdrs[256];
    size_t ph_bytes = (size_t)eh.e_phnum * sizeof(Elf64_Phdr);
    if (pread_all(fd, phdrs, ph_bytes, (off_t)eh.e_phoff) != (long)ph_bytes) {
        svc1(__NR_close, fd);
        return -ENOEXEC;
    }

    uintptr_t min_v = (uintptr_t)-1;
    uintptr_t max_v = 0;
    if (elf_validate_plan(&eh, phdrs, g_page_size, &min_v, &max_v, NULL) != 0) {
        svc1(__NR_close, fd);
        return -ENOEXEC;
    }
    for (int i = 0; i < eh.e_phnum; i++) {
        if (phdrs[i].p_type == PT_INTERP) {
            if (phdrs[i].p_filesz == 0 || phdrs[i].p_filesz >= sizeof(out->interp) ||
                phdrs[i].p_offset > (uint64_t)0x7fffffffULL) {
                svc1(__NR_close, fd);
                return -ENOEXEC;
            }
            if (pread_all(fd, out->interp, phdrs[i].p_filesz, (off_t)phdrs[i].p_offset) !=
                (long)phdrs[i].p_filesz) {
                svc1(__NR_close, fd);
                return -ENOEXEC;
            }
            out->interp[phdrs[i].p_filesz] = '\0';
            out->has_interp = 1;
        }
    }

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
    size_t total_sz = max_v - min_v;
    int map_flags = MAP_PRIVATE | MAP_ANONYMOUS;
    void *hint = NULL;
    if (eh.e_type == ET_EXEC) {
        // C-09: Reject any ET_EXEC mapping that overlaps vroot host/internal VMAs and prefer MAP_FIXED_NOREPLACE!
        if (vroot_vma_overlaps_protected(min_v, max_v) ||
            (g_pt_scratch_lo && g_pt_scratch_hi && min_v < g_pt_scratch_hi && max_v > g_pt_scratch_lo)) {
            svc1(__NR_close, fd);
            return -EACCES;
        }
        hint = (void *)min_v;
        map_flags |= MAP_FIXED_NOREPLACE;
    }
    // Reserve full contiguous address span as PROT_NONE first (just like Linux fs/binfmt_elf.c!)
    long mapped = svc6(__NR_mmap, (long)hint, (long)total_sz,
                       PROT_NONE, map_flags, -1, 0);
    if (eh.e_type == ET_EXEC && (mapped == -EOPNOTSUPP || mapped == -EINVAL)) {
        // Pre-4.17 kernel fallback (already verified non-overlap with protected VMAs above)
        mapped = svc6(__NR_mmap, (long)hint, (long)total_sz,
                      PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    }
    if (eh.e_type == ET_EXEC && mapped == -EEXIST) {
        svc1(__NR_close, fd);
        return -EACCES;
    }
    if (mapped < 0 && mapped > -4096) {
        svc1(__NR_close, fd);
        return (int)mapped;
    }
    uintptr_t load_bias = (eh.e_type == ET_DYN) ? ((uintptr_t)mapped - min_v) : 0;
    record_guest_map((void *)mapped, total_sz);

    uintptr_t phdr_vaddr = 0;
    uintptr_t prev_hi = 0;
    int prev_prot = 0;
    int has_page_overlap = 0;
    for (int i = 0; i < eh.e_phnum; i++) {
        if (phdrs[i].p_type == PT_PHDR) phdr_vaddr = load_bias + phdrs[i].p_vaddr;
        if (phdrs[i].p_type != PT_LOAD || phdrs[i].p_memsz == 0) continue;

        int prot = 0;
        if (phdrs[i].p_flags & PF_R) prot |= PROT_READ;
        if (phdrs[i].p_flags & PF_W) prot |= PROT_WRITE;
        if (phdrs[i].p_flags & PF_X) prot |= PROT_EXEC;

        uintptr_t vaddr = load_bias + phdrs[i].p_vaddr;
        uintptr_t seg_lo = k_page_down(vaddr);
        uintptr_t file_hi = k_page_up(vaddr + phdrs[i].p_filesz);
        uintptr_t mem_hi  = k_page_up(vaddr + phdrs[i].p_memsz);
        uintptr_t pmask = (uintptr_t)(g_page_size - 1);
        int overlap = (prev_hi > seg_lo);
        if (overlap) has_page_overlap = 1;
        int force_anon_exec = (g_vstate && g_vstate->anon_exec && (prot & PROT_EXEC));

        if (!force_anon_exec && !overlap && ((phdrs[i].p_offset & pmask) == (phdrs[i].p_vaddr & pmask)) && phdrs[i].p_filesz > 0) {
            // File-backed mmap directly with final prot (avoids RW->RX execmem & shares clean code pages!)
            off_t file_off = (off_t)(phdrs[i].p_offset & ~pmask);
            long r = svc6(__NR_mmap, (long)seg_lo, (long)(file_hi - seg_lo),
                          prot, MAP_PRIVATE | MAP_FIXED, fd, (long)file_off);
            if (r < 0 && r > -4096) {
                svc1(__NR_close, fd);
                return (int)r;
            }
            // Zero-fill trailing .bss bytes in the last file-backed writable page
            if ((phdrs[i].p_flags & PF_W) && (vaddr + phdrs[i].p_filesz) < file_hi) {
                size_t zlen = file_hi - (vaddr + phdrs[i].p_filesz);
                k_memset((void *)(vaddr + phdrs[i].p_filesz), 0, zlen);
            }
            // Map remaining anonymous .bss pages if p_memsz > file_hi
            if (mem_hi > file_hi) {
                long br = svc6(__NR_mmap, (long)file_hi, (long)(mem_hi - file_hi),
                               prot, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                if (br < 0 && br > -4096) {
                    svc1(__NR_close, fd);
                    return (int)br;
                }
            }
        } else {
            // Anon-exec (--anon-exec / targetSdk 35+ bypass) or 16K/64K shared-page/unaligned PT_LOAD fallback
            uintptr_t map_lo = overlap ? prev_hi : seg_lo;
            if (mem_hi > map_lo) {
                long r = svc6(__NR_mmap, (long)map_lo, (long)(mem_hi - map_lo),
                              PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                if (r < 0 && r > -4096) {
                    svc1(__NR_close, fd);
                    return (int)r;
                }
            }
            uintptr_t ov_hi = (prev_hi < mem_hi) ? prev_hi : mem_hi;
            if (overlap && ov_hi > seg_lo) {
                svc3(__NR_mprotect, (long)seg_lo, (long)(ov_hi - seg_lo), PROT_READ | PROT_WRITE);
            }
            if (phdrs[i].p_filesz > 0) {
                uintptr_t rd_dst = vaddr;
                off_t rd_off = (off_t)phdrs[i].p_offset;
                size_t rd_len = (size_t)phdrs[i].p_filesz;
                // When loading non-overlapping aligned segments via anon memory, preserve any
                // leading in-page bytes [seg_lo, vaddr) just like file-backed mmap().
                if (!overlap && vaddr > seg_lo && ((phdrs[i].p_offset & pmask) == (phdrs[i].p_vaddr & pmask))) {
                    size_t lead = (size_t)(vaddr - seg_lo);
                    if (phdrs[i].p_offset >= (uint64_t)lead) {
                        rd_dst = seg_lo;
                        rd_off -= (off_t)lead;
                        rd_len += lead;
                    }
                }
                if (pread_all(fd, (void *)rd_dst, rd_len, rd_off) != (long)rd_len) {
                    svc1(__NR_close, fd);
                    return -EIO;
                }
            }
            if (phdrs[i].p_memsz > phdrs[i].p_filesz) {
                k_memset((void *)(vaddr + phdrs[i].p_filesz), 0, phdrs[i].p_memsz - phdrs[i].p_filesz);
            }
            if (overlap && ov_hi > seg_lo) {
                int mprot = prev_prot | prot;
                if (mprot & PROT_EXEC) __builtin___clear_cache((char *)seg_lo, (char *)ov_hi);
                long mr = svc3(__NR_mprotect, (long)seg_lo, (long)(ov_hi - seg_lo), mprot);
                if (mr < 0) {
                    svc1(__NR_close, fd);
                    return (int)mr;
                }
            }
            if (mem_hi > map_lo && prot != (PROT_READ | PROT_WRITE)) {
                if (prot & PROT_EXEC) __builtin___clear_cache((char *)map_lo, (char *)mem_hi);
                long mr = svc3(__NR_mprotect, (long)map_lo, (long)(mem_hi - map_lo), prot);
                if (mr < 0) {
                    svc1(__NR_close, fd);
                    return (int)mr;
                }
            }
        }
        if (mem_hi > prev_hi) {
            prev_hi = mem_hi;
            prev_prot = prot;
        } else if (overlap) {
            prev_prot |= prot;
        }
        if (force_anon_exec && !(g_vstate && g_vstate->no_rewrite) && mem_hi > seg_lo) {
            vroot_rw_register_anon_elf(seg_lo, mem_hi, 0, 1, load_bias, fd, 0);
        }

        if (!phdr_vaddr && eh.e_phoff >= phdrs[i].p_offset &&
            ph_bytes <= phdrs[i].p_filesz &&
            eh.e_phoff - phdrs[i].p_offset <= phdrs[i].p_filesz - ph_bytes) {
            phdr_vaddr = load_bias + phdrs[i].p_vaddr + (eh.e_phoff - phdrs[i].p_offset);
        }
    }

    // 4K-ELF on 16 KiB / 64 KiB host-page compatibility sanitizer:
    // When two PT_LOAD segments share a host page (e.g. a 4K-aligned guest binary on a 16K/64K kernel),
    // two dynamic-linker invariants break unless the in-memory copy of AT_PHDR is adjusted:
    //   1. musl's reclaim_gaps() assumes [p_vaddr & -PAGE_SIZE, p_vaddr) of a PF_R|PF_W PT_LOAD is unused
    //      padding and donates it to malloc(), overwriting .text/.dynstr on the shared host page!
    //   2. Dynamic linker PT_GNU_RELRO mprotect(..., PROT_READ) strips PROT_EXEC from .text or PROT_WRITE
    //      from non-RELRO .data/.bss residing on the same 16K/64K host page!
    // Patch ONLY the private mapped copy at phdr_vaddr when has_page_overlap is true (zero effect on 4K hosts
    // or properly 16K/64K-aligned binaries).
    if (has_page_overlap && phdr_vaddr != 0) {
#ifndef PT_GNU_RELRO
#define PT_GNU_RELRO 0x6474e552U
#endif
        uintptr_t ph_end_va = 0;
        int phdr_in_mapped_load = 0;
        if (!__builtin_add_overflow(phdr_vaddr, (uintptr_t)ph_bytes, &ph_end_va)) {
            for (int j = 0; j < eh.e_phnum; j++) {
                if (phdrs[j].p_type != PT_LOAD || phdrs[j].p_memsz == 0) continue;
                uintptr_t llo = load_bias + phdrs[j].p_vaddr;
                uintptr_t lhi = llo + phdrs[j].p_filesz;
                if (phdr_vaddr >= llo && ph_end_va <= lhi) {
                    phdr_in_mapped_load = 1;
                    break;
                }
            }
        }
        if (!phdr_in_mapped_load) {
            svc1(__NR_close, fd);
            return -ENOEXEC;
        }
        uintptr_t ph_lo = k_page_down(phdr_vaddr);
        uintptr_t ph_hi = k_page_up(ph_end_va);
        int ph_prot = 0;
        for (int j = 0; j < eh.e_phnum; j++) {
            if (phdrs[j].p_type != PT_LOAD || phdrs[j].p_memsz == 0) continue;
            uintptr_t slo = k_page_down(load_bias + phdrs[j].p_vaddr);
            uintptr_t shi = k_page_up(load_bias + phdrs[j].p_vaddr + phdrs[j].p_memsz);
            if (shi > ph_lo && slo < ph_hi) {
                if (phdrs[j].p_flags & PF_R) ph_prot |= PROT_READ;
                if (phdrs[j].p_flags & PF_W) ph_prot |= PROT_WRITE;
                if (phdrs[j].p_flags & PF_X) ph_prot |= PROT_EXEC;
            }
        }
        if (ph_prot == 0) ph_prot = PROT_READ;
        if (!(ph_prot & PROT_WRITE)) {
            svc3(__NR_mprotect, (long)ph_lo, (long)(ph_hi - ph_lo), PROT_READ | PROT_WRITE);
        }
        Elf64_Phdr *mem_ph = (Elf64_Phdr *)phdr_vaddr;
        for (int i = 0; i < eh.e_phnum; i++) {
            if (mem_ph[i].p_type == PT_LOAD && (mem_ph[i].p_flags & PF_W) && mem_ph[i].p_memsz > 0) {
                uintptr_t slo = k_page_down(mem_ph[i].p_vaddr);
                uintptr_t shi = k_page_up(mem_ph[i].p_vaddr + mem_ph[i].p_memsz);
                int collides = 0;
                for (int j = 0; j < eh.e_phnum; j++) {
                    if (j == i || phdrs[j].p_type != PT_LOAD || phdrs[j].p_memsz == 0) continue;
                    uintptr_t olo = k_page_down(phdrs[j].p_vaddr);
                    uintptr_t ohi = k_page_up(phdrs[j].p_vaddr + phdrs[j].p_memsz);
                    if (ohi > slo && olo < shi) { collides = 1; break; }
                }
                if (collides) {
                    // Align reported RW PT_LOAD span to host page boundaries so musl reclaim_gaps()
                    // sees a 0-byte gap and never donates .text/.dynstr/ELF-header to malloc()!
                    mem_ph[i].p_vaddr = slo;
                    mem_ph[i].p_paddr = slo;
                    mem_ph[i].p_memsz = shi - slo;
                    mem_ph[i].p_filesz = shi - slo;
                }
            } else if (mem_ph[i].p_type == PT_GNU_RELRO && mem_ph[i].p_memsz > 0) {
                uint64_t relro_end = 0;
                if (__builtin_add_overflow(mem_ph[i].p_vaddr, mem_ph[i].p_memsz, &relro_end)) {
                    mem_ph[i].p_filesz = 0;
                    mem_ph[i].p_memsz = 0;
                    continue;
                }
                uintptr_t rlo = k_page_down(mem_ph[i].p_vaddr);
                uintptr_t rhi = k_page_up(relro_end);
                int unsafe_relro = 0;
                for (int j = 0; j < eh.e_phnum; j++) {
                    if (phdrs[j].p_type != PT_LOAD || phdrs[j].p_memsz == 0) continue;
                    uintptr_t olo = k_page_down(phdrs[j].p_vaddr);
                    uintptr_t ohi = k_page_up(phdrs[j].p_vaddr + phdrs[j].p_memsz);
                    if (ohi <= rlo || olo >= rhi) continue;
                    if (phdrs[j].p_flags & PF_X) { unsafe_relro = 1; break; }
                    if ((phdrs[j].p_flags & PF_W) &&
                        (phdrs[j].p_vaddr < mem_ph[i].p_vaddr ||
                         phdrs[j].p_vaddr + phdrs[j].p_memsz > mem_ph[i].p_vaddr + mem_ph[i].p_memsz)) {
                        unsafe_relro = 1;
                        break;
                    }
                }
                if (unsafe_relro) {
                    mem_ph[i].p_filesz = 0;
                    mem_ph[i].p_memsz = 0;
                }
            }
        }
        if (!(ph_prot & PROT_WRITE)) {
            if (ph_prot & PROT_EXEC) __builtin___clear_cache((char *)ph_lo, (char *)ph_hi);
            svc3(__NR_mprotect, (long)ph_lo, (long)(ph_hi - ph_lo), ph_prot);
        }
    }

    // Dynamic Binary Syscall Rewriting (Zero-SIGSYS):
    // Prefer exact SHF_EXECINSTR sections when section headers are present (never scanning .rodata!),
    // otherwise fall back to PF_X PT_LOAD segments for fully stripped binaries.
    // On 16K/64K kernels, a host page shared between RX (.text) and RW (.data/.got) MUST keep PROT_WRITE!
    if (!(g_vstate && g_vstate->no_rewrite)) {
        // Inline helper block: split [r_lo, r_hi) across host-page boundaries that overlap any PF_W PT_LOAD
        int rewrote_via_shdr = 0;
        if (eh.e_shoff > 0 && eh.e_shnum > 0 && eh.e_shnum <= 4096 &&
            eh.e_shentsize == sizeof(Elf64_Shdr)) {
            for (uint16_t base = 0; base < eh.e_shnum; base += 32) {
                Elf64_Shdr shdrs[32];
                uint16_t cnt = (uint16_t)(eh.e_shnum - base);
                if (cnt > 32) cnt = 32;
                size_t sh_bytes = (size_t)cnt * sizeof(Elf64_Shdr);
                off_t sh_off = (off_t)(eh.e_shoff + (uint64_t)base * sizeof(Elf64_Shdr));
                if (pread_all(fd, shdrs, sh_bytes, sh_off) != (long)sh_bytes) break;
                rewrote_via_shdr = 1;
                for (uint16_t s = 0; s < cnt; s++) {
                    if ((shdrs[s].sh_flags & SHF_EXECINSTR) &&
                        (shdrs[s].sh_flags & SHF_ALLOC) &&
                        shdrs[s].sh_type != SHT_NOBITS &&
                        shdrs[s].sh_size >= 4) {
                        // C-09: Reject integer overflow & require [cur, end) to lie strictly inside an executable PT_LOAD!
                        uintptr_t cur = 0, end = 0;
                        if (__builtin_add_overflow(load_bias, (uintptr_t)shdrs[s].sh_addr, &cur) ||
                            __builtin_add_overflow(cur, (uintptr_t)shdrs[s].sh_size, &end) ||
                            end <= cur) {
                            continue;
                        }
                        int in_exec_load = 0;
                        for (int j = 0; j < eh.e_phnum; j++) {
                            if (phdrs[j].p_type == PT_LOAD && (phdrs[j].p_flags & PF_X) && phdrs[j].p_filesz > 0) {
                                uintptr_t slo = load_bias + phdrs[j].p_vaddr;
                                uintptr_t shi = slo + phdrs[j].p_filesz;
                                if (cur >= slo && end <= shi) { in_exec_load = 1; break; }
                            }
                        }
                        if (!in_exec_load) continue;
                        while (cur < end) {
                            uintptr_t pg = k_page_down(cur);
                            uintptr_t nxt = pg + g_page_size;
                            if (nxt > end) nxt = end;
                            int w = 0;
                            for (int j = 0; j < eh.e_phnum; j++) {
                                if (phdrs[j].p_type == PT_LOAD && (phdrs[j].p_flags & PF_W)) {
                                    uintptr_t wlo = k_page_down(load_bias + phdrs[j].p_vaddr);
                                    uintptr_t whi = k_page_up(load_bias + phdrs[j].p_vaddr + phdrs[j].p_memsz);
                                    if (pg >= wlo && pg < whi) { w = 1; break; }
                                }
                            }
                            vroot_rewrite_region_prot(cur, (size_t)(nxt - cur),
                                                      w ? (PROT_READ | PROT_WRITE | PROT_EXEC) : (PROT_READ | PROT_EXEC));
                            cur = nxt;
                        }
                    }
                }
            }
        }
        if (!rewrote_via_shdr) {
            for (int i = 0; i < eh.e_phnum; i++) {
                if (phdrs[i].p_type == PT_LOAD && (phdrs[i].p_flags & PF_X) && phdrs[i].p_filesz >= 4) {
                    uintptr_t cur = load_bias + phdrs[i].p_vaddr;
                    uintptr_t end = cur + (size_t)phdrs[i].p_filesz;
                    while (cur < end) {
                        uintptr_t pg = k_page_down(cur);
                        uintptr_t nxt = pg + g_page_size;
                        if (nxt > end) nxt = end;
                        int w = 0;
                        for (int j = 0; j < eh.e_phnum; j++) {
                            if (phdrs[j].p_type == PT_LOAD && (phdrs[j].p_flags & PF_W)) {
                                uintptr_t wlo = k_page_down(load_bias + phdrs[j].p_vaddr);
                                uintptr_t whi = k_page_up(load_bias + phdrs[j].p_vaddr + phdrs[j].p_memsz);
                                if (pg >= wlo && pg < whi) { w = 1; break; }
                            }
                        }
                        vroot_rewrite_region_prot(cur, (size_t)(nxt - cur),
                                                  w ? (PROT_READ | PROT_WRITE | PROT_EXEC) : (PROT_READ | PROT_EXEC));
                        cur = nxt;
                    }
                }
            }
        }
    }

    svc1(__NR_close, fd);
    out->base = load_bias;
    out->entry = load_bias + eh.e_entry;
    out->phdr_vaddr = phdr_vaddr;
    out->phent = eh.e_phentsize;
    out->phnum = eh.e_phnum;
    return 0;
}

static void close_cloexec_fds(void) {
    // M6: Enumerate /proc/self/fd in batches of 512 so processes with > 512 FD_CLOEXEC FDs close ALL of them!
    int keep_vmeta = vmeta_internal_fd();
    for (int pass = 0; pass < 64; pass++) {
        int dfd = (int)svc4(__NR_openat, AT_FDCWD, (long)"/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
        if (dfd < 0) {
            if (pass == 0) {
                for (int fd = 3; fd < 1024; fd++) {
                    if (fd == keep_vmeta) continue;
                    long fl = svc2(__NR_fcntl, fd, F_GETFD);
                    if (fl >= 0 && (fl & FD_CLOEXEC)) svc1(__NR_close, fd);
                }
            }
            return;
        }
        int to_close[512];
        int nclose = 0;
        char buf[4096];
        for (;;) {
            long n = svc3(__NR_getdents64, dfd, (long)buf, sizeof(buf));
            if (n <= 0) break;
            long pos = 0;
            while (pos < n) {
                struct v_dirent64 *d = (struct v_dirent64 *)(buf + pos);
                if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                    int fd = (int)k_atou(d->d_name);
                    if (fd >= 3 && fd != dfd && fd != keep_vmeta) {
                        long fl = svc2(__NR_fcntl, fd, F_GETFD);
                        if (fl >= 0 && (fl & FD_CLOEXEC) && nclose < 512) {
                            to_close[nclose++] = fd;
                        }
                    }
                }
                pos += d->d_reclen;
            }
        }
        svc1(__NR_close, dfd);
        for (int i = 0; i < nclose; i++) svc1(__NR_close, to_close[i]);
        if (nclose < 512) break;
    }
}

void debug_segv_handler(int sig, siginfo_t *info, void *uctx) {
    ucontext_t *uc = (ucontext_t *)uctx;
    char b[32];
    k_write_str(2, "\n[VROOT CRASH] sig="); k_utoa((unsigned long)sig, b); k_write_str(2, b);
    k_write_str(2, " exe="); k_write_str(2, g_current_exe);
    k_write_str(2, " addr="); k_hex64((uint64_t)(uintptr_t)info->si_addr, b); k_write_str(2, b);
    k_write_str(2, " pc="); k_hex64(uc->uc_mcontext.pc, b); k_write_str(2, b);
    k_write_str(2, " lr="); k_hex64(uc->uc_mcontext.regs[30], b); k_write_str(2, b);
    k_write_str(2, " sp="); k_hex64(uc->uc_mcontext.sp, b); k_write_str(2, b);
    k_write_str(2, " base0="); k_hex64(g_guest_map_count > 0 ? (uint64_t)(uintptr_t)g_guest_maps[0].addr : 0, b); k_write_str(2, b);
    k_write_str(2, " si_code="); k_utoa((unsigned long)info->si_code, b); k_write_str(2, b);
    if (sig == SIGILL) {
        // The faulting instruction word is readable for SIGILL (the page is executable)!
        k_write_str(2, " insn="); k_hex64((uint64_t)*(volatile uint32_t *)(uintptr_t)uc->uc_mcontext.pc, b); k_write_str(2, b);
    }
    k_write_str(2, "\n");
    svc1(__NR_exit_group, 139);
}

void kill_sibling_thread_handler(int sig) {
    (void)sig;
    // SYS_exit (93) terminates ONLY this thread (leaving the execve thread alive!)
    svc1(__NR_exit, 0);
}

static volatile int g_exec_stage_lock = 0;

// Userspace equivalent of Linux kernel de_thread(): terminate all sibling threads before unmapping ELF!
static void terminate_sibling_threads(void) {
    long my_pid = svc1(__NR_getpid, 0);
    long my_tid = svc1(__NR_gettid, 0);

    struct linux_dirent64 {
        uint64_t d_ino;
        int64_t  d_off;
        uint16_t d_reclen;
        uint8_t  d_type;
        char     d_name[];
    };

    for (int round = 0; round < 100; round++) {
        int dfd = (int)svc4(__NR_openat, AT_FDCWD, (long)"/proc/self/task", O_RDONLY | O_DIRECTORY, 0);
        if (dfd < 0) return;
        char buf[2048];
        int others = 0;
        for (;;) {
            long n = svc3(__NR_getdents64, dfd, (long)buf, sizeof(buf));
            if (n <= 0) break;
            long pos = 0;
            while (pos < n) {
                struct linux_dirent64 *d = (struct linux_dirent64 *)(buf + pos);
                if (d->d_name[0] >= '0' && d->d_name[0] <= '9') {
                    long tid = (long)k_atou(d->d_name);
                    if (tid != my_tid && tid > 0) {
                        others++;
                        svc3(__NR_tgkill, my_pid, tid, VROOT_KILL_THREAD_SIG);
                    }
                }
                pos += d->d_reclen;
            }
        }
        svc1(__NR_close, dfd);
        if (others == 0) return;
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 2000000 }; // 2ms
        svc2(__NR_nanosleep, (long)&ts, 0);
    }
    // H5.3: Never unmap live code out from under an unkillable sibling thread!
    k_write_str(2, "vroot: timeout terminating sibling threads during execve\n");
    svc1(__NR_exit_group, 126);
}

static void reset_signals_on_exec(void) {
    struct kernel_sigaction {
        void *sa_handler_fn;
        unsigned long sa_flags;
        void *sa_restorer;
        uint64_t sa_mask;
    };
    struct kernel_sigaction old_sa, dfl_sa;
    k_memset(&dfl_sa, 0, sizeof(dfl_sa));
    dfl_sa.sa_handler_fn = (void *)SIG_DFL;

    for (int sig = 1; sig < 64; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP || sig == SIGSYS ||
            sig == VROOT_CKPT_SIG || sig == VROOT_KILL_THREAD_SIG) continue;
        if (g_vstate && g_vstate->debug && (sig == SIGSEGV || sig == SIGTRAP || sig == SIGILL || sig == SIGBUS)) continue;
        long r = svc4(__NR_rt_sigaction, sig, 0, (long)&old_sa, 8);
        if (r == 0 && old_sa.sa_handler_fn != (void *)SIG_IGN &&
            old_sa.sa_handler_fn != (void *)SIG_DFL) {
            svc4(__NR_rt_sigaction, sig, (long)&dfl_sa, 0, 8);
        }
    }
}

void __attribute__((noreturn)) in_process_execve_trampoline(void) {
    // H-07: Shield async signals and reset guest signal handlers + sigaltstack BEFORE unmapping guest .text!
    uint64_t exec_sm = k_async_sig_shield_enter();
    terminate_sibling_threads();
    reset_signals_on_exec();
    vkernel_reset_sigactions_on_exec();
    {
        stack_t ss = { .ss_sp = NULL, .ss_flags = SS_DISABLE, .ss_size = 0 };
        svc2(__NR_sigaltstack, (long)&ss, 0);
    }
    vkernel_detach_shm_on_exec();
    vroot_rewriter_reset_on_exec();
    unmap_all_guest_maps();
    close_cloexec_fds();
    vofd_on_exec();
    // Reset OverlayFS directory merge tracking table, vproc, path cache & ALL process-local locks after execve
    g_ovl_lock = 0;
    g_shm_att_lock = 0;
    g_exec_stage_lock = 0;
    vmeta_reset_local_lock();
    vseccomp_reset_lock();
    ovl_pcache_reset();
    vproc_dir_reset();
    vroot_ckpt_reset_on_exec();
    vtid_reset_on_fork_or_exec();
    {
        uintptr_t bss0 = vtid_boot_altstack_for_slot(0);
        if (bss0) {
            stack_t ss = { .ss_sp = (void *)bss0, .ss_flags = 0, .ss_size = VTID_BOOT_ALTSTACK_SLOT_SZ };
            svc2(__NR_sigaltstack, (long)&ss, 0);
        }
    }
    __atomic_store_n(&g_ovl_dir_active, 0, __ATOMIC_RELEASE);
    for (int i = 0; i < MAX_OVL_DIRS; i++) {
        __atomic_store_n(&g_ovl_dirs[i].seen_ext_hi, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_ovl_dirs[i].seen_ext_lo, 0, __ATOMIC_RELEASE);
        if (g_ovl_dirs[i].in_use && g_ovl_dirs[i].seen_ext && g_ovl_dirs[i].seen_cap > 0) {
            size_t msz = (size_t)k_page_up((uintptr_t)g_ovl_dirs[i].seen_cap * sizeof(uint64_t));
            svc2(__NR_munmap, (long)g_ovl_dirs[i].seen_ext, (long)msz);
        }
        g_ovl_dirs[i].seen_ext = NULL;
        g_ovl_dirs[i].seen_cap = 0;
        g_ovl_dirs[i].in_use = 0;
        g_ovl_dirs[i].fd = -1;
        g_ovl_dirs[i].lower_fd = -1;
    }
    // Ensure SIGSYS / checkpoint / kill-thread signals are unblocked before entering new guest image!
    {
        uint64_t unblock = (1ULL << (SIGSYS - 1)) | (1ULL << (VROOT_CKPT_SIG - 1)) | (1ULL << (VROOT_KILL_THREAD_SIG - 1));
        svc4(__NR_rt_sigprocmask, SIG_UNBLOCK, (long)&unblock, 0, 8);
    }

    char final_host[MAX_PATH];
    char final_guest[MAX_PATH];
    k_strlcpy(final_host, g_exec_host_path, sizeof(final_host));
    k_strlcpy(final_guest, g_exec_guest_path, sizeof(final_guest));

    static char sb_buf[20480];
    size_t sb_off = 0;

    int shebang_depth = 0;
    while (shebang_depth < 5) {
        int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)final_host, O_RDONLY, 0);
        if (fd < 0) break;
        char hdr[256];
        long n = pread_all(fd, hdr, sizeof(hdr) - 1, 0);
        svc1(__NR_close, fd);
        if (n < 3 || hdr[0] != '#' || hdr[1] != '!') break;
        hdr[n] = '\0';

        char *p = hdr + 2;
        while (*p == ' ' || *p == '\t') p++;
        char *interp = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
        char *opt_arg = NULL;
        if (*p == ' ' || *p == '\t') {
            *p++ = '\0';
            while (*p == ' ' || *p == '\t') p++;
            if (*p && *p != '\n' && *p != '\r') {
                opt_arg = p;
                while (*p && *p != '\n' && *p != '\r') p++;
                while (p > opt_arg && (p[-1] == ' ' || p[-1] == '\t')) p--;
                *p = '\0';
            }
        } else {
            *p = '\0';
        }
        if (!interp[0]) break;

        size_t ilen = k_strlen(interp) + 1;
        size_t olen = opt_arg ? (k_strlen(opt_arg) + 1) : 0;
        size_t glen = k_strlen(final_guest) + 1;
        if (ilen > sizeof(sb_buf) || olen > sizeof(sb_buf) || glen > sizeof(sb_buf) ||
            sb_off + ilen + olen + glen > sizeof(sb_buf)) {
            k_write_str(2, "vroot: shebang buffer overflow\n");
            svc1(__NR_exit_group, 126);
        }
        char *s_interp = sb_buf + sb_off;
        k_memcpy(s_interp, interp, ilen);
        sb_off += ilen;

        char *s_opt = NULL;
        if (opt_arg) {
            s_opt = sb_buf + sb_off;
            k_memcpy(s_opt, opt_arg, olen);
            sb_off += olen;
        }

        char *s_script = sb_buf + sb_off;
        k_memcpy(s_script, final_guest, glen);
        sb_off += glen;

        int shift = opt_arg ? 2 : 1;
        if (g_exec_argc + shift < g_exec_argc_cap) {
            for (int i = g_exec_argc; i >= 1; i--) g_exec_argv[i + shift] = g_exec_argv[i];
            g_exec_argv[shift] = s_script;
            g_exec_argv[0] = s_interp;
            if (opt_arg) g_exec_argv[1] = s_opt;
            g_exec_argc += shift;
            g_exec_argv[g_exec_argc] = NULL;
        }

        if (resolve_path(AT_FDCWD, s_interp, final_host, sizeof(final_host),
                         final_guest, sizeof(final_guest), 1) != 0) {
            break;
        }
        shebang_depth++;
    }

    // C-12: Never store "/proc/self/exe" or "/proc/thread-self/exe" into g_current_exe!
    if (k_strcmp(final_guest, "/proc/self/exe") != 0 && k_strcmp(final_guest, "/proc/thread-self/exe") != 0) {
        k_strlcpy(g_current_exe, final_guest, sizeof(g_current_exe));
    } else if (final_host[0]) {
        char hg[MAX_PATH];
        if (host_to_guest(final_host, hg, sizeof(hg)) &&
            k_strcmp(hg, "/proc/self/exe") != 0 && k_strcmp(hg, "/proc/thread-self/exe") != 0) {
            k_strlcpy(g_current_exe, hg, sizeof(g_current_exe));
        }
    }
    vproc_record_exe(g_current_exe, final_host);
    vseccomp_reset_sigsys_on_exec();
    // Update kernel task comm so `ps` & `/proc/<pid>/status` show `nginx`/`postgres`/`sh` instead of `vroot`!
    {
        const char *comm = final_guest;
        for (const char *q = final_guest; *q; q++) if (*q == '/') comm = q + 1;
        svc5(__NR_prctl, PR_SET_NAME, (long)comm, 0, 0, 0);
    }

    struct loaded_elf main_elf, interp_elf;
    if (load_elf_file(final_host, &main_elf) != 0) {
        k_write_str(2, "vroot: failed to load ELF: ");
        k_write_str(2, final_guest);
        k_write_str(2, "\n");
        svc1(__NR_exit_group, 127);
    }

    uintptr_t start_entry = main_elf.entry;
    uintptr_t interp_base = 0;

    if (main_elf.has_interp) {
        char interp_host[MAX_PATH];
        if (resolve_path(AT_FDCWD, main_elf.interp, interp_host, sizeof(interp_host),
                         NULL, 0, 1) != 0 ||
            load_elf_file(interp_host, &interp_elf) != 0) {
            k_write_str(2, "vroot: failed to load ELF interpreter: ");
            k_write_str(2, main_elf.interp);
            k_write_str(2, "\n");
            svc1(__NR_exit_group, 127);
        }
        interp_base = interp_elf.base;
        start_entry = interp_elf.entry;
    }

    long stk = svc6(__NR_mmap, 0, GUEST_STACK_SZ, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stk < 0 && stk > -4096) svc1(__NR_exit_group, 126);
    record_guest_map((void *)stk, GUEST_STACK_SZ);

    uintptr_t sp = (uintptr_t)stk + GUEST_STACK_SZ - 16;

    sp -= 16;
    uint8_t *rand_ptr = (uint8_t *)sp;
    for (size_t rg = 0; rg < 16; ) {
        long gr = svc3(__NR_getrandom, (long)(rand_ptr + rg), (long)(16 - rg), 0);
        if (gr == -EINTR) continue;
        if (gr <= 0) break;
        rg += (size_t)gr;
    }

    size_t exlen = k_strlen(final_guest) + 1;
    sp -= exlen;
    char *execfn_ptr = (char *)sp;
    k_memcpy(execfn_ptr, final_guest, exlen);

    char **guest_envp = g_exec_guest_envp;
    for (int i = g_exec_envc - 1; i >= 0; i--) {
        size_t l = k_strlen(g_exec_envp[i]) + 1;
        sp -= l;
        k_memcpy((void *)sp, g_exec_envp[i], l);
        guest_envp[i] = (char *)sp;
    }

    char **guest_argv = g_exec_guest_argv;
    for (int i = g_exec_argc - 1; i >= 0; i--) {
        size_t l = k_strlen(g_exec_argv[i]) + 1;
        sp -= l;
        k_memcpy((void *)sp, g_exec_argv[i], l);
        guest_argv[i] = (char *)sp;
    }
    // Virtualize /proc/self/cmdline & /proc/<pid>/cmdline with the latest guest argv[]!
    vproc_record_cmdline(g_exec_argv, g_exec_argc);
    vkernel_on_exec_devfull();
    vkernel_on_exec_vopath_sym();

    uint64_t auxv[] = {
        AT_PHDR,   main_elf.phdr_vaddr,
        AT_PHENT,  main_elf.phent,
        AT_PHNUM,  main_elf.phnum,
        AT_PAGESZ, (uint64_t)g_page_size,
        AT_BASE,   interp_base,
        AT_FLAGS,  0,
        AT_ENTRY,  main_elf.entry,
        AT_UID,    __atomic_load_n(&g_virt_uid, __ATOMIC_RELAXED),
        AT_EUID,   __atomic_load_n(&g_virt_euid, __ATOMIC_RELAXED),
        AT_GID,    __atomic_load_n(&g_virt_gid, __ATOMIC_RELAXED),
        AT_EGID,   __atomic_load_n(&g_virt_egid, __ATOMIC_RELAXED),
        AT_SECURE, 0,
        AT_RANDOM, (uint64_t)rand_ptr,
        AT_EXECFN, (uint64_t)execfn_ptr,
        AT_NULL,   0,
    };
    size_t auxv_words = sizeof(auxv) / sizeof(auxv[0]);
    size_t total_words = 1 + (size_t)g_exec_argc + 1 + (size_t)g_exec_envc + 1 + auxv_words;

    sp &= ~(uintptr_t)15;
    sp -= total_words * sizeof(uint64_t);
    sp &= ~(uintptr_t)15;

    uint64_t *w = (uint64_t *)sp;
    *w++ = (uint64_t)g_exec_argc;
    for (int i = 0; i < g_exec_argc; i++) *w++ = (uint64_t)guest_argv[i];
    *w++ = 0;
    for (int i = 0; i < g_exec_envc; i++) *w++ = (uint64_t)guest_envp[i];
    *w++ = 0;
    for (size_t i = 0; i < auxv_words; i++) *w++ = auxv[i];

    // Release temporary dynamic staging buffer now that guest stack holds all strings & pointers!
    if (g_exec_stage_buf && g_exec_stage_sz > 0) {
        void *sbuf = g_exec_stage_buf;
        size_t ssz = g_exec_stage_sz;
        g_exec_stage_buf = NULL;
        g_exec_stage_sz = 0;
        g_exec_argv = NULL;
        g_exec_envp = NULL;
        g_exec_guest_argv = NULL;
        g_exec_guest_envp = NULL;
        g_exec_argc_cap = 0;
        svc2(__NR_munmap, (long)sbuf, (long)ssz);
    }

    // Restore pre-exec POSIX signal mask and ensure internal vroot signals are unblocked
    // before entering the new guest image!
    k_async_sig_shield_exit(exec_sm);
    {
        uint64_t unblock = (1ULL << (SIGSYS - 1)) | (1ULL << (VROOT_CKPT_SIG - 1)) | (1ULL << (VROOT_KILL_THREAD_SIG - 1));
        svc4(__NR_rt_sigprocmask, SIG_UNBLOCK, (long)&unblock, 0, 8);
    }

    jump_to_guest(start_entry, sp);
}

// Check POSIX execute permission (+x in at least one of u/g/o, honoring vmeta overrides)
static int check_exec_perm(const char *host_p, const char *canon_g) {
    struct stat st;
    long sr = svc4(__NR_newfstatat, AT_FDCWD, (long)host_p, (long)&st, 0);
    if (sr < 0) return (int)sr;
    if (!S_ISREG(st.st_mode)) return -EACCES;
    mode_t eff_mode = st.st_mode;
    uint32_t vu = 0, vg = 0, vm = 0, vfl = 0;
    if (canon_g && vmeta_lookup(canon_g, &vu, &vg, &vm, &vfl) && (vfl & VMETA_HAS_MODE)) {
        eff_mode = (eff_mode & ~(mode_t)07777) | (mode_t)(vm & 07777);
    }
    if ((eff_mode & 0111) == 0) return -EACCES;
    if (svc4(__NR_faccessat, AT_FDCWD, (long)host_p, R_OK, 0) < 0) return -EACCES;
    return 0;
}

// Validate target executable header before committing in-process execve trampoline:
// returns 0 if valid ARM64 ELF64 (or shebang #! chain resolving to valid ARM64 ELF64),
// -ENOEXEC for empty files / scripts without #! / foreign arch ELFs, or negative errno.
static int validate_exec_format(const char *initial_host) {
    char cur_host[MAX_PATH];
    k_strlcpy(cur_host, initial_host, sizeof(cur_host));
    for (int depth = 0; depth < 6; depth++) {
        int fd = (int)svc4(__NR_openat, AT_FDCWD, (long)cur_host, O_RDONLY | O_CLOEXEC, 0);
        if (fd < 0) return fd;
        unsigned char hdr[256];
        long n = pread_all(fd, hdr, sizeof(hdr) - 1, 0);
        svc1(__NR_close, fd);
        if (n < 2) return -ENOEXEC;
        if (n >= (long)sizeof(Elf64_Ehdr) &&
            hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F') {
            Elf64_Ehdr eh;
            k_memcpy(&eh, hdr, sizeof(eh));
            if (eh.e_ident[EI_CLASS] != ELFCLASS64 || eh.e_machine != EM_AARCH64 ||
                (eh.e_type != ET_EXEC && eh.e_type != ET_DYN) ||
                eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 || eh.e_phnum > 256 ||
                eh.e_phoff > (uint64_t)0x7fffffffULL) {
                return -ENOEXEC;
            }
            // H2.7: Validate ELF program headers & PT_INTERP existence before committing destructive trampoline!
            int vfd = (int)svc4(__NR_openat, AT_FDCWD, (long)cur_host, O_RDONLY | O_CLOEXEC, 0);
            if (vfd < 0) return vfd;
            Elf64_Phdr phdrs[256];
            size_t phsz = (size_t)eh.e_phnum * sizeof(Elf64_Phdr);
            if (pread_all(vfd, phdrs, phsz, (off_t)eh.e_phoff) != (long)phsz) {
                svc1(__NR_close, vfd);
                return -ENOEXEC;
            }
            uintptr_t min_v = (uintptr_t)-1, max_v = 0;
            if (elf_validate_plan(&eh, phdrs, g_page_size, &min_v, &max_v, NULL) != 0) {
                svc1(__NR_close, vfd);
                return -ENOEXEC;
            }
            for (int pi = 0; pi < eh.e_phnum; pi++) {
                if (phdrs[pi].p_type == PT_INTERP) {
                    if (phdrs[pi].p_filesz == 0 || phdrs[pi].p_filesz >= 256) {
                        svc1(__NR_close, vfd);
                        return -ENOEXEC;
                    }
                    char interp[256];
                    if (pread_all(vfd, interp, (size_t)phdrs[pi].p_filesz, (off_t)phdrs[pi].p_offset) != (long)phdrs[pi].p_filesz) {
                        svc1(__NR_close, vfd);
                        return -ENOEXEC;
                    }
                    interp[phdrs[pi].p_filesz] = '\0';
                    char ihost[MAX_PATH];
                    int irc = resolve_path(AT_FDCWD, interp, ihost, sizeof(ihost), NULL, 0, 1);
                    if (irc < 0) {
                        svc1(__NR_close, vfd);
                        return irc;
                    }
                    struct stat ist;
                    if (svc4(__NR_newfstatat, AT_FDCWD, (long)ihost, (long)&ist, 0) < 0 || !S_ISREG(ist.st_mode)) {
                        svc1(__NR_close, vfd);
                        return -ENOENT;
                    }
                    break;
                }
            }
            svc1(__NR_close, vfd);
            return 0;
        }
        if (hdr[0] == '#' && hdr[1] == '!') {
            if (depth >= 5) return -ELOOP;
            hdr[n] = '\0';
            char *p = (char *)hdr + 2;
            while (*p == ' ' || *p == '\t') p++;
            char *interp = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
            *p = '\0';
            if (!interp[0]) return -ENOEXEC;
            char next_host[MAX_PATH], next_guest[MAX_PATH];
            int rc = resolve_path(AT_FDCWD, interp, next_host, sizeof(next_host),
                                  next_guest, sizeof(next_guest), 1);
            if (rc < 0) return rc;
            int prc = check_exec_perm(next_host, next_guest);
            if (prc < 0) return prc;
            k_strlcpy(cur_host, next_host, sizeof(cur_host));
            continue;
        }
        return -ENOEXEC;
    }
    return -ELOOP;
}

int stage_execve(const char *guest_path, char *const argv[], char *const envp[]) {
    if (guest_path && (k_strcmp(guest_path, "/proc/self/exe") == 0 || k_strcmp(guest_path, "/proc/thread-self/exe") == 0)) {
        guest_path = g_current_exe;
    }
    char host_p[MAX_PATH], canon_g[MAX_PATH];
    int rc = resolve_path(AT_FDCWD, guest_path, host_p, sizeof(host_p),
                          canon_g, sizeof(canon_g), 1);
    if (rc < 0) return rc;

    int prc = check_exec_perm(host_p, canon_g);
    if (prc < 0) return prc;

    // Validate ELF64 AArch64 magic or shebang (#!) BEFORE committing execve trampoline!
    int vrc = validate_exec_format(host_p);
    if (vrc < 0) return vrc;

    // Pass 1: count argv/envp entries & exact string bytes; NEVER silently truncate -> return -E2BIG!
    int argc = 0;
    size_t str_bytes = 0;
    if (argv) {
        while (argv[argc]) {
            if (argc >= MAX_EXEC_ARGS - 8) return -E2BIG;
            size_t l = k_strlen(argv[argc]) + 1;
            if (l > EXEC_STRBUF_MAX || str_bytes + l > EXEC_STRBUF_MAX) return -E2BIG;
            str_bytes += l;
            argc++;
        }
    }
    int synth_argv0 = (argc == 0);
    if (synth_argv0) {
        size_t l = k_strlen(guest_path) + 1;
        if (l > EXEC_STRBUF_MAX || str_bytes + l > EXEC_STRBUF_MAX) return -E2BIG;
        str_bytes += l;
        argc = 1;
    }

    int envc = 0;
    if (envp) {
        while (envp[envc]) {
            if (envc >= MAX_EXEC_ENVS - 1) return -E2BIG;
            size_t l = k_strlen(envp[envc]) + 1;
            if (l > EXEC_STRBUF_MAX || str_bytes + l > EXEC_STRBUF_MAX) return -E2BIG;
            str_bytes += l;
            envc++;
        }
    }

    // Reserve room for up to 5 levels of #! interpreter+optarg shifts (10 extra slots)
    int argc_cap = argc + 11;
    int envc_cap = envc + 1;
    // Ensure guest initial stack (GUEST_STACK_SZ = 4 MiB) always keeps >= 1 MiB free headroom
    size_t stack_need = str_bytes + (size_t)(argc_cap + envc_cap + 64) * sizeof(uint64_t) + MAX_PATH + 4096;
    if (stack_need > GUEST_STACK_SZ - (1024 * 1024)) return -E2BIG;

    size_t ptr_slots = 2U * (size_t)argc_cap + 2U * (size_t)envc_cap;
    size_t raw_sz = ptr_slots * sizeof(char *) + str_bytes;
    size_t map_sz = (raw_sz + g_page_size - 1) & ~(g_page_size - 1);
    long mbuf = svc6(__NR_mmap, 0, (long)map_sz, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mbuf < 0 && mbuf > -4096) return (int)mbuf;

    // C-14 / MAN-5: Copy ALL guest argv/envp strings into private mbuf BEFORE acquiring g_exec_stage_lock
    // so a fault on invalid guest pointers NEVER deadlocks g_exec_stage_lock!
    char **base = (char **)mbuf;
    char **loc_argv = base;
    char **loc_envp = base + argc_cap;
    char *strbuf = (char *)(base + ptr_slots);
    size_t off = 0;

    int loc_argc = 0;
    if (synth_argv0) {
        size_t l = k_strlen(guest_path) + 1;
        if (l > str_bytes - off) goto stage_toctou_fail_unlocked;
        k_memcpy(strbuf + off, guest_path, l);
        loc_argv[loc_argc++] = strbuf + off;
        off += l;
    } else {
        for (int i = 0; i < argc; i++) {
            const char *s = argv[i];
            if (!s) goto stage_toctou_fail_unlocked;
            size_t l = k_strlen(s) + 1;
            if (l > str_bytes - off) goto stage_toctou_fail_unlocked;
            k_memcpy(strbuf + off, s, l);
            loc_argv[loc_argc++] = strbuf + off;
            off += l;
        }
    }
    loc_argv[loc_argc] = NULL;

    int loc_envc = 0;
    for (int i = 0; i < envc; i++) {
        const char *s = envp[i];
        if (!s) goto stage_toctou_fail_unlocked;
        size_t l = k_strlen(s) + 1;
        if (l > str_bytes - off) goto stage_toctou_fail_unlocked;
        k_memcpy(strbuf + off, s, l);
        loc_envp[loc_envc++] = strbuf + off;
        off += l;
    }
    loc_envp[loc_envc] = NULL;

    // H5.3: Serialize concurrent execve() across threads; keep lock held until
    // in_process_execve_trampoline() finishes terminate_sibling_threads().
    while (!k_trylock(&g_exec_stage_lock)) {
        uint64_t unblk = (1ULL << (VROOT_KILL_THREAD_SIG - 1));
        svc4(__NR_rt_sigprocmask, SIG_UNBLOCK, (long)&unblk, 0, 8);
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 1000000 };
        svc2(__NR_nanosleep, (long)&ts, 0);
    }

    // Free any previous staged buffer (e.g. if an earlier execve never jumped)
    if (g_exec_stage_buf && g_exec_stage_sz > 0) {
        svc2(__NR_munmap, (long)g_exec_stage_buf, (long)g_exec_stage_sz);
    }

    g_exec_stage_buf = (void *)mbuf;
    g_exec_stage_sz = map_sz;
    g_exec_argv = loc_argv;
    g_exec_envp = loc_envp;
    g_exec_guest_argv = base + argc_cap + envc_cap;
    g_exec_guest_envp = base + 2 * argc_cap + envc_cap;
    g_exec_argc_cap = argc_cap;
    g_exec_argc = loc_argc;
    g_exec_envc = loc_envc;

    k_strlcpy(g_exec_host_path, host_p, sizeof(g_exec_host_path));
    k_strlcpy(g_exec_guest_path, canon_g, sizeof(g_exec_guest_path));
    return 0;

stage_toctou_fail_unlocked:
    svc2(__NR_munmap, mbuf, (long)map_sz);
    return -EFAULT;
}

void vroot_exec_stage_reset_lock(void) {
    g_exec_stage_lock = 0;
}

