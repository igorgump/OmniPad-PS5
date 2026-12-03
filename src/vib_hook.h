#ifndef VIB_HOOK_H
#define VIB_HOOK_H

/* Vibration hook: catches scePadSetVibration(handle, {large, small}) inside
 * another process (a PS5 game or the PS5SX2 emulator) so OmniPad can turn the
 * game's rumble into wheel force feedback.
 *
 * How it works: the first bytes of scePadSetVibration are replaced by a jump
 * to a small stub. The stub stores the two motor values and a counter in a
 * data block, runs the original first instructions, and jumps back. OmniPad
 * then reads the data block from outside. Nothing here stops the game.
 *
 * This file only builds byte sequences; it has no PS5 dependencies, so the
 * host tests can run the generated code on a PC. */

#include <stdint.h>
#include <stddef.h>

#define VIBHOOK_PATCH_LEN   12      /* movabs rax, imm64 ; jmp rax */
#define VIBHOOK_MAX_RELOC   24      /* most prologue bytes we will move */
#define VIBHOOK_PAGE_SIZE   0x4000
#define VIBHOOK_DATA_OFFSET 0x800   /* data block offset inside the page */
#define VIBHOOK_MAGIC       0x4f4d5650u /* "PVMO" */

/* Data block written by the stub (and read by OmniPad) */
typedef struct {
    uint32_t seq;      /* +0 incremented on every call */
    uint32_t value;    /* +4 (large << 8) | small */
    uint32_t handle;   /* +8 pad handle of the last call */
    uint32_t magic;    /* +12 VIBHOOK_MAGIC, written by OmniPad */
} vibhook_data_t;

/* Length of the whole instructions at the start of `code` that cover at least
 * `min_len` bytes. Only simple, position-independent prologue instructions are
 * accepted (push/mov reg-reg/sub rsp/xor reg-reg/nop). Returns 0 if an
 * instruction is unknown or position-dependent, so the hook is not installed. */
int vibhook_prologue_len(const uint8_t *code, size_t avail, int min_len);

/* Build the stub. `orig` holds the `reloc_len` original prologue bytes that the
 * patch overwrites; `resume_addr` = function address + reloc_len.
 * Returns the stub length, or 0 if `cap` is too small. */
int vibhook_build_stub(uint8_t *out, size_t cap, uint64_t data_addr,
                       const uint8_t *orig, int reloc_len, uint64_t resume_addr);

/* Diagnostic probe: records how often a function is called and its first five
 * arguments (raw register values, nothing is dereferenced, so it is safe for
 * any function). Data layout: vibhook_probe_t. Returns the stub length or 0. */
typedef struct {
    uint32_t count;    /* +0 calls so far */
    uint32_t magic;    /* +4 VIBHOOK_MAGIC */
    uint64_t arg[5];   /* +8 rdi, rsi, rdx, rcx, r8 of the last call */
} vibhook_probe_t;

int vibhook_build_probe_stub(uint8_t *out, size_t cap, uint64_t data_addr,
                             const uint8_t *orig, int reloc_len, uint64_t resume_addr);
#define VIBHOOK_PROBE_RELOC_OFF 33  /* where the moved code starts inside a probe stub */
#define VIBHOOK_RELOC_OUT_MAX   96  /* moved code can grow (short jumps become long) */

/* General relocator: copies whole instructions from `code` (located at `src`)
 * covering at least `min_len` bytes into `out` (to be located at `dst`),
 * fixing RIP-relative addresses and turning short jumps into absolute ones.
 * After an unconditional jmp/ret, only int3/nop padding may follow.
 * Returns the output length and sets *consumed (bytes to overwrite);
 * 0 = unsupported instruction, -2 = a RIP-relative target is too far from dst. */
int vibhook_relocate(const uint8_t *code, size_t avail, int min_len, uint64_t src, uint64_t dst,
                     uint8_t *out, size_t cap, int *consumed);

/* Build the bytes that replace the function's prologue: a jump to the stub,
 * padded with NOPs to `reloc_len` bytes. `out` must hold reloc_len bytes. */
void vibhook_build_patch(uint8_t *out, int reloc_len, uint64_t stub_addr);

#endif /* VIB_HOOK_H */
