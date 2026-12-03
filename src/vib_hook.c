#include "vib_hook.h"

#include <string.h>

/* Length of one instruction from a small, safe subset, or 0 if not supported. */
static int insn_len(const uint8_t *p, size_t avail)
{
    if (avail == 0) return 0;
    size_t i = 0;
    int rex = 0;
    if (p[0] >= 0x40 && p[0] <= 0x4f) { rex = p[0]; i = 1; }
    if (i >= avail) return 0;
    uint8_t op = p[i];

    /* push r / pop r (50-5f), with optional REX.B */
    if (op >= 0x50 && op <= 0x5f) {
        if (rex && (rex & 0x0e)) return 0; /* only REX.B (41) / plain 40 allowed */
        return (int)i + 1;
    }
    /* nop */
    if (op == 0x90 && !rex) return 1;

    /* reg-reg forms with ModRM mod == 11: mov(89/8b) xor(31/33) sub(29/2b) add(01/03) test(85) */
    if (op == 0x89 || op == 0x8b || op == 0x31 || op == 0x33 ||
        op == 0x29 || op == 0x2b || op == 0x01 || op == 0x03 || op == 0x85) {
        if (i + 1 >= avail) return 0;
        uint8_t modrm = p[i + 1];
        if ((modrm & 0xc0) != 0xc0) return 0; /* memory operand: could be RIP-relative */
        return (int)i + 2;
    }
    /* sub/add/and rsp-style: 83 /r ib and 81 /r id, register operand only */
    if (op == 0x83 || op == 0x81) {
        if (i + 1 >= avail) return 0;
        uint8_t modrm = p[i + 1];
        if ((modrm & 0xc0) != 0xc0) return 0;
        int imm = (op == 0x83) ? 1 : 4;
        if (i + 2 + (size_t)imm > avail) return 0;
        return (int)i + 2 + imm;
    }
    /* multi-byte nop: 0f 1f /0 with mod 01 (disp8) or 01 + SIB (common 0f 1f 44 00 00) */
    if (op == 0x0f && i + 2 < avail && p[i + 1] == 0x1f) {
        uint8_t modrm = p[i + 2];
        int mod = modrm >> 6, rm = modrm & 7;
        int len = (int)i + 3;
        if (mod == 3) return len;
        if (rm == 4) len += 1;                       /* SIB */
        if (mod == 0 && rm == 5) return 0;          /* RIP-relative */
        if (mod == 1) len += 1;
        else if (mod == 2) len += 4;
        return (size_t)len <= avail ? len : 0;
    }
    return 0;
}

int vibhook_prologue_len(const uint8_t *code, size_t avail, int min_len)
{
    int total = 0;
    while (total < min_len) {
        int n = insn_len(code + total, avail - (size_t)total);
        if (n <= 0) return 0;
        total += n;
        if (total > VIBHOOK_MAX_RELOC) return 0;
    }
    return total;
}

static void put64(uint8_t *p, uint64_t v)
{
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

int vibhook_build_stub(uint8_t *out, size_t cap, uint64_t data_addr,
                       const uint8_t *orig, int reloc_len, uint64_t resume_addr)
{
    /* rdi = handle, rsi = const uint8_t param[2] = { large, small }.
     * rax/rcx are free at function entry (caller-saved, not arguments). */
    static const uint8_t head[] = {
        0x48, 0x85, 0xf6,             /* test rsi, rsi            */
        0x74, 0x1f,                   /* jz   skip (+31)          */
        0x0f, 0xb6, 0x06,             /* movzx eax, byte [rsi]    */
        0x0f, 0xb6, 0x4e, 0x01,       /* movzx ecx, byte [rsi+1]  */
        0xc1, 0xe0, 0x08,             /* shl  eax, 8              */
        0x09, 0xc8,                   /* or   eax, ecx            */
        0x48, 0xb9,                   /* movabs rcx, imm64 ...    */
    };
    static const uint8_t mid[] = {
        0x89, 0x41, 0x04,             /* mov [rcx+4], eax         */
        0x89, 0x79, 0x08,             /* mov [rcx+8], edi         */
        0xf0, 0xff, 0x01,             /* lock inc dword [rcx]     */
    };                                /* skip:                    */
    size_t need = sizeof(head) + 8 + sizeof(mid) + (size_t)reloc_len + 14;
    if (reloc_len <= 0 || reloc_len > VIBHOOK_MAX_RELOC || need > cap) return 0;

    size_t n = 0;
    memcpy(out + n, head, sizeof(head)); n += sizeof(head);
    put64(out + n, data_addr);           n += 8;
    memcpy(out + n, mid, sizeof(mid));   n += sizeof(mid);
    memcpy(out + n, orig, (size_t)reloc_len); n += (size_t)reloc_len;
    /* jmp qword [rip+0] ; dq resume -- leaves every register untouched, because the
     * moved prologue may already have set rax/rcx */
    out[n++] = 0xff; out[n++] = 0x25;
    out[n++] = 0; out[n++] = 0; out[n++] = 0; out[n++] = 0;
    put64(out + n, resume_addr);         n += 8;
    return (int)n;
}

int vibhook_build_probe_stub(uint8_t *out, size_t cap, uint64_t data_addr,
                             const uint8_t *orig, int reloc_len, uint64_t resume_addr)
{
    /* rax is free at entry of a non-variadic function */
    static const uint8_t body[] = {
        0xf0, 0xff, 0x00,             /* lock inc dword [rax]  */
        0x48, 0x89, 0x78, 0x08,       /* mov [rax+8],  rdi     */
        0x48, 0x89, 0x70, 0x10,       /* mov [rax+16], rsi     */
        0x48, 0x89, 0x50, 0x18,       /* mov [rax+24], rdx     */
        0x48, 0x89, 0x48, 0x20,       /* mov [rax+32], rcx     */
        0x4c, 0x89, 0x40, 0x28,       /* mov [rax+40], r8      */
    };
    size_t need = 10 + sizeof(body) + (size_t)reloc_len + 14;
    if (reloc_len <= 0 || reloc_len > VIBHOOK_RELOC_OUT_MAX || need > cap) return 0;
    size_t n = 0;
    out[n++] = 0x48; out[n++] = 0xb8;    /* movabs rax, data */
    put64(out + n, data_addr);           n += 8;
    memcpy(out + n, body, sizeof(body)); n += sizeof(body);
    memcpy(out + n, orig, (size_t)reloc_len); n += (size_t)reloc_len;
    out[n++] = 0xff; out[n++] = 0x25;    /* jmp qword [rip+0] */
    out[n++] = 0; out[n++] = 0; out[n++] = 0; out[n++] = 0;
    put64(out + n, resume_addr);         n += 8;
    return (int)n;
}

/* ---- General x86-64 instruction relocator (common compiler output only) ---- */

enum { K_PLAIN, K_JCC8, K_JMP, K_RET };
typedef struct { int len; int rip_off; int kind; int cc; int64_t rel; } insn_t;

/* ModRM (+SIB +disp) length at p[at]; *rip_off = offset of a RIP disp32 or -1 */
static int modrm_len(const uint8_t *p, size_t avail, size_t at, int *rip_off)
{
    *rip_off = -1;
    if (at >= avail) return 0;
    uint8_t m = p[at];
    int mod = m >> 6, rm = m & 7, n = 1;
    if (mod == 3) return 1;
    if (rm == 4) {
        if (at + 1 >= avail) return 0;
        n++;
        if (mod == 0 && (p[at + 1] & 7) == 5) n += 4;
    } else if (mod == 0 && rm == 5) {
        *rip_off = 1;
        n += 4;
    }
    if (mod == 1) n += 1;
    else if (mod == 2) n += 4;
    return (at + (size_t)n <= avail) ? n : 0;
}

static int decode(const uint8_t *p, size_t avail, insn_t *d)
{
    size_t i = 0;
    int opsz16 = 0, rexw = 0, has_modrm = 0, imm = 0;
    memset(d, 0, sizeof(*d));
    d->rip_off = -1;
    while (i < avail && (p[i] == 0x66 || p[i] == 0xf2 || p[i] == 0xf3)) {
        if (p[i] == 0x66) opsz16 = 1;
        if (++i > 3) return 0;
    }
    if (i < avail && p[i] >= 0x40 && p[i] <= 0x4f) { rexw = (p[i] & 8) != 0; i++; }
    if (i >= avail) return 0;
    uint8_t op = p[i++];

    if ((op >= 0x50 && op <= 0x5f) || op == 0x90) {
        /* push/pop/nop */
    } else if (op == 0xc3) {
        d->kind = K_RET;
    } else if (op >= 0xb8 && op <= 0xbf) {
        imm = rexw ? 8 : (opsz16 ? 2 : 4);
    } else if (op >= 0x70 && op <= 0x7f) {
        if (i >= avail) return 0;
        d->kind = K_JCC8; d->cc = op & 0x0f; d->rel = (int8_t)p[i++];
        d->len = (int)i; return d->len;
    } else if (op == 0xeb) {
        if (i >= avail) return 0;
        d->kind = K_JMP; d->rel = (int8_t)p[i++];
        d->len = (int)i; return d->len;
    } else if (op == 0xe9) {
        if (i + 4 > avail) return 0;
        int32_t r; memcpy(&r, p + i, 4); i += 4;
        d->kind = K_JMP; d->rel = r;
        d->len = (int)i; return d->len;
    } else if (op == 0x01 || op == 0x03 || op == 0x09 || op == 0x0b || op == 0x21 || op == 0x23 ||
               op == 0x29 || op == 0x2b || op == 0x31 || op == 0x33 || op == 0x39 || op == 0x3b ||
               op == 0x63 || op == 0x84 || op == 0x85 || op == 0x88 || op == 0x89 || op == 0x8a ||
               op == 0x8b || op == 0x8d) {
        has_modrm = 1;
    } else if (op == 0x80 || op == 0x83 || op == 0xc0 || op == 0xc1 || op == 0xc6 || op == 0x6b) {
        has_modrm = 1; imm = 1;
    } else if (op == 0x81 || op == 0xc7 || op == 0x69) {
        has_modrm = 1; imm = opsz16 ? 2 : 4;
    } else if (op == 0x0f) {
        if (i >= avail) return 0;
        uint8_t op2 = p[i++];
        if (op2 == 0x1f || op2 == 0xb6 || op2 == 0xb7 || op2 == 0xbe || op2 == 0xbf || op2 == 0xaf ||
            op2 == 0x10 || op2 == 0x11 || op2 == 0x28 || op2 == 0x29 || op2 == 0x57 || op2 == 0x6f ||
            op2 == 0x7f || op2 == 0xd6 || op2 == 0xef)
            has_modrm = 1;
        else
            return 0;
    } else {
        return 0;
    }
    if (has_modrm) {
        int ro;
        int n = modrm_len(p, avail, i, &ro);
        if (!n) return 0;
        if (ro >= 0) d->rip_off = (int)i + ro;
        i += (size_t)n;
    }
    i += (size_t)imm;
    if (i > avail) return 0;
    d->len = (int)i;
    return d->len;
}

static size_t emit_abs_jmp(uint8_t *out, uint64_t target)
{
    out[0] = 0xff; out[1] = 0x25;
    out[2] = out[3] = out[4] = out[5] = 0;
    put64(out + 6, target);
    return 14;
}

int vibhook_relocate(const uint8_t *code, size_t avail, int min_len, uint64_t src, uint64_t dst,
                     uint8_t *out, size_t cap, int *consumed)
{
    size_t in = 0, o = 0;
    int terminal = 0, ntargets = 0;
    uint64_t targets[8];
    while ((int)in < min_len) {
        if (in >= avail) return 0;
        if (terminal) { /* only padding may be overwritten after the function ended */
            if (code[in] != 0xcc && code[in] != 0x90) return 0;
            in++;
            continue;
        }
        insn_t d;
        int n = decode(code + in, avail - in, &d);
        if (n <= 0) return 0;
        uint64_t ip_end = src + in + (uint64_t)n;
        if (d.kind == K_JCC8 || d.kind == K_JMP) {
            uint64_t target = ip_end + (uint64_t)d.rel;
            if (ntargets >= 8) return 0;
            targets[ntargets++] = target;
            if (d.kind == K_JCC8) {
                if (o + 16 > cap) return 0;
                out[o++] = (uint8_t)(0x70 | (d.cc ^ 1)); /* inverted condition skips the jump */
                out[o++] = 14;
            } else {
                if (o + 14 > cap) return 0;
                terminal = 1;
            }
            o += emit_abs_jmp(out + o, target);
        } else {
            if (o + (size_t)n > cap) return 0;
            memcpy(out + o, code + in, (size_t)n);
            if (d.rip_off >= 0) {
                int32_t disp;
                memcpy(&disp, code + in + d.rip_off, 4);
                int64_t target = (int64_t)ip_end + disp;
                int64_t nd = target - (int64_t)(dst + o + (uint64_t)n);
                if (nd < INT32_MIN || nd > INT32_MAX) return -2;
                int32_t nd32 = (int32_t)nd;
                memcpy(out + o + d.rip_off, &nd32, 4);
            }
            o += (size_t)n;
            if (d.kind == K_RET) terminal = 1;
        }
        in += (size_t)n;
        if (in > VIBHOOK_MAX_RELOC) return 0;
    }
    /* A jump back into the bytes we overwrite cannot be relocated */
    for (int t = 0; t < ntargets; t++)
        if (targets[t] > src && targets[t] < src + in) return 0;
    *consumed = (int)in;
    return (int)o;
}

void vibhook_build_patch(uint8_t *out, int reloc_len, uint64_t stub_addr)
{
    out[0] = 0x48; out[1] = 0xb8;        /* movabs rax, stub */
    put64(out + 2, stub_addr);
    out[10] = 0xff; out[11] = 0xe0;      /* jmp rax */
    for (int i = VIBHOOK_PATCH_LEN; i < reloc_len; i++) out[i] = 0x90;
}
