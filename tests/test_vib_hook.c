/* Host test for the vibration hook: builds the stub and patch, applies them to
 * a fake scePadSetVibration in executable memory, and runs it (x86-64 only). */
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <sys/mman.h>

#include "../src/vib_hook.h"

typedef int (*vib_fn)(int handle, const uint8_t *param);

int main(void)
{
    printf("Testing vibration hook...\n");

    /* Prologue decoder */
    {
        static const uint8_t a[] = { 0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56, 0x53, 0x50, 0x48, 0x83, 0xec, 0x08 };
        assert(vibhook_prologue_len(a, sizeof(a), 12) == 14); /* ... 53, 50 = 10, then sub rsp,8 -> 14 */
        static const uint8_t rip[] = { 0x55, 0x48, 0x8b, 0x05, 0x10, 0x20, 0x30, 0x40, 0x90, 0x90, 0x90, 0x90, 0x90 };
        assert(vibhook_prologue_len(rip, sizeof(rip), 12) == 0); /* RIP-relative load: refuse */
        static const uint8_t nop5[] = { 0x0f, 0x1f, 0x44, 0x00, 0x00, 0x55, 0x48, 0x89, 0xe5, 0x53, 0x41, 0x54, 0x90 };
        assert(vibhook_prologue_len(nop5, sizeof(nop5), 12) == 12);
        static const uint8_t call[] = { 0xe8, 0, 0, 0, 0 };
        assert(vibhook_prologue_len(call, sizeof(call), 12) == 0);
    }

    uint8_t *page = mmap(NULL, VIBHOOK_PAGE_SIZE * 2, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_ANON | MAP_PRIVATE, -1, 0);
    assert(page != MAP_FAILED);

    /* Fake function: returns handle + 7 */
    uint8_t *fn = page + VIBHOOK_PAGE_SIZE;
    static const uint8_t fake[] = {
        0x55,                   /* push rbp      */
        0x48, 0x89, 0xe5,       /* mov rbp, rsp  */
        0x53,                   /* push rbx      */
        0x41, 0x54,             /* push r12      */
        0x89, 0xf8,             /* mov eax, edi  */
        0x83, 0xc0, 0x07,       /* add eax, 7    */
        0x41, 0x5c,             /* pop r12       */
        0x5b,                   /* pop rbx       */
        0x5d,                   /* pop rbp       */
        0xc3,                   /* ret           */
    };
    memcpy(fn, fake, sizeof(fake));
    vib_fn call = (vib_fn)(void *)fn;
    uint8_t param[2] = { 200, 1 };
    assert(call(5, param) == 12);

    /* Install the hook the same way OmniPad does on the console */
    int rl = vibhook_prologue_len(fn, 32, VIBHOOK_PATCH_LEN);
    assert(rl == 12);
    vibhook_data_t *data = (vibhook_data_t *)(page + VIBHOOK_DATA_OFFSET);
    memset(data, 0, sizeof(*data));
    data->magic = VIBHOOK_MAGIC;
    uint8_t orig[VIBHOOK_MAX_RELOC];
    memcpy(orig, fn, (size_t)rl);
    int sl = vibhook_build_stub(page, VIBHOOK_DATA_OFFSET, (uint64_t)(uintptr_t)data,
                                orig, rl, (uint64_t)(uintptr_t)(fn + rl));
    assert(sl > 0 && sl < VIBHOOK_DATA_OFFSET);
    uint8_t patch[VIBHOOK_MAX_RELOC];
    vibhook_build_patch(patch, rl, (uint64_t)(uintptr_t)page);
    memcpy(fn, patch, (size_t)rl);

    /* Hooked calls still return the original result and record the motors */
    assert(call(5, param) == 12);
    assert(data->seq == 1 && data->value == ((200u << 8) | 1u) && data->handle == 5);

    param[0] = 0; param[1] = 0;
    assert(call(9, param) == 16);
    assert(data->seq == 2 && data->value == 0 && data->handle == 9);

    /* NULL param: no record, original still runs */
    assert(call(3, NULL) == 10);
    assert(data->seq == 2);
    assert(data->magic == VIBHOOK_MAGIC);

    printf("  [OK] vibration hook records motors and keeps the original behaviour\n");

    /* Probe hook on a second fake function: int f(a, b, c, d, e) = a + b + c + d + e */
    {
        typedef long (*five_fn)(long, long, long, long, long);
        uint8_t *g = page + VIBHOOK_PAGE_SIZE + 0x200;
        static const uint8_t sum5[] = {
            0x55,                   /* push rbp           */
            0x48, 0x89, 0xe5,       /* mov rbp, rsp       */
            0x53,                   /* push rbx           */
            0x48, 0x89, 0xf8,       /* mov rax, rdi       */
            0x48, 0x01, 0xf0,       /* add rax, rsi       */
            0x48, 0x01, 0xd0,       /* add rax, rdx       */
            0x48, 0x01, 0xc8,       /* add rax, rcx       */
            0x4c, 0x01, 0xc0,       /* add rax, r8        */
            0x5b, 0x5d, 0xc3,       /* pop rbx; pop rbp; ret */
        };
        memcpy(g, sum5, sizeof(sum5));
        five_fn f = (five_fn)(void *)g;
        assert(f(1, 2, 3, 4, 5) == 15);

        int prl = vibhook_prologue_len(g, 32, VIBHOOK_PATCH_LEN);
        assert(prl == 14); /* 1+3+1+3+3+3 */
        vibhook_probe_t *pd = (vibhook_probe_t *)(page + 0xc00);
        memset(pd, 0, sizeof(*pd));
        uint8_t porig[VIBHOOK_MAX_RELOC];
        memcpy(porig, g, (size_t)prl);
        uint8_t *pstub = page + 0x400;
        int psl = vibhook_build_probe_stub(pstub, 0x200, (uint64_t)(uintptr_t)pd, porig, prl,
                                           (uint64_t)(uintptr_t)(g + prl));
        assert(psl > 0);
        uint8_t ppatch[VIBHOOK_MAX_RELOC];
        vibhook_build_patch(ppatch, prl, (uint64_t)(uintptr_t)pstub);
        memcpy(g, ppatch, (size_t)prl);

        assert(f(10, 20, 30, 40, 50) == 150);
        assert(pd->count == 1 && pd->arg[0] == 10 && pd->arg[1] == 20 && pd->arg[2] == 30 &&
               pd->arg[3] == 40 && pd->arg[4] == 50);
        assert(f(1, 1, 1, 1, 1) == 5 && pd->count == 2);
        printf("  [OK] probe hook records arguments and keeps the original behaviour\n");
    }

    /* Relocator on real prologues seen on the console (Sonic CrossWorlds log) */
    {
        uint8_t out[VIBHOOK_RELOC_OUT_MAX];
        int rl = 0;
        uint64_t src = 0x8009f0000ULL, near = src - 0x10000000ULL, far = src + 0x200000000ULL;
        uint8_t mode[48] = { 0x83, 0x3d, 0xd1, 0x3f, 0x01, 0x00, 0x00, 0x74, 0x15, 0x80, 0x3d, 0xa8,
                             0x02, 0x02, 0x00, 0x00, 0x55, 0x48, 0x89, 0xe5 };
        assert(vibhook_relocate(mode, sizeof(mode), 12, src, near, out, sizeof(out), &rl) == 7 + 16 + 7);
        assert(rl == 16);
        assert(out[7] == 0x75 && out[8] == 14); /* jz became "jnz over an absolute jmp" */
        uint64_t t; memcpy(&t, out + 15, 8);
        assert(t == src + 9 + 0x15);
        int32_t d; memcpy(&d, out + 2, 4);
        assert((int64_t)near + 7 + d == (int64_t)src + 7 + 0x13fd1);

        uint8_t report[48] = { 0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xe9, 0x65, 0xfa, 0xff, 0xff,
                               0xcc, 0xcc, 0xcc, 0xcc, 0xcc };
        assert(vibhook_relocate(report, sizeof(report), 12, src, near, out, sizeof(out), &rl) == 6 + 14);
        assert(rl == 12);
        memcpy(&t, out + 12, 8);
        assert(t == src + 11 - 0x59b);

        uint8_t share[48] = { 0x55, 0x48, 0x89, 0xe5, 0x53, 0x48, 0x83, 0xec, 0x18, 0x48, 0x8b, 0x1d,
                              0x48, 0x18, 0x01, 0x00 };
        assert(vibhook_relocate(share, sizeof(share), 12, src, near, out, sizeof(out), &rl) == 16 && rl == 16);
        assert(vibhook_relocate(share, sizeof(share), 12, src, far, out, sizeof(out), &rl) == -2);
        printf("  [OK] relocator handles the console's prologues\n");
    }

    /* Relocated code really runs: RIP-relative load, and a conditional jump */
    {
        typedef long (*one_fn)(long);
        uint8_t *g = page + VIBHOOK_PAGE_SIZE + 0x400;
        /* mov rax, [rip+0x79] ; add rax, rdi ; ret ; int3 padding ... qword 100 at g+0x80 */
        static const uint8_t ld[] = { 0x48, 0x8b, 0x05, 0x79, 0x00, 0x00, 0x00, 0x48, 0x01, 0xf8, 0xc3,
                                      0xcc, 0xcc, 0xcc, 0xcc, 0xcc };
        memcpy(g, ld, sizeof(ld));
        uint64_t hundred = 100; memcpy(g + 0x80, &hundred, 8);
        one_fn f = (one_fn)(void *)g;
        assert(f(5) == 105);

        /* cmp dword [rip+0x...], 0 ; jz +6 ; mov eax,1 ; ret ; mov eax,2 ; ret  (flag at g2+0x80) */
        uint8_t *g2 = page + VIBHOOK_PAGE_SIZE + 0x600;
        static const uint8_t br[] = { 0x83, 0x3d, 0x79, 0x00, 0x00, 0x00, 0x00, 0x74, 0x06,
                                      0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3 };
        memcpy(g2, br, sizeof(br));
        uint32_t flag = 0; memcpy(g2 + 0x80, &flag, 4);
        one_fn f2 = (one_fn)(void *)g2;
        assert(f2(0) == 2);
        flag = 7; memcpy(g2 + 0x80, &flag, 4);
        assert(f2(0) == 1);

        uint8_t *fns[2] = { g, g2 };
        for (int k = 0; k < 2; k++) {
            uint8_t *stub = page + 0x500 + k * 0x100;
            vibhook_probe_t *pd = (vibhook_probe_t *)(page + 0xd00 + k * 64);
            memset(pd, 0, sizeof(*pd));
            uint8_t moved[VIBHOOK_RELOC_OUT_MAX], code[48], patch[VIBHOOK_MAX_RELOC];
            memcpy(code, fns[k], sizeof(code));
            int rl = 0;
            int ml = vibhook_relocate(code, sizeof(code), VIBHOOK_PATCH_LEN, (uint64_t)(uintptr_t)fns[k],
                                      (uint64_t)(uintptr_t)(stub + VIBHOOK_PROBE_RELOC_OFF), moved, sizeof(moved), &rl);
            assert(ml > 0);
            int sl = vibhook_build_probe_stub(stub, 0x100, (uint64_t)(uintptr_t)pd, moved, ml,
                                              (uint64_t)(uintptr_t)(fns[k] + rl));
            assert(sl > 0 && sl <= 0x100);
            vibhook_build_patch(patch, rl, (uint64_t)(uintptr_t)stub);
            memcpy(fns[k], patch, (size_t)rl);
        }
        assert(f(5) == 105);
        flag = 0; memcpy(g2 + 0x80, &flag, 4);
        assert(f2(0) == 2);
        flag = 7; memcpy(g2 + 0x80, &flag, 4);
        assert(f2(0) == 1);
        assert(((vibhook_probe_t *)(page + 0xd00))->count == 1);
        assert(((vibhook_probe_t *)(page + 0xd40))->count == 2);
        printf("  [OK] relocated RIP-relative and branching code runs correctly\n");
    }
    return 0;
}
