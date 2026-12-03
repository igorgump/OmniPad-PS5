#include "shellui_inject.h"
#include "vib_hook.h"
#include "log.h"
#include "pad_types.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include <sys/param.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <pthread.h>
#include <stdarg.h>

#ifdef __PROSPERO__
#include <machine/reg.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <ps5/kernel.h>
#include <ps5/mdbg.h>
#include <ps5/nid.h>
extern uint64_t sceKernelGetProcessTime(void);
#endif

static uint64_t g_orig_authid = 0;
static uint8_t  g_orig_caps[16] = {0};
static int      g_has_orig = 0;
static int      g_is_elevated = 0;

static int elevate_privileges_impl(void)
{
#ifdef __PROSPERO__
    if (g_is_elevated) return 1;

    pid_t me = getpid();
    static const uint8_t root_caps[16] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    };

    if (!g_has_orig) {
        g_orig_authid = kernel_get_ucred_authid(me);
        if (g_orig_authid && kernel_get_ucred_caps(me, g_orig_caps) == 0) {
            g_has_orig = 1;
        }
    }

    /* System service credentials for MBus and ptrace */
    int set_auth_res = kernel_set_ucred_authid(me, 0x4800000000010003ULL);
    int set_caps_res = kernel_set_ucred_caps(me, root_caps);

    if (set_auth_res == 0 && set_caps_res == 0) {
        g_is_elevated = 1;
        return 1;
    }

    /* Under kstuff 1.13, process may already hold root credentials */
    if (getuid() == 0 || geteuid() == 0) {
        g_is_elevated = 1;
        return 1;
    }

    log_line("inject: kernel_set_ucred failed and process is not root");
    return 0;
#else
    return 1;
#endif
}

static void restore_privileges_impl(void)
{
#ifdef __PROSPERO__
    if (g_has_orig && g_is_elevated) {
        pid_t me = getpid();
        kernel_set_ucred_authid(me, g_orig_authid);
        kernel_set_ucred_caps(me, g_orig_caps);
        g_is_elevated = 0;
    }
#endif
}

static pid_t find_process_by_name_impl(const char *name)
{
    int mib[4] = { 1, 14, 8, 0 }; /* CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 */
    size_t size = 0;
    uint8_t *buf = NULL;
    pid_t found_pid = -1;

    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || size == 0) return -1;
    size += 4096; /* Headroom for processes spawned between calls */
    buf = (uint8_t *)malloc(size);
    if (!buf) return -1;

    if (sysctl(mib, 4, buf, &size, NULL, 0) == 0) {
        uint8_t *ptr = buf;
        while (ptr + 8 < buf + size) {
            int stride = *(int *)ptr;
            if (stride < 64 || stride > 4096) break;
            if (ptr + stride > buf + size) break;

            pid_t pid = *(pid_t *)(ptr + 72);
            const char *tdname = (const char *)(ptr + 447);
            struct kinfo_proc *ki = (struct kinfo_proc *)ptr;

            int match = 0;
            if (tdname[0] && (strcmp(tdname, name) == 0 || strstr(tdname, name) != NULL)) match = 1;
            if (!match && ki->ki_comm[0] && (strcmp(ki->ki_comm, name) == 0 || strstr(ki->ki_comm, name) != NULL)) match = 1;

            if (pid > 0 && match) {
                if (found_pid < 0 || pid < found_pid) {
                    found_pid = pid;
                }
            }
            ptr += stride;
        }
    }
    free(buf);
    if (found_pid > 0) {
        log_line("inject: found '%s' at pid %d", name, found_pid);
    }
    return found_pid;
}

#ifdef __PROSPERO__

static int sys_ptrace_wrap(int req, pid_t pid, caddr_t addr, int data)
{
    elevate_privileges();
    int ret = (int)__syscall(SYS_ptrace, req, pid, addr, data);
    return ret;
}

static int pt_io_rw(pid_t pid, int op, intptr_t addr, void *buf, size_t len)
{
    struct ptrace_io_desc desc;
    desc.piod_op = op;
    desc.piod_offs = (void *)addr;
    desc.piod_addr = buf;
    desc.piod_len = len;
    return sys_ptrace_wrap(PT_IO, pid, (caddr_t)&desc, 0);
}

static intptr_t resolve_process_symbol(pid_t pid, const char *lib_name, const char *sym_name)
{
    uint32_t handle = 0;
    char sprx_name[64];
    snprintf(sprx_name, sizeof(sprx_name), "%s.sprx", lib_name);

    if (kernel_dynlib_handle(pid, lib_name, &handle) != 0 || handle == 0) {
        if (kernel_dynlib_handle(pid, sprx_name, &handle) != 0 || handle == 0)
            return 0;
    }

    intptr_t addr = kernel_dynlib_dlsym(pid, handle, sym_name);
    if (addr) return addr;

    char nid[12];
    nid_encode(sym_name, nid);
    return kernel_dynlib_resolve(pid, handle, nid);
}

/* Safe code cave in existing executable text segment (bypasses W^X stack protection) */
static intptr_t find_code_cave(pid_t pid, const char *lib_name)
{
    uint32_t handle = 0;
    char sprx_name[64];
    snprintf(sprx_name, sizeof(sprx_name), "%s.sprx", lib_name);

    if (kernel_dynlib_handle(pid, lib_name, &handle) != 0 || handle == 0) {
        if (kernel_dynlib_handle(pid, sprx_name, &handle) != 0 || handle == 0)
            return 0;
    }

    intptr_t addr = kernel_dynlib_init_addr(pid, handle);
    if (!addr) addr = kernel_dynlib_fini_addr(pid, handle);
    return addr;
}

static int64_t pt_call_remote6(pid_t pid, intptr_t fn, intptr_t trap_rip,
                               uint64_t a1, uint64_t a2, uint64_t a3,
                               uint64_t a4, uint64_t a5, uint64_t a6)
{
    struct reg regs, saved;
    int status;

    if (sys_ptrace_wrap(PT_GETREGS, pid, (caddr_t)&regs, 0) != 0) return -1;
    memcpy(&saved, &regs, sizeof(regs));

    intptr_t new_rsp = (regs.r_rsp - 256) & ~(intptr_t)0xF;
    if (pt_io_rw(pid, PIOD_WRITE_D, new_rsp, &trap_rip, sizeof(trap_rip)) != 0) return -1;

    regs.r_rsp = new_rsp;
    regs.r_rip = fn;
    regs.r_rdi = a1;
    regs.r_rsi = a2;
    regs.r_rdx = a3;
    regs.r_rcx = a4;
    regs.r_r8 = a5;
    regs.r_r9 = a6;

    if (sys_ptrace_wrap(PT_SETREGS, pid, (caddr_t)&regs, 0) != 0) return -1;
    if (sys_ptrace_wrap(PT_CONTINUE, pid, (caddr_t)1, 0) != 0) return -1;

    int got_trap = 0;
    for (int ms = 0; ms < 3000; ms++) {
        int r = waitpid(pid, &status, WNOHANG);
        if (r > 0) {
            if (WIFSTOPPED(status)) {
                if (WSTOPSIG(status) == SIGTRAP) {
                    got_trap = 1;
                    break;
                }
                int sig = WSTOPSIG(status);
                sys_ptrace_wrap(PT_CONTINUE, pid, (caddr_t)1, (sig == SIGCHLD) ? 0 : sig);
            } else {
                sys_ptrace_wrap(PT_SETREGS, pid, (caddr_t)&saved, 0);
                return -1;
            }
        }
        usleep(1000);
    }

    if (!got_trap) {
        sys_ptrace_wrap(PT_SETREGS, pid, (caddr_t)&saved, 0);
        return -1;
    }

    struct reg finished;
    sys_ptrace_wrap(PT_GETREGS, pid, (caddr_t)&finished, 0);
    int64_t result = (int64_t)finished.r_rax;
    sys_ptrace_wrap(PT_SETREGS, pid, (caddr_t)&saved, 0);
    return result;
}

static int64_t pt_call_remote(pid_t pid, intptr_t fn, intptr_t trap_rip,
                              uint64_t a1, uint64_t a2, uint64_t a3)
{
    return pt_call_remote6(pid, fn, trap_rip, a1, a2, a3, 0, 0, 0);
}

#endif /* __PROSPERO__ */

/* ------------------------------------------------------------------------
 * Vibration hook installation (see vib_hook.h)
 * ---------------------------------------------------------------------- */

static int vib_find_game_process_impl(pid_t skip_pid, char *name_out, size_t name_len)
{
#ifdef __PROSPERO__
    int mib[4] = { 1, 14, 8, 0 };
    size_t size = 0;
    pid_t found = -1;
    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || size == 0) return -1;
    size += 4096;
    uint8_t *buf = (uint8_t *)malloc(size);
    if (!buf) return -1;
    if (sysctl(mib, 4, buf, &size, NULL, 0) == 0) {
        for (uint8_t *ptr = buf; ptr + 8 < buf + size; ) {
            int stride = *(int *)ptr;
            if (stride < 64 || stride > 4096 || ptr + stride > buf + size) break;
            struct kinfo_proc *ki = (struct kinfo_proc *)ptr;
            pid_t pid = *(pid_t *)(ptr + 72);
            ptr += stride;
            if (pid <= 0 || pid == getpid() || pid == skip_pid) continue;
            /* Games and homebrew apps (PS5SX2 included) run as eboot.bin */
            if (!strstr(ki->ki_comm, "eboot")) continue;
            uint32_t h = 0;
            if (kernel_dynlib_handle(pid, "libScePad.sprx", &h) != 0 &&
                kernel_dynlib_handle(pid, "libScePad", &h) != 0) continue;
            found = pid;
            if (name_out && name_len) snprintf(name_out, name_len, "%s", ki->ki_comm);
            break;
        }
    }
    free(buf);
    return found;
#else
    (void)skip_pid; (void)name_out; (void)name_len;
    return -1;
#endif
}

static int vib_hook_install_impl(pid_t pid, intptr_t *data_addr_out)
{
#ifdef __PROSPERO__
    intptr_t fn = resolve_process_symbol(pid, "libScePad", "scePadSetVibration");
    if (!fn) {
        log_line("vib: pid %d: scePadSetVibration not found", pid);
        return -1;
    }

    uint8_t code[32];
    if (kernel_proc_copyout(pid, fn, code, sizeof(code)) != 0) {
        log_line("vib: pid %d: cannot read scePadSetVibration", pid);
        return -1;
    }

    /* Already hooked (OmniPad restarted while the game kept running)? */
    if (code[0] == 0x48 && code[1] == 0xb8 && code[10] == 0xff && code[11] == 0xe0) {
        uint64_t stub = 0;
        memcpy(&stub, code + 2, 8);
        vibhook_data_t d;
        intptr_t data = (intptr_t)stub + VIBHOOK_DATA_OFFSET;
        if (kernel_proc_copyout(pid, data, &d, sizeof(d)) == 0 && d.magic == VIBHOOK_MAGIC) {
            *data_addr_out = data;
            log_line("vib: pid %d: hook already installed, reusing it", pid);
            return 0;
        }
        log_line("vib: pid %d: scePadSetVibration already patched by someone else", pid);
        return -1;
    }

    int rl = vibhook_prologue_len(code, sizeof(code), VIBHOOK_PATCH_LEN);
    if (rl <= 0) {
        log_line("vib: pid %d: unsupported prologue %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
                 pid, code[0], code[1], code[2], code[3], code[4], code[5], code[6], code[7],
                 code[8], code[9], code[10], code[11], code[12], code[13], code[14], code[15]);
        return -1;
    }

    if (sys_ptrace_wrap(PT_ATTACH, pid, 0, 0) != 0) {
        log_line("vib: pid %d: attach failed (%s)", pid, strerror(errno));
        return -1;
    }
    waitpid(pid, NULL, 0);

    int ok = 0;
    intptr_t page = 0;
    intptr_t fn_mmap = resolve_process_symbol(pid, "libkernel", "mmap");
    if (!fn_mmap) fn_mmap = resolve_process_symbol(pid, "libkernel_sys", "mmap");
    if (!fn_mmap) fn_mmap = resolve_process_symbol(pid, "libkernel_web", "mmap");
    intptr_t trap = find_code_cave(pid, "libScePad");
    uint8_t orig_byte = 0x90, int3 = 0xCC;

    if (fn_mmap && trap) {
        kernel_set_vmem_protection(pid, trap, 16, PROT_READ | PROT_WRITE | PROT_EXEC);
        pt_io_rw(pid, PIOD_READ_D, trap, &orig_byte, 1);
        pt_io_rw(pid, PIOD_WRITE_D, trap, &int3, 1);

        int64_t r = pt_call_remote6(pid, fn_mmap, trap, 0, VIBHOOK_PAGE_SIZE,
                                    PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE,
                                    (uint64_t)-1, 0);
        pt_io_rw(pid, PIOD_WRITE_D, trap, &orig_byte, 1);

        if (r != -1 && r != 0 && (r & 0xfff) == 0) {
            page = (intptr_t)r;
            kernel_set_vmem_protection(pid, page, VIBHOOK_PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC);

            uint8_t stub[256];
            intptr_t data = page + VIBHOOK_DATA_OFFSET;
            int sl = vibhook_build_stub(stub, sizeof(stub), (uint64_t)data, code, rl, (uint64_t)(fn + rl));
            vibhook_data_t d = { 0, 0, 0, VIBHOOK_MAGIC };
            uint8_t patch[VIBHOOK_MAX_RELOC];
            vibhook_build_patch(patch, rl, (uint64_t)page);

            if (sl > 0 &&
                pt_io_rw(pid, PIOD_WRITE_D, data, &d, sizeof(d)) == 0 &&
                pt_io_rw(pid, PIOD_WRITE_D, page, stub, (size_t)sl) == 0) {
                int prot = kernel_get_vmem_protection(pid, fn, (size_t)rl);
                kernel_set_vmem_protection(pid, fn, (size_t)rl, PROT_READ | PROT_WRITE | PROT_EXEC);
                if (pt_io_rw(pid, PIOD_WRITE_D, fn, patch, (size_t)rl) == 0) {
                    ok = 1;
                    *data_addr_out = data;
                }
                if (prot > 0) kernel_set_vmem_protection(pid, fn, (size_t)rl, prot);
            }
        } else {
            log_line("vib: pid %d: remote mmap failed (%lld)", pid, (long long)r);
        }
    } else {
        log_line("vib: pid %d: mmap or code cave not found", pid);
    }

    sys_ptrace_wrap(PT_DETACH, pid, (caddr_t)1, 0);
    if (ok) log_line("vib: pid %d: hooked scePadSetVibration at 0x%llx (moved %d bytes, stub 0x%llx)",
                     pid, (unsigned long long)fn, rl, (unsigned long long)page);
    return ok ? 0 : -1;
#else
    (void)pid; (void)data_addr_out;
    return -1;
#endif
}

/* Install diagnostic probes (vibhook_build_probe_stub) on several functions.
 * libs[i] may hold two names separated by '|' to try in order. */
void (*g_probe_note)(const char *line) = NULL;

static void probe_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void probe_log(const char *fmt, ...)
{
    char buf[200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    log_line("%s", buf);
    if (g_probe_note) g_probe_note(buf);
}
static int probe_install_impl(pid_t pid, const char *const *libs, const char *const *syms, int n,
                              intptr_t *data_out)
{
#ifdef __PROSPERO__
    int installed = 0;
    if (n > 16) n = 16;
    for (int i = 0; i < n; i++) data_out[i] = 0;

    if (sys_ptrace_wrap(PT_ATTACH, pid, 0, 0) != 0) {
        probe_log("probe: pid %d: attach failed (%s)", pid, strerror(errno));
        return 0;
    }
    waitpid(pid, NULL, 0);

    intptr_t fn_mmap = resolve_process_symbol(pid, "libkernel", "mmap");
    if (!fn_mmap) fn_mmap = resolve_process_symbol(pid, "libkernel_sys", "mmap");
    if (!fn_mmap) fn_mmap = resolve_process_symbol(pid, "libkernel_web", "mmap");
    intptr_t trap = find_code_cave(pid, "libScePad");
    intptr_t page = 0;
    if (fn_mmap && trap) {
        uint8_t orig_byte = 0x90, int3 = 0xCC;
        kernel_set_vmem_protection(pid, trap, 16, PROT_READ | PROT_WRITE | PROT_EXEC);
        pt_io_rw(pid, PIOD_READ_D, trap, &orig_byte, 1);
        pt_io_rw(pid, PIOD_WRITE_D, trap, &int3, 1);
        /* Ask for memory close to the system libraries, so moved instructions that
         * address data relative to their own position can still reach it (+-2 GB). */
        uint64_t hints[3] = { ((uint64_t)trap & ~0xfffffULL) - 0x10000000ULL,
                              ((uint64_t)trap & ~0xfffffULL) + 0x10000000ULL, 0 };
        for (int h = 0; h < 3 && !page; h++) {
            int64_t r = pt_call_remote6(pid, fn_mmap, trap, hints[h], VIBHOOK_PAGE_SIZE,
                                        PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, (uint64_t)-1, 0);
            if (r != -1 && r != 0 && (r & 0xfff) == 0) page = (intptr_t)r;
        }
        pt_io_rw(pid, PIOD_WRITE_D, trap, &orig_byte, 1);
    }
    if (!page) {
        probe_log("probe: pid %d: could not allocate probe memory", pid);
        sys_ptrace_wrap(PT_DETACH, pid, (caddr_t)1, 0);
        return 0;
    }
    kernel_set_vmem_protection(pid, page, VIBHOOK_PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC);
    probe_log("probe: pid %d: probe memory at 0x%llx (libScePad near 0x%llx)", pid,
             (unsigned long long)page, (unsigned long long)trap);

    /* Which sound / haptics libraries does the game use? */
    {
        static const char *const cand[] = { "libSceAudioOut", "libSceAudioOut2", "libSceAudio3d",
                                            "libSceNgs2", "libSceAjm", "libSceAudiodec",
                                            "libSceAudioIn", "libSceVoice", "libSceAvSetting" };
        char line[256] = "";
        size_t len = 0;
        for (size_t c = 0; c < sizeof(cand) / sizeof(cand[0]); c++) {
            uint32_t h = 0;
            char sprx[64];
            snprintf(sprx, sizeof(sprx), "%s.sprx", cand[c]);
            if ((kernel_dynlib_handle(pid, cand[c], &h) == 0 && h) ||
                (kernel_dynlib_handle(pid, sprx, &h) == 0 && h))
                len += (size_t)snprintf(line + len, sizeof(line) - len, " %s", cand[c]);
            if (len >= sizeof(line)) break;
        }
        probe_log("probe: pid %d: sound libraries loaded:%s", pid, len ? line : " (none of the known ones)");
    }

    for (int i = 0; i < n; i++) {
        char libbuf[64];
        snprintf(libbuf, sizeof(libbuf), "%s", libs[i]);
        intptr_t fn = 0;
        char *save = NULL;
        for (char *lib = strtok_r(libbuf, "|", &save); lib && !fn; lib = strtok_r(NULL, "|", &save))
            fn = resolve_process_symbol(pid, lib, syms[i]);
        if (!fn) { probe_log("probe: %s not found", syms[i]); continue; }

        uint8_t code[48];
        if (kernel_proc_copyout(pid, fn, code, sizeof(code)) != 0 &&
            pt_io_rw(pid, PIOD_READ_D, fn, code, sizeof(code)) != 0) {
            probe_log("probe: %s at 0x%llx: cannot read its code", syms[i], (unsigned long long)fn);
            continue;
        }
        if (code[0] == 0x48 && code[1] == 0xb8 && code[10] == 0xff && code[11] == 0xe0) {
            probe_log("probe: %s already hooked, skipped", syms[i]);
            continue;
        }
        intptr_t stub_addr = page + i * 0x100;
        intptr_t data = page + 0x2000 + i * 64;
        uint8_t moved[VIBHOOK_RELOC_OUT_MAX];
        int rl = 0;
        int ml = vibhook_relocate(code, sizeof(code), VIBHOOK_PATCH_LEN, (uint64_t)fn,
                                  (uint64_t)(stub_addr + VIBHOOK_PROBE_RELOC_OFF), moved, sizeof(moved), &rl);
        if (ml <= 0) {
            probe_log("probe: %s %s %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x",
                     syms[i], ml == -2 ? "too far from probe memory" : "unsupported prologue",
                     code[0], code[1], code[2], code[3], code[4], code[5], code[6], code[7],
                     code[8], code[9], code[10], code[11], code[12], code[13], code[14], code[15]);
            continue;
        }
        uint8_t stub[256];
        int sl = vibhook_build_probe_stub(stub, sizeof(stub), (uint64_t)data, moved, ml, (uint64_t)(fn + rl));
        vibhook_probe_t pd;
        memset(&pd, 0, sizeof(pd));
        pd.magic = VIBHOOK_MAGIC;
        uint8_t patch[VIBHOOK_MAX_RELOC];
        vibhook_build_patch(patch, rl, (uint64_t)stub_addr);
        if (sl <= 0 || sl > 0x100) { probe_log("probe: %s: stub too large", syms[i]); continue; }
        if ((kernel_proc_copyin(pid, &pd, data, sizeof(pd)) != 0 &&
             pt_io_rw(pid, PIOD_WRITE_D, data, &pd, sizeof(pd)) != 0) ||
            (kernel_proc_copyin(pid, stub, stub_addr, (size_t)sl) != 0 &&
             pt_io_rw(pid, PIOD_WRITE_D, stub_addr, stub, (size_t)sl) != 0)) {
            probe_log("probe: %s: cannot write probe memory", syms[i]);
            continue;
        }
        int prot = kernel_get_vmem_protection(pid, fn, (size_t)rl);
        kernel_set_vmem_protection(pid, fn, (size_t)rl, PROT_READ | PROT_WRITE | PROT_EXEC);
        if (pt_io_rw(pid, PIOD_WRITE_D, fn, patch, (size_t)rl) == 0 ||
            kernel_proc_copyin(pid, patch, fn, (size_t)rl) == 0) {
            data_out[i] = data;
            installed++;
            probe_log("probe: watching %s (moved %d bytes)", syms[i], rl);
        } else {
            probe_log("probe: %s: cannot patch its code", syms[i]);
        }
        if (prot > 0) kernel_set_vmem_protection(pid, fn, (size_t)rl, prot);
    }

    sys_ptrace_wrap(PT_DETACH, pid, (caddr_t)1, 0);
    return installed;
#else
    (void)pid; (void)libs; (void)syms; (void)n; (void)data_out;
    return 0;
#endif
}

static int proc_read_impl(pid_t pid, intptr_t addr, void *buf, size_t len)
{
#ifdef __PROSPERO__
    return kernel_proc_copyout(pid, addr, buf, len);
#else
    (void)pid; (void)addr; (void)buf; (void)len;
    return -1;
#endif
}

static int vib_hook_read_impl(pid_t pid, intptr_t data_addr, uint32_t *seq, uint32_t *value)
{
#ifdef __PROSPERO__
    vibhook_data_t d;
    if (kernel_proc_copyout(pid, data_addr, &d, sizeof(d)) != 0) return -1;
    if (d.magic != VIBHOOK_MAGIC) return -1;
    *seq = d.seq;
    *value = d.value;
    return 0;
#else
    (void)pid; (void)data_addr; (void)seq; (void)value;
    return -1;
#endif
}

static int shellui_press_ps_button_impl(int32_t handle)
{
#ifdef __PROSPERO__
    pid_t pid = find_process_by_name("SceShellUI");
    if (pid <= 0) pid = find_process_by_name("SceShellCore");
    if (pid <= 0) {
        log_line("inject: SceShellUI / SceShellCore not found");
        return -1;
    }

    if (sys_ptrace_wrap(PT_ATTACH, pid, 0, 0) != 0) {
        log_line("inject: failed to attach to pid %d (%s)", pid, strerror(errno));
        return -1;
    }
    waitpid(pid, NULL, 0);

    intptr_t fn_get = resolve_process_symbol(pid, "libScePad", "scePadGetHandle");
    intptr_t fn_vdi = resolve_process_symbol(pid, "libScePad", "scePadVirtualDeviceInsertData");
    intptr_t trap = find_code_cave(pid, "libScePad");
    if (!fn_vdi || !trap) {
        log_line("inject: symbols or code cave not resolved in libScePad");
        sys_ptrace_wrap(PT_DETACH, pid, (caddr_t)1, 0);
        return -1;
    }

    struct reg regs;
    if (sys_ptrace_wrap(PT_GETREGS, pid, (caddr_t)&regs, 0) != 0) {
        sys_ptrace_wrap(PT_DETACH, pid, (caddr_t)1, 0);
        return -1;
    }

    /* Save original byte from code cave and place INT3 breakpoint */
    uint8_t orig_byte = 0x90;
    uint8_t int3 = 0xCC;
    kernel_set_vmem_protection(pid, trap, 16, PROT_READ | PROT_WRITE | PROT_EXEC);
    pt_io_rw(pid, PIOD_READ_D, trap, &orig_byte, 1);
    pt_io_rw(pid, PIOD_WRITE_D, trap, &int3, 1);

    /* If handle not known, query scePadGetHandle inside SceShellUI */
    if (handle <= 0 && fn_get) {
        int users[3] = { -1, 1, 0x10000000 };
        for (int type = 0; type < 2 && handle <= 0; type++) {
            int port = (type == 0) ? 3 : 0; /* 3 = Virtual DualSense, 0 = Standard */
            int first = (port == 0) ? 1 : 0;
            for (int u = 0; u < 3 && handle <= 0; u++) {
                for (int idx = first; idx < 4 && handle <= 0; idx++) {
                    int64_t got = pt_call_remote(pid, fn_get, trap,
                                                 (uint64_t)(uint32_t)users[u],
                                                 (uint64_t)port, (uint64_t)idx);
                    if (got > 0) {
                        handle = (int32_t)got;
                        log_line("inject: resolved handle %d via SceShellUI scePadGetHandle", handle);
                    }
                }
            }
        }
    }

    if (handle <= 0) {
        pt_io_rw(pid, PIOD_WRITE_D, trap, &orig_byte, 1);
        sys_ptrace_wrap(PT_DETACH, pid, (caddr_t)1, 0);
        log_line("inject: unable to resolve valid handle for PS button injection");
        return -1;
    }

    /* Construct synthesized PS button PadData frame (exact 120-byte ABI) */
    PadData pad;
    pad_state_t st;
    pad_state_neutral(&st);
    st.buttons = PAD_BTN_PS;
    uint64_t pad_time = 0;
#ifdef __PROSPERO__
    pad_time = sceKernelGetProcessTime();
    if (pad_time > 1000) pad_time -= 1000;
#else
    pad_time = (uint64_t)now_ms() * 1000ULL;
#endif
    pad_data_from_state(&pad, &st, pad_time);

    intptr_t data_addr = (regs.r_rsp - 4096) & ~(intptr_t)0xF;
    pt_io_rw(pid, PIOD_WRITE_D, data_addr, &pad, sizeof(pad));

    /* Send PS button DOWN for 12 frames to ensure SceShellUI user picker acknowledges it */
    int64_t last_ret = 0;
    for (int f = 0; f < 12; f++) {
        last_ret = pt_call_remote(pid, fn_vdi, trap, (uint64_t)handle, (uint64_t)data_addr, 0);
    }

    if (last_ret != 0 && fn_get) {
        log_line("inject: handle %d returned 0x%llx in SceShellUI, searching alternate handles...",
                 handle, (unsigned long long)last_ret);
        int alt_h = -1;
        int users[3] = { -1, 1, 0x10000000 };
        for (int type = 0; type < 2 && alt_h <= 0; type++) {
            int port = (type == 0) ? 3 : 0;
            for (int u = 0; u < 3 && alt_h <= 0; u++) {
                for (int idx = 0; idx < 4 && alt_h <= 0; idx++) {
                    int64_t got = pt_call_remote(pid, fn_get, trap,
                                                 (uint64_t)(uint32_t)users[u],
                                                 (uint64_t)port, (uint64_t)idx);
                    if (got > 0 && got != handle && got < 64) {
                        alt_h = (int)got;
                        break;
                    }
                }
            }
        }
        if (alt_h > 0) {
            log_line("inject: retrying PS injection with alternate handle %d", alt_h);
            for (int f = 0; f < 12; f++) {
                pt_call_remote(pid, fn_vdi, trap, (uint64_t)alt_h, (uint64_t)data_addr, 0);
            }
            handle = alt_h;
        }
    }

    /* Release PS button */
    st.buttons = 0;
#ifdef __PROSPERO__
    pad_time = sceKernelGetProcessTime();
    if (pad_time > 1000) pad_time -= 1000;
#else
    pad_time = (uint64_t)now_ms() * 1000ULL;
#endif
    pad_data_from_state(&pad, &st, pad_time);
    pt_io_rw(pid, PIOD_WRITE_D, data_addr, &pad, sizeof(pad));
    pt_call_remote(pid, fn_vdi, trap, (uint64_t)handle, (uint64_t)data_addr, 0);

    /* Restore original instruction in code cave */
    pt_io_rw(pid, PIOD_WRITE_D, trap, &orig_byte, 1);
    sys_ptrace_wrap(PT_DETACH, pid, (caddr_t)1, 0);

    log_line("inject: synthesized PS button sent to shell UI (handle %d)", handle);
    return handle;
#else
    (void)handle;
    return handle;
#endif
}

static int shellcore_vda_impl(int *code)
{
#ifdef __PROSPERO__
    pid_t pid = find_process_by_name("SceShellCore");
    if (pid <= 0) pid = find_process_by_name("SceShellUI");
    if (pid <= 0) {
        *code = -1;
        return -1;
    }

    if (sys_ptrace_wrap(PT_ATTACH, pid, 0, 0) != 0) {
        *code = -errno;
        return -1;
    }
    waitpid(pid, NULL, 0);

    intptr_t fn = resolve_process_symbol(pid, "libScePad", "scePadVirtualDeviceAddDevice");
    intptr_t trap = find_code_cave(pid, "libScePad");
    struct reg regs;
    if (!fn || !trap || sys_ptrace_wrap(PT_GETREGS, pid, (caddr_t)&regs, 0) != 0) {
        sys_ptrace_wrap(PT_DETACH, pid, (caddr_t)1, 0);
        *code = -2;
        return -1;
    }

    struct {
        int32_t size;
        int32_t user_id;
        int32_t pad[6];
    } param, out;
    const int32_t sentinel = 0x7EADBEEF;

    memset(&param, 0, sizeof(param));
    param.size = (int32_t)sizeof(param);
    param.user_id = 1;
    for (int i = 0; i < 6; i++) param.pad[i] = sentinel;

    intptr_t param_addr = (regs.r_rsp - 4096) & ~(intptr_t)0xF;
    uint8_t orig_byte = 0x90;
    uint8_t int3 = 0xCC;
    kernel_set_vmem_protection(pid, trap, 16, PROT_READ | PROT_WRITE | PROT_EXEC);
    pt_io_rw(pid, PIOD_READ_D, trap, &orig_byte, 1);
    pt_io_rw(pid, PIOD_WRITE_D, trap, &int3, 1);
    pt_io_rw(pid, PIOD_WRITE_D, param_addr, &param, sizeof(param));

    int64_t result = pt_call_remote(pid, fn, trap, (uint64_t)param_addr, 3, 0);

    memset(&out, 0, sizeof(out));
    pt_io_rw(pid, PIOD_READ_D, param_addr, &out, sizeof(out));
    pt_io_rw(pid, PIOD_WRITE_D, trap, &orig_byte, 1);
    sys_ptrace_wrap(PT_DETACH, pid, (caddr_t)1, 0);

    *code = (int)result;
    if ((int)result > 0 && (int)result < 64) return (int)result;
    for (int i = 0; i < 6; i++) {
        if (out.pad[i] != sentinel && out.pad[i] > 0 && out.pad[i] < 64)
            return out.pad[i];
    }
    return -1;
#else
    *code = 0;
    return -1;
#endif
}

static int call_remote_mbus(const char *proc_name, const char *sym, uint64_t a1, uint64_t a2, int64_t *out_res)
{
    pid_t pid = find_process_by_name(proc_name);
    if (pid <= 0) return -1;

    if (sys_ptrace_wrap(PT_ATTACH, pid, 0, 0) != 0) return -1;
    waitpid(pid, NULL, 0);

    intptr_t fn = resolve_process_symbol(pid, "libSceMbus", sym);
    intptr_t trap = find_code_cave(pid, "libSceMbus");
    if (!trap) trap = find_code_cave(pid, "libScePad");
    if (!trap) trap = find_code_cave(pid, "libkernel");
    if (!trap) trap = find_code_cave(pid, "libkernel_sys");

    struct reg regs;
    if (!fn || !trap || sys_ptrace_wrap(PT_GETREGS, pid, (caddr_t)&regs, 0) != 0) {
        sys_ptrace_wrap(PT_DETACH, pid, (caddr_t)1, 0);
        return -1;
    }

    uint8_t orig_byte = 0x90;
    uint8_t int3 = 0xCC;
    kernel_set_vmem_protection(pid, trap, 16, PROT_READ | PROT_WRITE | PROT_EXEC);
    pt_io_rw(pid, PIOD_READ_D, trap, &orig_byte, 1);
    pt_io_rw(pid, PIOD_WRITE_D, trap, &int3, 1);

    *out_res = pt_call_remote(pid, fn, trap, a1, a2, 0);

    pt_io_rw(pid, PIOD_WRITE_D, trap, &orig_byte, 1);
    sys_ptrace_wrap(PT_DETACH, pid, (caddr_t)1, 0);
    return 0;
}

static int shellui_remote_bind_device_impl(uint64_t device_id, int32_t user_id)
{
#ifdef __PROSPERO__
    int64_t res = -1;
    /* Try SceShellUI first, fallback to SceShellCore */
    if (call_remote_mbus("SceShellUI", "sceMbusBindDeviceWithUserId", device_id, (uint64_t)(uint32_t)user_id, &res) != 0 || res != 0) {
        call_remote_mbus("SceShellCore", "sceMbusBindDeviceWithUserId", device_id, (uint64_t)(uint32_t)user_id, &res);
    }
    log_line("inject: remote sceMbusBindDeviceWithUserId(0x%llx, 0x%x) -> %lld",
             (unsigned long long)device_id, (unsigned)user_id, (long long)res);
    return (int)res;
#else
    (void)device_id;
    (void)user_id;
    return 0;
#endif
}

static int shellui_remote_unbind_device_impl(uint64_t device_id, int32_t user_id)
{
#ifdef __PROSPERO__
    int64_t res = -1;
    if (call_remote_mbus("SceShellUI", "sceMbusUnbindDeviceWithUserId", device_id, (uint64_t)(uint32_t)user_id, &res) != 0 || res != 0) {
        if (call_remote_mbus("SceShellCore", "sceMbusUnbindDeviceWithUserId", device_id, (uint64_t)(uint32_t)user_id, &res) != 0 || res != 0) {
            if (call_remote_mbus("SceShellUI", "sceMbusUnbindDevice", device_id, (uint64_t)(uint32_t)user_id, &res) != 0 || res != 0) {
                call_remote_mbus("SceShellCore", "sceMbusUnbindDevice", device_id, (uint64_t)(uint32_t)user_id, &res);
            }
        }
    }
    log_line("inject: remote sceMbusUnbindDeviceWithUserId(0x%llx, 0x%x) -> %lld",
             (unsigned long long)device_id, (unsigned)user_id, (long long)res);
    return (int)res;
#else
    (void)device_id;
    (void)user_id;
    return 0;
#endif
}

static int shellui_remote_disconnect_device_impl(uint64_t device_id)
{
#ifdef __PROSPERO__
    int64_t res = -1;
    /* Try SceShellUI first, fallback to SceShellCore */
    if (call_remote_mbus("SceShellUI", "sceMbusDisconnectDevice", device_id, 0, &res) != 0 || res != 0) {
        call_remote_mbus("SceShellCore", "sceMbusDisconnectDevice", device_id, 0, &res);
    }
    log_line("inject: remote sceMbusDisconnectDevice(0x%llx) -> %lld",
             (unsigned long long)device_id, (long long)res);
    return (int)res;
#else
    (void)device_id;
    return 0;
#endif
}

/* ------------------------------------------------------------------------
 * The kernel read/write helpers (kernel_*, ptrace with elevated creds) are not
 * safe to use from two threads at once. The vibration bridge polls from its own
 * thread, so every public entry point here takes the same (recursive) lock.
 * ---------------------------------------------------------------------- */
static pthread_mutex_t g_kernel_lock;
static pthread_once_t  g_kernel_lock_once = PTHREAD_ONCE_INIT;

static void kernel_lock_init(void)
{
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&g_kernel_lock, &a);
    pthread_mutexattr_destroy(&a);
}

static void klock(void)   { pthread_once(&g_kernel_lock_once, kernel_lock_init); pthread_mutex_lock(&g_kernel_lock); }
static void kunlock(void) { pthread_mutex_unlock(&g_kernel_lock); }

int elevate_privileges(void) { klock(); int r = elevate_privileges_impl(); kunlock(); return r; }
void restore_privileges(void) { klock(); restore_privileges_impl(); kunlock(); }
pid_t find_process_by_name(const char *name) { klock(); pid_t r = find_process_by_name_impl(name); kunlock(); return r; }
int vib_find_game_process(pid_t skip_pid, char *name_out, size_t name_len)
{ klock(); int r = vib_find_game_process_impl(skip_pid, name_out, name_len); kunlock(); return r; }
int vib_hook_install(pid_t pid, intptr_t *data_addr_out) { klock(); int r = vib_hook_install_impl(pid, data_addr_out); kunlock(); return r; }
int vib_hook_read(pid_t pid, intptr_t data_addr, uint32_t *seq, uint32_t *value)
{ klock(); int r = vib_hook_read_impl(pid, data_addr, seq, value); kunlock(); return r; }
int shellui_press_ps_button(int32_t handle) { klock(); int r = shellui_press_ps_button_impl(handle); kunlock(); return r; }
int shellcore_vda(int *code) { klock(); int r = shellcore_vda_impl(code); kunlock(); return r; }
int shellui_remote_bind_device(uint64_t device_id, int32_t user_id)
{ klock(); int r = shellui_remote_bind_device_impl(device_id, user_id); kunlock(); return r; }
int shellui_remote_unbind_device(uint64_t device_id, int32_t user_id)
{ klock(); int r = shellui_remote_unbind_device_impl(device_id, user_id); kunlock(); return r; }
int shellui_remote_disconnect_device(uint64_t device_id)
{ klock(); int r = shellui_remote_disconnect_device_impl(device_id); kunlock(); return r; }
int probe_install(pid_t pid, const char *const *libs, const char *const *syms, int n, intptr_t *data_out)
{ klock(); int r = probe_install_impl(pid, libs, syms, n, data_out); kunlock(); return r; }
int proc_read(pid_t pid, intptr_t addr, void *buf, size_t len)
{ klock(); int r = proc_read_impl(pid, addr, buf, len); kunlock(); return r; }
