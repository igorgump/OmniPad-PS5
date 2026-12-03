#include "vib_bridge.h"
#include "shellui_inject.h"
#include "log.h"
#include "util.h"

#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t       g_thread;
static int             g_refs = 0;
static volatile int    g_stop = 0;
static volatile uint32_t g_value = 0;   /* (large << 8) | small */
static volatile int    g_hooked = 0;

#ifndef VIB_PROBE
#define VIB_PROBE 0 /* 1 = diagnostic build: log which pad/audio functions the game calls */
#endif

#if VIB_PROBE
#include "vib_hook.h"
#include <stdarg.h>
#include <stdio.h>

#define PROBE_N 15
static const char *const g_probe_libs[PROBE_N] = {
    "libScePad", "libScePad", "libScePad", "libScePad", "libScePad", "libScePad", "libScePad",
    "libSceAudioOut2|libSceAudioOut", "libSceAudioOut2|libSceAudioOut", "libSceAudioOut2|libSceAudioOut",
    "libSceAudioOut2|libSceAudioOut", "libSceAudioOut2|libSceAudioOut",
    "libSceAudioOut|libSceAudioOut2", "libSceAudioOut|libSceAudioOut2",
    "libSceAudioOut2|libSceAudioOut",
};
static const char *const g_probe_syms[PROBE_N] = {
    "scePadSetVibrationMode", "scePadSetVibrationForce", "scePadSetVibrationStrength",
    "scePadSetTriggerEffect", "scePadOutputReport", "scePadShareOutputData", "scePadSetPS4BcVibrationMode",
    "sceAudioOut2UserCreate", "sceAudioOut2PortCreate", "sceAudioOut2PortCreateEx",
    "sceAudioOut2ContextPush", "sceAudioOut2PortSetAttributes",
    "sceAudioOutOpen", "sceAudioOutOutput",
    "sceAudioOut2ContextAdvance",
};
static intptr_t g_probe_data[PROBE_N];
static uint32_t g_probe_last[PROBE_N];
static int      g_probe_dumps[PROBE_N];

static int looks_like_ptr(uint64_t v) { return v >= 0x100000ULL && v < 0x800000000000ULL; }

/* The web log only shows the last 32 KB, so the first calls of every function
 * (the game's sound setup) are kept here and repeated every 15 seconds, while
 * functions called all the time are only summarised. */
#define PROBE_KEEP 96
static char g_keep[PROBE_KEEP][200];
static int  g_keep_n = 0;
static long g_next_summary = 0;

static void keep_line(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void keep_line(const char *fmt, ...)
{
    char buf[200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    log_line("%s", buf);
    if (g_keep_n < PROBE_KEEP) snprintf(g_keep[g_keep_n++], sizeof(g_keep[0]), "%s", buf);
}

/* Live sampler for sceAudioOut2PortSetAttributes(port, attrs, count, ...):
 * attrs[0] looks like { u32 ?, u32 id, u64 value_ptr, u64 size }. When size is 8
 * the value may be a pointer to the port's audio buffer, so read 1024 bytes there
 * and measure how loud it is (as 16-bit integers and as floats). Port 0 is the
 * game's main audio; any other port (Sonic: 0x60001) is probably the controller. */
#define PSA_SLOTS 2
typedef struct {
    uint64_t port;
    uint32_t id, frames;
    uint64_t size, ptr;
    int32_t  peak16;
    uint32_t peakf_milli, nonfinite;
    int      dumped;
} psa_stat_t;
static psa_stat_t g_psa[PSA_SLOTS];
static uint32_t   g_psa_last = 0;
static long       g_psa_next_log = 0;
static int        g_psa_idx = -1;

static void psa_sample(pid_t pid)
{
    if (g_psa_idx < 0) {
        for (int i = 0; i < PROBE_N; i++)
            if (strcmp(g_probe_syms[i], "sceAudioOut2PortSetAttributes") == 0) g_psa_idx = i;
        if (g_psa_idx < 0) return;
    }
    if (!g_probe_data[g_psa_idx]) return;
    vibhook_probe_t pd;
    if (proc_read(pid, g_probe_data[g_psa_idx], &pd, sizeof(pd)) != 0 || pd.count == g_psa_last) return;
    g_psa_last = pd.count;

    int s = pd.arg[0] == 0 ? 0 : 1;
    psa_stat_t *st = &g_psa[s];
    struct { uint32_t a, id; uint64_t value, size; } attr;
    if (!looks_like_ptr(pd.arg[1]) || proc_read(pid, (intptr_t)pd.arg[1], &attr, sizeof(attr)) != 0) return;
    st->port = pd.arg[0];
    st->id = attr.id;
    st->size = attr.size;
    st->frames++;
    if (attr.size != 8 || !looks_like_ptr(attr.value)) return;
    uint64_t buf = 0;
    if (proc_read(pid, (intptr_t)attr.value, &buf, 8) != 0 || !looks_like_ptr(buf)) return;
    st->ptr = buf;
    static uint8_t pcm[1024];
    if (proc_read(pid, (intptr_t)buf, pcm, sizeof(pcm)) != 0) return;
    for (int k = 0; k < 512; k++) {
        int16_t v; memcpy(&v, pcm + k * 2, 2);
        int32_t a = v < 0 ? -(int32_t)v : v;
        if (a > st->peak16) st->peak16 = a;
    }
    for (int k = 0; k < 256; k++) {
        float f; memcpy(&f, pcm + k * 4, 4);
        if (f != f || f > 1e6f || f < -1e6f) { st->nonfinite++; continue; }
        float a = f < 0 ? -f : f;
        uint32_t m = (uint32_t)(a * 1000.0f);
        if (m > st->peakf_milli) st->peakf_milli = m;
    }
    if (!st->dumped) {
        st->dumped = 1;
        char hex[64 * 3 + 1];
        for (int k = 0; k < 64; k++) snprintf(hex + k * 3, 4, "%02x ", pcm[k]);
        log_line("probe: sound port %llx buffer 0x%llx starts: %s", (unsigned long long)st->port,
                 (unsigned long long)buf, hex);
    }
}

static void psa_report(void)
{
    long now = now_ms();
    if (now < g_psa_next_log) return;
    g_psa_next_log = now + 1000;
    for (int s = 0; s < PSA_SLOTS; s++) {
        psa_stat_t *st = &g_psa[s];
        if (!st->frames) continue;
        log_line("probe: %s port %llx attr %x size %llu: %u samples, peak16 %d, peakf %u.%03u, bad floats %u",
                 s ? "PAD?" : "main", (unsigned long long)st->port, st->id, (unsigned long long)st->size,
                 st->frames, st->peak16, st->peakf_milli / 1000, st->peakf_milli % 1000, st->nonfinite);
        int dumped = st->dumped;
        memset(st, 0, sizeof(*st));
        st->dumped = dumped;
    }
}

static void keep_raw(const char *line)
{
    if (g_keep_n < PROBE_KEEP) snprintf(g_keep[g_keep_n++], sizeof(g_keep[0]), "%s", line);
}

static void probe_poll(pid_t pid)
{
    for (int i = 0; i < PROBE_N; i++) {
        if (!g_probe_data[i]) continue;
        vibhook_probe_t pd;
        if (proc_read(pid, g_probe_data[i], &pd, sizeof(pd)) != 0 || pd.magic != VIBHOOK_MAGIC) continue;
        if (pd.count == g_probe_last[i]) continue;
        uint32_t added = pd.count - g_probe_last[i];
        g_probe_last[i] = pd.count;
        /* Only the first few changes of each function are logged (and kept) */
        if (g_probe_dumps[i] >= 4) continue;
        g_probe_dumps[i]++;
        keep_line("probe: %s +%u calls (total %u) args %llx %llx %llx %llx %llx", g_probe_syms[i],
                  added, pd.count,
                  (unsigned long long)pd.arg[0], (unsigned long long)pd.arg[1], (unsigned long long)pd.arg[2],
                  (unsigned long long)pd.arg[3], (unsigned long long)pd.arg[4]);
        for (int a = 0; a < 5; a++) {
            if (!looks_like_ptr(pd.arg[a])) continue;
            uint8_t m[48];
            if (proc_read(pid, (intptr_t)pd.arg[a], m, sizeof(m)) != 0) continue;
            char hex[48 * 3 + 1];
            for (int k = 0; k < 48; k++) snprintf(hex + k * 3, 4, "%02x ", m[k]);
            keep_line("probe:   %s arg%d -> %s", g_probe_syms[i], a, hex);
        }
    }

    long now = now_ms();
    if (now >= g_next_summary) {
        g_next_summary = now + 60000;
        log_line("probe: ===== SUMMARY (copy from here to END) =====");
        for (int k = 0; k < g_keep_n; k++) log_line("%s", g_keep[k]);
        for (int i = 0; i < PROBE_N; i++)
            if (g_probe_data[i]) log_line("probe: total %s = %u calls", g_probe_syms[i], g_probe_last[i]);
        log_line("probe: ===== END =====");
    }
}
#endif

/* ---- Controller haptics -> wheel vibration ----
 * Games such as Sonic CrossWorlds send no rumble; they play a haptic signal as
 * audio on a separate sceAudioOut2 port (handle 0x6xxxx, a port of type 6 for
 * the player's controller). Every audio frame they call
 * sceAudioOut2PortSetAttributes(port, attrs, 1, ...) where attrs[0].value points
 * at the frame's buffer of 32-bit floats. We watch that call (probe stub),
 * read the buffer from outside and turn its loudness into a vibration level. */
#include "vib_hook.h"
#ifndef VIB_HAPTIC_GAIN
#define VIB_HAPTIC_GAIN 80 /* wheel level per unit of average haptic amplitude (3.2 = full) */
#endif
static volatile uint32_t g_hap = 0; /* 0..255 */

typedef struct {
    pid_t    pid;
    intptr_t data;
    uint32_t last;
    int      errors, announced;
    float    env, max_level;
    long     next_log;
} hap_t;

static int hap_ptr_ok(uint64_t v) { return v >= 0x100000ULL && v < 0x800000000000ULL; }

static void hap_sample(hap_t *h)
{
    if (h->pid <= 0 || !h->data) return;
    vibhook_probe_t pd;
    if (proc_read(h->pid, h->data, &pd, sizeof(pd)) != 0 || pd.magic != VIBHOOK_MAGIC) {
        if (++h->errors > 50) { h->pid = -1; h->data = 0; g_hap = 0; }
        return;
    }
    h->errors = 0;
    float level = -1.0f;
    if (pd.count != h->last) {
        h->last = pd.count;
        if (((uint32_t)pd.arg[0] >> 16) == 6 && hap_ptr_ok(pd.arg[1])) {
            struct { uint32_t a, id; uint64_t value, size; } attr;
            uint64_t buf = 0;
            static float pcm[256];
            if (proc_read(h->pid, (intptr_t)pd.arg[1], &attr, sizeof(attr)) == 0 && attr.size == 8 &&
                hap_ptr_ok(attr.value) && proc_read(h->pid, (intptr_t)attr.value, &buf, 8) == 0 &&
                hap_ptr_ok(buf) && proc_read(h->pid, (intptr_t)buf, pcm, sizeof(pcm)) == 0) {
                float sum = 0.0f;
                int n = 0;
                for (int k = 0; k < 256; k++) {
                    float f = pcm[k];
                    if (f != f || f > 1000.0f || f < -1000.0f) continue;
                    sum += f < 0 ? -f : f;
                    n++;
                }
                level = n ? sum / (float)n : 0.0f;
                if (!h->announced) {
                    h->announced = 1;
                    log_line("vib: game sends controller haptics (port %x) - passing them to the wheel",
                             (unsigned)pd.arg[0]);
                }
            }
        }
    }
    /* Envelope: follow rises at once, fall back over ~150 ms (polled every 5 ms) */
    if (level > h->env) h->env = level;
    else h->env *= 0.965f;
    if (level > h->max_level) h->max_level = level;
    float w = h->env < 0.02f ? 0.0f : h->env * (float)VIB_HAPTIC_GAIN;
    g_hap = w > 255.0f ? 255u : (uint32_t)w;

    long now = now_ms();
    if (now >= h->next_log && h->max_level > 0.02f) {
        h->next_log = now + 1000;
        unsigned m = (unsigned)(h->max_level * 1000.0f);
        log_line("vib: haptics level %u.%03u -> wheel %u%%", m / 1000, m % 1000,
                 (unsigned)((h->max_level * VIB_HAPTIC_GAIN > 255 ? 255 : h->max_level * VIB_HAPTIC_GAIN) * 100 / 255));
        h->max_level = 0.0f;
    }
}

static void *vib_bridge_worker(void *arg)
{
    (void)arg;
    hap_t hap;
    memset(&hap, 0, sizeof(hap));
    hap.pid = -1;
#if VIB_PROBE
    pid_t probed_pid = -1;
    long next_probe_poll = 0;
#endif
    pid_t pid = -1, failed_pid = -1;
    intptr_t data = 0;
    uint32_t last_seq = 0;
    long next_scan = 0;
    int read_errors = 0;

    log_line("vib: bridge started");
    while (!g_stop) {
        long now = now_ms();

        if (pid <= 0 && now >= next_scan) {
            /* Scan often: PS5 games (e.g. Star Wars Galactic Racer) only send rumble to
             * the wheel when the hook goes in right at game start. */
            next_scan = now + 300;
            char name[32] = "";
            pid_t cand = vib_find_game_process(-1, name, sizeof(name));
#if VIB_PROBE
            if (cand > 0 && cand != probed_pid) {
                probed_pid = cand;
                memset(g_probe_last, 0, sizeof(g_probe_last));
                memset(g_probe_dumps, 0, sizeof(g_probe_dumps));
                g_keep_n = 0;
                g_next_summary = now_ms() + 15000;
                g_probe_note = keep_raw;
                int n = probe_install(cand, g_probe_libs, g_probe_syms, PROBE_N, g_probe_data);
                g_probe_note = NULL;
                keep_line("probe: game pid %d: %d of %d functions watched", cand, n, PROBE_N);
                for (int i = 0; i < PROBE_N; i++)
                    if (strcmp(g_probe_syms[i], "sceAudioOut2PortSetAttributes") == 0) {
                        memset(&hap, 0, sizeof(hap));
                        hap.pid = cand;
                        hap.data = g_probe_data[i];
                    }
            }
#else
            if (cand > 0 && cand != hap.pid) {
                static const char *const hl[1] = { "libSceAudioOut2|libSceAudioOut" };
                static const char *const hs[1] = { "sceAudioOut2PortSetAttributes" };
                memset(&hap, 0, sizeof(hap));
                hap.pid = cand;
                if (probe_install(cand, hl, hs, 1, &hap.data) != 1) hap.data = 0;
            }
#endif
            if (cand > 0 && cand != failed_pid) {
                intptr_t d = 0;
                if (vib_hook_install(cand, &d) == 0) {
                    pid = cand;
                    data = d;
                    last_seq = 0;
                    read_errors = 0;
                    g_hooked = 1;
                    log_line("vib: game '%s' (pid %d) hooked - its vibration now drives the wheel", name, pid);
                } else {
                    failed_pid = cand; /* don't retry the same process every 2 s */
                }
            }
        }

#if VIB_PROBE
        if (probed_pid > 0) {
            psa_sample(probed_pid);
            psa_report();
        }
        if (probed_pid > 0 && now >= next_probe_poll) {
            next_probe_poll = now + 1000;
            probe_poll(probed_pid);
        }
#endif
        if (pid > 0) {
            uint32_t seq = 0, value = 0;
            if (vib_hook_read(pid, data, &seq, &value) == 0) {
                read_errors = 0;
                if (seq != last_seq) {
                    last_seq = seq;
                    g_value = value;
                }
            } else if (++read_errors > 50) {
                log_line("vib: game pid %d gone - waiting for the next game", pid);
                pid = -1;
                g_hooked = 0;
                g_value = 0;
                failed_pid = -1;
            }
        }

        hap_sample(&hap);

#if VIB_PROBE
        usleep((pid > 0 || probed_pid > 0 || hap.data) ? 5000 : 100000);
#else
        usleep((pid > 0 || hap.data) ? 5000 : 100000);
#endif
    }
    g_hooked = 0;
    g_value = 0;
    g_hap = 0;
    log_line("vib: bridge stopped");
    return NULL;
}

void vib_bridge_start(void)
{
    pthread_mutex_lock(&g_lock);
    if (g_refs++ == 0) {
        g_stop = 0;
        if (pthread_create(&g_thread, NULL, vib_bridge_worker, NULL) != 0) {
            log_line("vib: could not start bridge thread");
            g_refs = 0;
        }
    }
    pthread_mutex_unlock(&g_lock);
}

void vib_bridge_stop(void)
{
    pthread_mutex_lock(&g_lock);
    if (g_refs > 0 && --g_refs == 0) {
        g_stop = 1;
        pthread_join(g_thread, NULL);
    }
    pthread_mutex_unlock(&g_lock);
}

int vib_bridge_get(uint8_t *large, uint8_t *small)
{
    uint32_t v = g_value, h = g_hap;
    uint32_t l = v >> 8 & 0xff;
    *large = (uint8_t)(h > l ? h : l); /* haptics play as the deep (large-motor) rumble */
    *small = (uint8_t)(v & 0xff);
    return g_hooked || h > 0;
}
