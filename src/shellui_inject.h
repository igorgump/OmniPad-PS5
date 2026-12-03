#ifndef SHELLUI_INJECT_H
#define SHELLUI_INJECT_H

#include <stdint.h>
#include <sys/types.h>

/* Elevated authid & capability helpers */
int elevate_privileges(void);
void restore_privileges(void);

/* Process search */
pid_t find_process_by_name(const char *name);

/* Inject synthesized PS button tap to smoothly trigger the assignment screen.
 * If handle <= 0 or not plausible, searches inside SceShellUI using scePadGetHandle.
 * Returns the confirmed valid handle (>0) on success, or -1 on error. */
int shellui_press_ps_button(int32_t handle);

/* Direct remote bind in SceShellCore/SceShellUI */
int shellui_remote_bind_device(uint64_t device_id, int32_t user_id);

/* Remote unbind / disconnect */
int shellui_remote_unbind_device(uint64_t device_id, int32_t user_id);
int shellui_remote_disconnect_device(uint64_t device_id);

/* Remote scePadVirtualDeviceAddDevice execution inside SceShellCore */
int shellcore_vda(int *code);

/* Vibration hook (vib_hook.h): find the running game/app (eboot.bin with
 * libScePad loaded), hook its scePadSetVibration, and read what it records. */
int vib_find_game_process(pid_t skip_pid, char *name_out, size_t name_len);
int vib_hook_install(pid_t pid, intptr_t *data_addr_out);
int vib_hook_read(pid_t pid, intptr_t data_addr, uint32_t *seq, uint32_t *value);

/* Diagnostics: install call-counting probes on functions (libs[i] = "libA|libB"),
 * returns how many were installed; data_out[i] = 0 if not. */
extern void (*g_probe_note)(const char *line); /* optional: also receives probe_install's log lines */
int probe_install(pid_t pid, const char *const *libs, const char *const *syms, int n, intptr_t *data_out);
/* Read memory of another process */
int proc_read(pid_t pid, intptr_t addr, void *buf, size_t len);

#endif /* SHELLUI_INJECT_H */
