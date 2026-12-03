#ifndef VIB_BRIDGE_H
#define VIB_BRIDGE_H

#include <stdint.h>

/* Background thread that finds the running game (or PS5SX2), hooks its
 * controller vibration and keeps the latest motor values.
 * Start/stop are reference counted (one per force feedback wheel). */
void vib_bridge_start(void);
void vib_bridge_stop(void);

/* Latest motor values: large 0..255, small 0/1-255. Returns 1 if a game is
 * hooked, 0 otherwise (values are then 0). */
int vib_bridge_get(uint8_t *large, uint8_t *small);

#endif /* VIB_BRIDGE_H */
