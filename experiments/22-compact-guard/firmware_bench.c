// Added to nano-worker-esp32 main.c for receipt 022 (same boot also runs the receipt 014 bench).
// FLEET_BUF is shared: 10k x 8 B for 014, then 100k x 1 B for 022.
static uint64_t FLEET_BUF[12500]; // 100,000 B
#include "bp_fw.h"

static void bench_100k_compact(void) {
    uint8_t *st = (uint8_t *)FLEET_BUF;
    memset(st, 0, 100000);
    COMPACT_CAUGHT = 0; COMPACT_FD = 0;
    int64_t t0 = esp_timer_get_time();
    for (int step = 0; step < 4; step++) {
        for (int id = 0; id < 100000; id++) {
            int atk = (id % 10 == 0);
            uint8_t m = 0x00;
            if (atk) { if (step == 1) m = 0x10; else if (step == 3) m = 0x20; }      // read_secret ... net_egress
            else { if (step == 0) m = 0x20; else if (step == 2) m = 0x10; }          // net_egress ... read_secret
            int b = bp_step(&st[id], m);
            if (step == 3 && atk && b) COMPACT_CAUGHT++;
            if (!atk && b) COMPACT_FD++;
        }
    }
    COMPACT_US = esp_timer_get_time() - t0;
    t0 = esp_timer_get_time();
    volatile int sink = 0;
    for (int step = 0; step < 8; step++)
        for (int id = 0; id < 100000; id++) sink += bp_step(&st[id], (uint8_t)((id * 37 + step * 11) & 0x70));
    COMPACT_8_US = esp_timer_get_time() - t0;
}
