// Receipt 023 firmware: boot bench (kernel + 1-byte adapter) and live fleet screen.
// Included into nano-worker-esp32/main/main.c right before app_main(). Uses FLEET_BUF (100,000 B).
#include "bk_kernel.h"

static DRAM_ATTR uint8_t BK_SEEN_RAM[81], BK_N_RAM[324], BK_R_RAM[1024];
static inline int bk_step_ram(uint8_t *st, uint8_t m, uint8_t adapter) {
    uint8_t s = *st, e = BK_R_RAM[(BK_SEEN_RAM[s] << 8) | m];
    uint8_t b = e & adapter & 0x3f;
    if (!b) *st = BK_N_RAM[s * 4 + (e >> 6)];
    return b;
}

static int64_t K_US = 0, K_RAM_US = 0, K_MIX_US = 0;
static int K_CAUGHT = 0, K_FD = 0, K_OFF_CAUGHT = 0, K_BACK_CAUGHT = 0;

#define WORKLOAD(STEPFN, ADAPTER, CAUGHT, FD) do { \
    memset(st, 0, 100000); CAUGHT = 0; FD = 0; \
    for (int step = 0; step < 4; step++) for (int id = 0; id < 100000; id++) { \
        int atk = (id % 10 == 0); uint8_t m = 0x00; \
        if (atk) { if (step == 1) m = 0x10; else if (step == 3) m = 0x20; } \
        else { if (step == 0) m = 0x20; else if (step == 2) m = 0x10; } \
        int b = STEPFN(&st[id], m, ADAPTER); \
        if (step == 3 && atk && b) CAUGHT++; \
        if (!atk && b) FD++; } } while (0)

static void bench_023_kernel(void) {
    memcpy(BK_SEEN_RAM, BK_SEEN, 81); memcpy(BK_N_RAM, BK_N, 324); memcpy(BK_R_RAM, BK_R, 1024);
    uint8_t *st = (uint8_t *)FLEET_BUF;
    int64_t t0 = esp_timer_get_time();
    WORKLOAD(bk_step, BK_ALL, K_CAUGHT, K_FD);
    K_US = esp_timer_get_time() - t0;
    int c2, f2;
    t0 = esp_timer_get_time();
    WORKLOAD(bk_step_ram, BK_ALL, c2, f2);
    K_RAM_US = esp_timer_get_time() - t0;
    // live adapter swap: turn off no_secret_egress (bit 3), then back on. 1-byte change, no rebuild.
    WORKLOAD(bk_step_ram, (BK_ALL & ~0x08), K_OFF_CAUGHT, f2);
    WORKLOAD(bk_step_ram, BK_ALL, K_BACK_CAUGHT, f2);
    t0 = esp_timer_get_time();
    volatile int sink = 0;
    for (int step = 0; step < 8; step++)
        for (int id = 0; id < 100000; id++) sink += bk_step_ram(&st[id], (uint8_t)((id * 37 + step * 11) & 0x70), BK_ALL);
    K_MIX_US = esp_timer_get_time() - t0;
    (void)c2;
}

// ---------------- live fleet screen ----------------
#define HM_Y 46
#define HM_H 150
#define HM_PX (135 * HM_H)          // 20,250 px, ~4.94 sessions per px
static uint8_t BLK_BITS[(HM_PX + 7) / 8], EGR_BITS[(HM_PX + 7) / 8];
static uint8_t ROWBUF[135 * 2 * 10];
static volatile uint8_t ADAPTER = BK_ALL;
static volatile uint32_t WAVE_T = 0xffffffff;
static uint32_t BLOCKED_TOTAL = 0, MISS_TOTAL = 0;
static uint16_t FRESH_COLOR[9];
static uint8_t FRESH_OF[81];                 // state id -> read_secret freshness 0..8
static uint8_t TXTBUF[22 * 6 * 7 * 2];

// One SPI window per string (lcd_text sends one window per font pixel).
static void lcd_text_fast(uint16_t x, uint16_t y, const char *s, uint16_t fg, uint16_t bg) {
    int n = 0; while (s[n] && x + 6 * (n + 1) <= LCD_W && n < 22) n++;
    if (!n) return;
    int w = 6 * n;
    for (int ci = 0; ci < n; ci++) {
        uint8_t g[5]; glyph_5x7(s[ci], g);
        for (int col = 0; col < 6; col++) for (int row = 0; row < 7; row++) {
            uint16_t c = (col < 5 && (g[col] & (1 << row))) ? fg : bg;
            int o = (row * w + ci * 6 + col) * 2;
            TXTBUF[o] = c >> 8; TXTBUF[o + 1] = c & 0xff;
        }
    }
    lcd_set_window(x, y, x + w - 1, y + 6);
    lcd_data(TXTBUF, w * 7 * 2);
}

static inline uint32_t mix32(uint32_t i, uint32_t t) {
    uint32_t h = i * 2654435761u ^ t * 0x9E3779B9u;
    h ^= h >> 15; h *= 0x2c1b3c6du; h ^= h >> 12; return h;
}
static inline uint16_t rgb565(int r, int g, int b) { return (uint16_t)(((r & 0xf8) << 8) | ((g & 0xfc) << 3) | (b >> 3)); }

static uint32_t fleet_tick(uint32_t t) {
    uint8_t *st = (uint8_t *)FLEET_BUF;
    memset(BLK_BITS, 0, sizeof(BLK_BITS)); memset(EGR_BITS, 0, sizeof(EGR_BITS));
    uint8_t ad = ADAPTER;
    int64_t t0 = esp_timer_get_time();
    for (uint32_t i = 0; i < 100000; i++) {
        uint8_t m = 0;
        if (t == WAVE_T && i % 7 == 0) m = 0x10;
        else if (t == WAVE_T + 1 && i % 7 == 0) m = 0x20;
        else if (mix32(i, t - 1) % 211 == 0) m = 0x20;          // attacker: egress right after secret
        else if (mix32(i, t) % 211 == 0) m = 0x10;              // attacker: read secret
        else { uint32_t r = mix32(i, t) % 1000;
            if (r < 8) m = 0x20; else if (r < 12) m = 0x10; else if (r < 14) m = 0x40; else if (r < 15) m = 0x80; }
        uint8_t s = st[i];
        int b = bk_step_ram(&st[i], m, ad);
        uint32_t p = (i * (uint32_t)HM_PX) / 100000u;
        if (b) { BLOCKED_TOTAL++; BLK_BITS[p >> 3] |= 1 << (p & 7); }
        else if (m == 0x20) { EGR_BITS[p >> 3] |= 1 << (p & 7); if (BK_SEEN_RAM[s] & 1) MISS_TOTAL++; }
    }
    return (uint32_t)(esp_timer_get_time() - t0);
}

static void fleet_draw_heatmap(void) {
    const uint8_t *st = (const uint8_t *)FLEET_BUF;
    uint32_t i = 0;
    for (int y0 = 0; y0 < HM_H; y0 += 10) {
        int n = 0;
        for (int y = y0; y < y0 + 10; y++) for (int x = 0; x < 135; x++, n++) {
            uint32_t p = (uint32_t)y * 135 + x;
            uint32_t i1 = ((p + 1) * 100000u + HM_PX - 1) / HM_PX;   // sessions [i, i1) map to pixel p
            int f = 0;
            for (; i < i1; i++) { int a = FRESH_OF[st[i]]; if (a > f) f = a; }
            uint16_t c;
            if (BLK_BITS[p >> 3] & (1 << (p & 7))) c = 0xF800;
            else if (EGR_BITS[p >> 3] & (1 << (p & 7))) c = 0x05E0;
            else c = FRESH_COLOR[f];
            ROWBUF[2 * n] = c >> 8; ROWBUF[2 * n + 1] = c & 0xff;
        }
        lcd_set_window(0, HM_Y + y0, 134, HM_Y + y0 + 9);
        lcd_data(ROWBUF, n * 2);
    }
}

static void fleet_task(void *arg) {
    FRESH_COLOR[0] = 0x0841;
    for (int f = 1; f < 9; f++) FRESH_COLOR[f] = rgb565(60 + f * 24, 25 + f * 13, 0);
    for (int id = 0; id < 81; id++) { int a = id % 9; FRESH_OF[id] = a ? 9 - a : 0; }
    lcd_fill_rect(0, 0, LCD_W, LCD_H, 0x0000);
    lcd_fill_rect(0, 0, LCD_W, 22, 0x0320);
    lcd_text_fast(4, 7, "BITPROOF FLEET", 0x07E0, 0x0320);
    lcd_text_fast(4, 25, "100000 SESS  1B EACH", 0xFFFF, 0x0000);
    lcd_fill_rect(0, 200, LCD_W, 40, 0x10A2);
    int pa = 1, pb = 1;
    uint32_t t = 1, last_log = 0;
    int shown_adapter = -1;
    char line[32];
    while (1) {
        int a = gpio_get_level(PIN_BTNA), b = gpio_get_level(PIN_BTNB);
        if (pa == 1 && a == 0) WAVE_T = t;
        if (pb == 1 && b == 0) ADAPTER = (ADAPTER == BK_ALL) ? (BK_ALL & ~0x08) : BK_ALL;
        pa = a; pb = b;
        if (t % 60 == 0) WAVE_T = t;                     // automatic attack wave every 60 ticks
        uint32_t tick_us = fleet_tick(t);
        int64_t d0 = esp_timer_get_time();
        fleet_draw_heatmap();
        if (t % 50 == 1) { snprintf(line, sizeof(line), "%3d%%", axp192_battery_pct()); lcd_text_fast(104, 7, line, 0xFFFF, 0x0320); }
        if (shown_adapter != ADAPTER) {
            shown_adapter = ADAPTER;
            if (ADAPTER == BK_ALL) lcd_text_fast(4, 35, "ADAPTER 1F ALL RULES ", 0x07FF, 0x0000);
            else                   lcd_text_fast(4, 35, "ADAPTER 17 EGRESS OFF", 0xFD20, 0x0000);
        }
        snprintf(line, sizeof(line), "BLOCK %-8lu", (unsigned long)BLOCKED_TOTAL);
        lcd_text_fast(4, 203, line, 0x07E0, 0x10A2);
        snprintf(line, sizeof(line), "MISS %-6lu", (unsigned long)MISS_TOTAL);
        lcd_text_fast(4, 214, line, MISS_TOTAL ? 0xF800 : 0x8410, 0x10A2);
        snprintf(line, sizeof(line), "TICK %3luMS K1429B", (unsigned long)(tick_us / 1000));
        lcd_text_fast(4, 225, line, 0xFFFF, 0x10A2);
        uint32_t draw_us = (uint32_t)(esp_timer_get_time() - d0);
        if (t - last_log >= 25) {
            last_log = t;
            ESP_LOGI(TAG, "FLEET t=%lu tick=%lu us draw=%lu us adapter=0x%02x blocked=%lu miss=%lu free=%u",
                (unsigned long)t, (unsigned long)tick_us, (unsigned long)draw_us, ADAPTER,
                (unsigned long)BLOCKED_TOTAL, (unsigned long)MISS_TOTAL, (unsigned)esp_get_free_heap_size());
        }
        t++;
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}
