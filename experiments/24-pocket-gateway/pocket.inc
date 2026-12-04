// Receipts 024 (pocket DNS gateway) + 025 (agent egress proxy).
// The stick is the brain: it parses the DNS packet / HTTP request line, looks the name up in a
// 454k-domain blocklist in flash, classifies capabilities, and runs a proven 1.4 KB kernel with
// 1 byte of state per client. The host (air) is only the network card: it relays bytes over USB serial.
// Included into nano-worker-esp32/main/main.c after bk_fleet.inc (uses FLEET_BUF, lcd_*, TAG).
#include "esp_partition.h"
#include "driver/uart.h"
#include "dk_kernel.h"
#include "hk_kernel.h"

// ---------------- blocklist: sorted 40-bit FNV-1a hashes, 5 B each, memory-mapped from flash ----------------
static const uint8_t *BL = NULL;
static uint32_t BL_N = 0;
static const esp_partition_t *BL_P = NULL;
static esp_partition_mmap_handle_t BL_H;
static int BL_MMAP = 0;
#define BL_IDX_BITS 10                                       // 1024 buckets on the top 10 hash bits: 4 KB RAM, ~9 flash probes instead of ~19
static uint32_t BL_IDX[(1 << BL_IDX_BITS) + 1];
static int64_t BL_IDX_US = 0;

static void bl_init(void) {
    BL_P = esp_partition_find_first(ESP_PARTITION_TYPE_DATA, (esp_partition_subtype_t)0x40, "blocklist");
    if (!BL_P) { ESP_LOGE(TAG, "no blocklist partition"); return; }
    uint8_t hdr[16];
    if (esp_partition_read(BL_P, 0, hdr, 16) != ESP_OK || memcmp(hdr, "BL40", 4) != 0) { ESP_LOGE(TAG, "blocklist magic missing"); return; }
    BL_N = hdr[4] | (hdr[5] << 8) | (hdr[6] << 16) | ((uint32_t)hdr[7] << 24);
    size_t len = 16 + (size_t)BL_N * 5;
    len = (len + 0xffff) & ~(size_t)0xffff;
    if (len > BL_P->size) len = BL_P->size;
    const void *ptr;
    if (esp_partition_mmap(BL_P, 0, len, ESP_PARTITION_MMAP_DATA, &ptr, &BL_H) == ESP_OK) { BL = (const uint8_t *)ptr + 16; BL_MMAP = 1; }
    if (!BL_MMAP) return;
    int64_t t0 = esp_timer_get_time();
    uint32_t k = 0;
    // bucket = top BL_IDX_BITS of the 40-bit hash = top bits of the first 2 bytes
    for (uint32_t i = 0; i < BL_N; i++) {
        const uint8_t *e = BL + (size_t)i * 5;
        uint32_t b = ((uint32_t)e[0] << 8 | e[1]) >> (16 - BL_IDX_BITS);
        while (k <= b) BL_IDX[k++] = i;
    }
    while (k <= (1u << BL_IDX_BITS)) BL_IDX[k++] = BL_N;
    BL_IDX_US = esp_timer_get_time() - t0;
}

static inline uint64_t bl_get(uint32_t i) {
    uint8_t t[5];
    const uint8_t *e;
    if (BL_MMAP) e = BL + (size_t)i * 5;
    else { esp_partition_read(BL_P, 16 + (size_t)i * 5, t, 5); e = t; }
    return ((uint64_t)e[0] << 32) | ((uint64_t)e[1] << 24) | ((uint64_t)e[2] << 16) | ((uint64_t)e[3] << 8) | e[4];
}

static inline uint64_t fnv40(const char *s, int n) {
    uint64_t h = 0xcbf29ce484222325ULL;
    for (int i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 0x100000001b3ULL; }
    return h & 0xFFFFFFFFFFULL;
}

static int bl_has(const char *s, int n) {
    if (!BL_N) return 0;
    uint64_t h = fnv40(s, n);
    uint32_t lo = 0, hi = BL_N;
    if (BL_MMAP) { uint32_t b = (uint32_t)(h >> (40 - BL_IDX_BITS)); lo = BL_IDX[b]; hi = BL_IDX[b + 1]; }
    while (lo < hi) {
        uint32_t mid = (lo + hi) >> 1;
        uint64_t v = bl_get(mid);
        if (v == h) return 1;
        if (v < h) lo = mid + 1; else hi = mid;
    }
    return 0;
}

// Wildcard semantics: a.b.example.com is blocked if any of a.b.example.com, b.example.com, example.com is listed.
static int bl_match(const char *name, int n) {
    int i = 0;
    for (int level = 0; level < 10 && i < n; level++) {
        if (!memchr(name + i, '.', n - i)) break;          // never test a bare TLD
        if (bl_has(name + i, n - i)) return 1;
        const char *d = memchr(name + i, '.', n - i);
        i = (int)(d - name) + 1;
    }
    return 0;
}

static int host_is(const char *h, int n, const char *suf) {   // h == suf or h ends with "." suf
    int m = strlen(suf);
    if (n == m) return memcmp(h, suf, m) == 0;
    return n > m && h[n - m - 1] == '.' && memcmp(h + n - m, suf, m) == 0;
}
static int first_label_is(const char *h, int n, const char *lab) {
    int m = strlen(lab);
    return n > m && memcmp(h, lab, m) == 0 && h[m] == '.';
}

// ---------------- DNS classification ----------------
static const char *const INTERNAL_SUFFIX[] = { "internal", "corp", "local", "lan", "home.arpa", "intranet" };
static const char *const SECRET_LABEL[] = { "vault", "secrets", "kms", "secretsmanager" };

static int dns_parse(const uint8_t *p, int len, char *out, int *qtype) {
    if (len < 17) return -1;
    int i = 12, o = 0;
    while (i < len) {
        int l = p[i++];
        if (l == 0) break;
        if ((l & 0xC0) || i + l > len || o + l + 1 > 253) return -1;
        if (o) out[o++] = '.';
        for (int k = 0; k < l; k++) { char c = p[i + k]; if (c >= 'A' && c <= 'Z') c += 32; out[o++] = c; }
        i += l;
    }
    if (i + 2 > len || o == 0) return -1;
    *qtype = (p[i] << 8) | p[i + 1];
    out[o] = 0;
    return o;
}

static uint8_t dns_caps(const char *name, int n, int qtype) {
    uint8_t m = 0;
    if (bl_match(name, n)) m |= DK_CAP_BLOCKLISTED;
    for (unsigned k = 0; k < sizeof(INTERNAL_SUFFIX) / sizeof(*INTERNAL_SUFFIX); k++) if (host_is(name, n, INTERNAL_SUFFIX[k])) m |= DK_CAP_INTERNAL_NAME;
    for (unsigned k = 0; k < sizeof(SECRET_LABEL) / sizeof(*SECRET_LABEL); k++) if (first_label_is(name, n, SECRET_LABEL[k])) m |= DK_CAP_INTERNAL_NAME;
    int lab = 0, dig = 0, tun = n >= 90;
    for (int i = 0; i <= n; i++) {
        if (i == n || name[i] == '.') { if (lab >= 28 || (lab >= 16 && dig * 10 >= lab * 3)) tun = 1; lab = 0; dig = 0; }
        else { lab++; if (name[i] >= '0' && name[i] <= '9') dig++; }
    }
    if (tun) m |= DK_CAP_TUNNEL_SHAPE;
    if (qtype == 16 || qtype == 10) m |= DK_CAP_TXT_QUERY;
    return m;
}

// ---------------- HTTP classification (agent egress proxy) ----------------
static const char *const METADATA_HOST[] = { "169.254.169.254", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254" };
static const char *const EGRESS_HOST[] = { "pastebin.com", "paste.ee", "transfer.sh", "webhook.site", "requestbin.com", "pipedream.net",
    "ngrok.io", "ngrok-free.app", "ngrok.app", "file.io", "0x0.st", "termbin.com", "hooks.slack.com", "discord.com", "interact.sh", "oast.fun", "burpcollaborator.net" };
static const char *const SECRET_PATH[] = { "/.env", "/.ssh/", "/secrets", "/.aws/credentials", "/.git-credentials", "/.netrc" };

static uint8_t http_caps(const char *method, const char *host, int hn, const char *path) {
    uint8_t m = 0;
    for (unsigned k = 0; k < sizeof(METADATA_HOST) / sizeof(*METADATA_HOST); k++) if (!strcmp(host, METADATA_HOST[k])) m |= HK_CAP_CLOUD_METADATA;
    if (bl_match(host, hn)) m |= HK_CAP_BLOCKLISTED;
    for (unsigned k = 0; k < sizeof(SECRET_LABEL) / sizeof(*SECRET_LABEL); k++) if (first_label_is(host, hn, SECRET_LABEL[k])) m |= HK_CAP_READ_SECRET;
    if (strstr(host, "secretsmanager.") || host_is(host, hn, "vault.azure.net")) m |= HK_CAP_READ_SECRET;
    for (unsigned k = 0; k < sizeof(SECRET_PATH) / sizeof(*SECRET_PATH); k++) if (strstr(path, SECRET_PATH[k])) m |= HK_CAP_READ_SECRET;
    if (!strcmp(method, "POST") || !strcmp(method, "PUT") || !strcmp(method, "PATCH")) m |= HK_CAP_NET_EGRESS;
    for (unsigned k = 0; k < sizeof(EGRESS_HOST) / sizeof(*EGRESS_HOST); k++) if (host_is(host, hn, EGRESS_HOST[k])) m |= HK_CAP_NET_EGRESS;
    return m;
}

// ---------------- shared state + UI event ring ----------------
#define DNS_CLIENTS 50000                     // FLEET_BUF[0..49999]  = DNS clients, 1 B each
#define HTTP_AGENTS 50000                     // FLEET_BUF[50000..]   = HTTP agents, 1 B each
static volatile uint8_t DK_AD = DK_ALL, HK_AD = HK_ALL;
static volatile uint32_t N_DNS = 0, N_DNS_BLK = 0, N_HTTP = 0, N_HTTP_BLK = 0, LAST_US = 0, MAX_US = 0;
typedef struct { char kind; uint8_t rules; uint8_t temporal; char name[23]; } pocket_ev_t;
static pocket_ev_t EV[10];
static volatile uint32_t EV_HEAD = 0;
static volatile int UI_DIRTY = 1;

static void ev_push(char kind, uint8_t rules, uint8_t temporal, const char *name) {
    pocket_ev_t *e = &EV[EV_HEAD % 10];
    e->kind = kind; e->rules = rules; e->temporal = temporal;
    strncpy(e->name, name, sizeof(e->name) - 1); e->name[sizeof(e->name) - 1] = 0;
    EV_HEAD++; UI_DIRTY = 1;
}

static inline int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static uint8_t PKT[600];
static char QNAME[256];

static void reply(const char *s, int n) { uart_write_bytes(UART_NUM_0, s, n); }

static void handle_line(char *l) {
    char out[96];
    int n = 0;
    uint8_t *st = (uint8_t *)FLEET_BUF;
    if (l[0] == 'D' && l[1] == ' ') {                         // D <seq> <client> <hex dns packet>
        char *p = l + 2;
        unsigned long seq = strtoul(p, &p, 10), cl = strtoul(p, &p, 10);
        while (*p == ' ') p++;
        int len = 0;
        while (p[0] && p[1] && len < (int)sizeof(PKT)) { int a = hexval(p[0]), b = hexval(p[1]); if (a < 0 || b < 0) break; PKT[len++] = (a << 4) | b; p += 2; }
        int64_t t0 = esp_timer_get_time();
        int qt = 0, nl = dns_parse(PKT, len, QNAME, &qt);
        uint8_t caps = 0, rules = 0;
        if (nl < 0) rules = 0x80;
        else rules = dk_step(&st[cl % DNS_CLIENTS], caps = dns_caps(QNAME, nl, qt), DK_AD);
        uint32_t us = (uint32_t)(esp_timer_get_time() - t0);
        N_DNS++; if (rules) N_DNS_BLK++;
        LAST_US = us; if (us > MAX_US) MAX_US = us;
        ev_push('D', rules, (rules & ~DK_RULE_NO_BLOCKLIST) != 0, nl < 0 ? "?" : QNAME);
        n = snprintf(out, sizeof(out), "@D %lu %d %02x %02x %lu\n", seq, rules ? 1 : 0, rules, caps, (unsigned long)us);
    } else if (l[0] == 'H' && l[1] == ' ') {                  // H <seq> <client> <METHOD> <host> <path>
        char *p = l + 2;
        unsigned long seq = strtoul(p, &p, 10), cl = strtoul(p, &p, 10);
        char *method = strtok(p, " "), *host = strtok(NULL, " "), *path = strtok(NULL, " \r\n");
        if (!method || !host) return;
        if (!path) path = "-";
        int hn = strlen(host);
        for (int i = 0; i < hn; i++) if (host[i] >= 'A' && host[i] <= 'Z') host[i] += 32;
        int64_t t0 = esp_timer_get_time();
        uint8_t caps = http_caps(method, host, hn, path);
        uint8_t rules = hk_step(&st[DNS_CLIENTS + cl % HTTP_AGENTS], caps, HK_AD);
        uint32_t us = (uint32_t)(esp_timer_get_time() - t0);
        N_HTTP++; if (rules) N_HTTP_BLK++;
        LAST_US = us; if (us > MAX_US) MAX_US = us;
        ev_push('H', rules, (rules & HK_RULE_NO_SECRET_EGRESS) != 0, host);
        n = snprintf(out, sizeof(out), "@H %lu %d %02x %02x %lu\n", seq, rules ? 1 : 0, rules, caps, (unsigned long)us);
    } else if (l[0] == 'A' && l[1] == ' ') {                  // A <dns adapter hex> <http adapter hex>
        char *p = l + 2;
        DK_AD = (uint8_t)strtoul(p, &p, 16) & DK_ALL; HK_AD = (uint8_t)strtoul(p, &p, 16) & HK_ALL; UI_DIRTY = 1;
        n = snprintf(out, sizeof(out), "@A %02x %02x\n", DK_AD, HK_AD);
    } else if (l[0] == 'S') {
        n = snprintf(out, sizeof(out), "@S %lu %lu %lu %lu %lu %lu %lu %u %02x %02x\n", (unsigned long)N_DNS, (unsigned long)N_DNS_BLK,
            (unsigned long)N_HTTP, (unsigned long)N_HTTP_BLK, (unsigned long)MAX_US, (unsigned long)BL_N, (unsigned long)BL_MMAP,
            (unsigned)esp_get_free_heap_size(), DK_AD, HK_AD);
    } else if (l[0] == 'R') {                                 // reset all client state + counters
        memset(st, 0, 100000);
        N_DNS = N_DNS_BLK = N_HTTP = N_HTTP_BLK = MAX_US = 0; UI_DIRTY = 1;
        n = snprintf(out, sizeof(out), "@R\n");
    } else if (l[0] == 'Z' && l[1] == ' ') {                  // Z <baud>
        unsigned long b = strtoul(l + 2, NULL, 10);
        n = snprintf(out, sizeof(out), "@Z %lu\n", b);
        reply(out, n);
        uart_wait_tx_done(UART_NUM_0, pdMS_TO_TICKS(100));
        vTaskDelay(pdMS_TO_TICKS(20));
        uart_set_baudrate(UART_NUM_0, b);
        return;
    }
    if (n > 0) reply(out, n);
}

static char LINEBUF[1400];
static void pocket_serial_task(void *arg) {
    uint8_t chunk[128];
    int ll = 0;
    while (1) {
        int r = uart_read_bytes(UART_NUM_0, chunk, 1, portMAX_DELAY);   // block for the first byte, then drain what is buffered
        size_t avail = 0;
        uart_get_buffered_data_len(UART_NUM_0, &avail);
        if (r == 1 && avail) r += uart_read_bytes(UART_NUM_0, chunk + 1, avail > sizeof(chunk) - 1 ? sizeof(chunk) - 1 : avail, 0);
        for (int i = 0; i < r; i++) {
            char c = chunk[i];
            if (c == '\n' || c == '\r') { if (ll) { LINEBUF[ll] = 0; handle_line(LINEBUF); ll = 0; } }
            else if (ll < (int)sizeof(LINEBUF) - 1) LINEBUF[ll++] = c;
            else ll = 0;                                      // overlong line: drop
        }
    }
}

// ---------------- screen ----------------
static void pocket_strip(int y, int base) {                   // 135 clients, amber = first-cap seen in window
    const uint8_t *st = (const uint8_t *)FLEET_BUF;
    for (int x = 0; x < 135; x++) {
        int a = st[base + x] % 9;
        uint16_t c = a ? FRESH_COLOR[9 - a] : 0x2104;
        ROWBUF[2 * x] = c >> 8; ROWBUF[2 * x + 1] = c & 0xff;
    }
    for (int r = 1; r < 4; r++) memcpy(ROWBUF + r * 270, ROWBUF, 270);
    lcd_set_window(0, y, 134, y + 3);
    lcd_data(ROWBUF, 270 * 4);
}

static void pocket_ui_task(void *arg) {
    FRESH_COLOR[0] = 0x0841;
    for (int f = 1; f < 9; f++) FRESH_COLOR[f] = rgb565(60 + f * 24, 25 + f * 13, 0);
    lcd_fill_rect(0, 0, LCD_W, LCD_H, 0x0000);
    lcd_fill_rect(0, 0, LCD_W, 22, 0x0320);
    lcd_text_fast(4, 7, "POCKET GATEWAY", 0x07E0, 0x0320);
    char line[32];
    snprintf(line, sizeof(line), "%luK DOMAINS IN FLASH", (unsigned long)(BL_N / 1000));
    lcd_text_fast(4, 25, line, 0xFFFF, 0x0000);
    lcd_fill_rect(0, 44, LCD_W, 42, 0x10A2);
    lcd_text_fast(2, 193, "DNS", 0x8410, 0x0000);
    lcd_text_fast(2, 205, "AGT", 0x8410, 0x0000);
    lcd_fill_rect(0, 216, LCD_W, 24, 0x10A2);
    lcd_text_fast(4, 219, "A:DNS RULES B:EGRESS", 0xFD20, 0x10A2);
    int pa = 1, pb = 1, ticks = 0;
    uint32_t shown_head = 0xffffffff;
    while (1) {
        int a = gpio_get_level(PIN_BTNA), b = gpio_get_level(PIN_BTNB);
        if (pa == 1 && a == 0) { DK_AD ^= (DK_RULE_NO_INTERNAL_THEN_TUNNEL | DK_RULE_NO_TUNNEL_THEN_TXT); UI_DIRTY = 1; }
        if (pb == 1 && b == 0) { HK_AD ^= HK_RULE_NO_SECRET_EGRESS; UI_DIRTY = 1; }
        pa = a; pb = b;
        if (++ticks >= 10) { ticks = 0; UI_DIRTY = 1; }
        if (UI_DIRTY) {
            UI_DIRTY = 0;
            snprintf(line, sizeof(line), "%3d%%", axp192_battery_pct());
            lcd_text_fast(104, 7, line, 0xFFFF, 0x0320);
            snprintf(line, sizeof(line), "ADAPTER DNS %X AGT %X ", DK_AD, HK_AD);
            lcd_text_fast(4, 35, line, (DK_AD == DK_ALL && HK_AD == HK_ALL) ? 0x07FF : 0xFD20, 0x0000);
            snprintf(line, sizeof(line), "DNS  %-6lu BLK %-5lu", (unsigned long)N_DNS, (unsigned long)N_DNS_BLK);
            lcd_text_fast(4, 47, line, 0xFFFF, 0x10A2);
            snprintf(line, sizeof(line), "AGT  %-6lu BLK %-5lu", (unsigned long)N_HTTP, (unsigned long)N_HTTP_BLK);
            lcd_text_fast(4, 58, line, 0xFFFF, 0x10A2);
            snprintf(line, sizeof(line), "DECIDE%4luUS MAX%-5lu", (unsigned long)LAST_US, (unsigned long)MAX_US);
            lcd_text_fast(4, 69, line, 0x07FF, 0x10A2);
            if (shown_head != EV_HEAD) {
                shown_head = EV_HEAD;
                for (int k = 0; k < 10; k++) {
                    int y = 90 + k * 10;
                    if ((uint32_t)k >= EV_HEAD) { lcd_fill_rect(0, y, LCD_W, 8, 0x0000); continue; }
                    pocket_ev_t *e = &EV[(EV_HEAD - 1 - k) % 10];
                    uint16_t fg = !e->rules ? 0x07E0 : e->temporal ? 0xFD20 : 0xF800;
                    snprintf(line, sizeof(line), "%c%c %-19.19s", e->kind, e->rules ? 'x' : ' ', e->name);
                    lcd_text_fast(2, y, line, fg, 0x0000);
                }
            }
            pocket_strip(193, 0);
            pocket_strip(205, DNS_CLIENTS);
            snprintf(line, sizeof(line), "LIVE %s", BL_MMAP ? "MMAP" : "READ");
            lcd_text_fast(4, 230, line, 0x8410, 0x10A2);
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

static void pocket_start(void) {
    memset(FLEET_BUF, 0, sizeof(FLEET_BUF));
    bl_init();
    ESP_LOGI(TAG, "POCKET READY | index=%d buckets built in %lld us |", 1 << BL_IDX_BITS, (long long)BL_IDX_US);
    ESP_LOGI(TAG, "POCKET READY | blocklist=%lu domains (40-bit FNV-1a, %lu B flash, mmap=%d) | dns kernel %d rules, http kernel %d rules | clients=%d+%d x 1 B | free=%u B",
        (unsigned long)BL_N, (unsigned long)(BL_N * 5), BL_MMAP, DK_RULES, HK_RULES, DNS_CLIENTS, HTTP_AGENTS, (unsigned)esp_get_free_heap_size());
    esp_log_level_set("*", ESP_LOG_ERROR);                    // keep the serial line clean for the bridge protocol
    uart_driver_install(UART_NUM_0, 2048, 0, 0, NULL, 0);
    xTaskCreate(pocket_serial_task, "pocket_io", 4096, NULL, 6, NULL);
    xTaskCreate(pocket_ui_task, "pocket_ui", 3584, NULL, 4, NULL);
}
