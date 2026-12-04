// Cloudflare PoP on a $15 ESP32 (receipts 024-030). A mini-internet in 4 MB of flash.
// One firmware for single-PoP and dual-PoP setups:
//   - 454,305-domain blocklist in flash (40-bit FNV-1a, memory-mapped, 1024-bucket RAM index)
//   - Proven 1.4 KB DNS kernel + 1.4 KB HTTP/egress kernel, 1 B/client (25k DNS + 25k HTTP) + 1 B rate byte each
//   - PoP-to-PoP backbone over ESP-NOW (no router): 1 B client state, 1 B adapter push, global bans, resync, route announcements
//   - Rate limit + global ban, 1 B per client
//   - Own Wi-Fi (pop-xxxx), own DNS server with a .pop zone, own web origin; STA can join a peer PoP and fetch its sites
// Included into nano-worker-esp32/main/main.c after bk_fleet.inc (uses FLEET_BUF, lcd_*, TAG).
#include "esp_partition.h"
#include "esp_mac.h"
#include "esp_now.h"
#include "driver/uart.h"
#include "lwip/sockets.h"
#include "esp_http_server.h"
#include "dk_kernel.h"
#include "hk_kernel.h"

// ---------------- blocklist: sorted 40-bit FNV-1a hashes, 5 B each, memory-mapped from flash ----------------
static const uint8_t *BL = NULL;
static uint32_t BL_N = 0;
static const esp_partition_t *BL_P = NULL;
static esp_partition_mmap_handle_t BL_H;
static int BL_MMAP = 0;
#define BL_IDX_BITS 10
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

static int bl_match(const char *name, int n) {
    int i = 0;
    for (int level = 0; level < 10 && i < n; level++) {
        if (!memchr(name + i, '.', n - i)) break;
        if (bl_has(name + i, n - i)) return 1;
        const char *d = memchr(name + i, '.', n - i);
        i = (int)(d - name) + 1;
    }
    return 0;
}

static int host_is(const char *h, int n, const char *suf) {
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

// ---------------- shared state ----------------
// FLEET_BUF (100,000 B):
//   [0      .. 25000)  DNS client kernel state, 1 B each
//   [25000  .. 50000)  HTTP agent kernel state, 1 B each
//   [50000  .. 100000) rate byte per client/agent: hi nibble = second (mod 16), lo nibble = count, 0xF = banned
#define DNS_CLIENTS 25000
#define HTTP_AGENTS 25000
#define HTTP_BASE   25000
#define STATE_N     50000
#define RATE_BASE   50000
#define RULE_RATE   0x40
#define BAN_S       8
static volatile uint8_t RATE_LIMIT = 10;      // requests per client per second before a global ban
static volatile uint8_t DK_AD = DK_ALL, HK_AD = HK_ALL;
static volatile uint32_t N_DNS = 0, N_DNS_BLK = 0, N_HTTP = 0, N_HTTP_BLK = 0, LAST_US = 0, MAX_US = 0, N_BANS = 0, N_AP_DNS = 0, N_WEB = 0;
typedef struct { char kind; uint8_t rules; uint8_t temporal; char name[23]; } pop_ev_t;
static pop_ev_t EV[10];
static volatile uint32_t EV_HEAD = 0;
static volatile int UI_DIRTY = 1;

// 135 columns: column x = freshest kernel state among clients with id % 135 == x (0 = idle)
static uint8_t STRIP[2][135];
static void pop_fold(void) {
    const uint8_t *st = (const uint8_t *)FLEET_BUF;
    for (int k = 0; k < 2; k++) {
        uint8_t *o = STRIP[k]; memset(o, 0, 135);
        const uint8_t *b = st + (k ? HTTP_BASE : 0);
        for (int i = 0, x = 0; i < DNS_CLIENTS; i++, x = (x == 134 ? 0 : x + 1)) {
            int a = b[i] % 9;
            if (a && (!o[x] || a < o[x])) o[x] = a;
        }
    }
}

static void ev_push(char kind, uint8_t rules, uint8_t temporal, const char *name) {
    pop_ev_t *e = &EV[EV_HEAD % 10];
    e->kind = kind; e->rules = rules; e->temporal = temporal;
    strncpy(e->name, name, sizeof(e->name) - 1); e->name[sizeof(e->name) - 1] = 0;
    EV_HEAD++; UI_DIRTY = 1;
}

// ---------------- ESP-NOW backbone ----------------
#define POP_MAGIC       0x42505031u
#define POP_MSG_STATE   1
#define POP_MSG_ADAPTER 2
#define POP_MSG_RESET   3
#define POP_MSG_PING    4
#define POP_MSG_PONG    5
#define POP_MSG_BAN     6   // kind: 0 dns / 1 http, client
#define POP_MSG_BULK    7   // kind: entry count, payload: n x (u16 idx, u8 val)
#define POP_MSG_REG     8   // route announcement: payload u32 ip + name, kind: name length
#define POP_MSG_HELLO   9   // "I just booted": peers reply with BULK state

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint16_t src;
    uint8_t  type;
    uint8_t  kind;
    uint16_t client;
    uint8_t  val;
    uint8_t  seq;
} pop_frame_t;

static const uint8_t BCAST_MAC[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
static uint16_t POP_ID = 0;
static volatile uint16_t PEER_ID = 0;
static volatile int8_t PEER_RSSI = 0;
static volatile uint32_t N_SYNC_TX = 0, N_SYNC_RX = 0, N_BULK_RX = 0, N_BULK_TX = 0;
static volatile uint8_t TX_SEQ = 0;
static volatile int ESPNOW_OK = 0;
static volatile uint16_t PING_SEQ = 0;
static volatile int64_t PING_T0 = 0;
static volatile int32_t PING_RTT_US = -1;
static volatile uint16_t PING_GOT_SEQ = 0;
static volatile int NEED_DUMP = 0;

static void pop_send_raw(const uint8_t *buf, int len) {
    if (ESPNOW_OK) esp_now_send(BCAST_MAC, buf, len);
}

static void pop_send_frame(uint8_t type, uint8_t kind, uint16_t client, uint8_t val) {
    if (!ESPNOW_OK) return;
    pop_frame_t f = { POP_MAGIC, POP_ID, type, kind, client, val, ++TX_SEQ };
    if (esp_now_send(BCAST_MAC, (const uint8_t *)&f, sizeof(f)) == ESP_OK) {
        if (type == POP_MSG_STATE || type == POP_MSG_ADAPTER || type == POP_MSG_RESET || type == POP_MSG_BAN) N_SYNC_TX++;
    }
}

// ---------------- .pop zone (route table), announced over ESP-NOW ----------------
typedef struct { char name[28]; uint32_t ip; uint16_t owner; int64_t seen; } zone_t;
#define ZONE_MAX 12
#define ZONE_TTL_US 6000000
static zone_t ZONE[ZONE_MAX];
static volatile int ZONE_N = 0;
static uint32_t AP_IP = 0;   // network byte order

static void zone_put(const char *name, uint32_t ip, uint16_t owner) {
    int64_t now = esp_timer_get_time();
    for (int i = 0; i < ZONE_N; i++) {
        if (ZONE[i].owner == owner && !strcmp(ZONE[i].name, name)) { ZONE[i].ip = ip; ZONE[i].seen = now; return; }
    }
    int slot = -1;
    for (int i = 0; i < ZONE_N; i++) if (ZONE[i].owner != POP_ID && now - ZONE[i].seen > ZONE_TTL_US) { slot = i; break; }
    if (slot < 0) { if (ZONE_N >= ZONE_MAX) return; slot = ZONE_N++; }
    strncpy(ZONE[slot].name, name, sizeof(ZONE[slot].name) - 1);
    ZONE[slot].name[sizeof(ZONE[slot].name) - 1] = 0;
    ZONE[slot].ip = ip; ZONE[slot].owner = owner; ZONE[slot].seen = now;
    UI_DIRTY = 1;
}

// nearest-first: a name this PoP hosts resolves to itself (anycast), else any fresh announcement
static uint32_t zone_lookup(const char *name, uint16_t *owner) {
    int64_t now = esp_timer_get_time();
    int best = -1;
    for (int i = 0; i < ZONE_N; i++) {
        if (strcmp(ZONE[i].name, name)) continue;
        if (ZONE[i].owner == POP_ID) { best = i; break; }
        if (now - ZONE[i].seen <= ZONE_TTL_US && best < 0) best = i;
    }
    if (best < 0) return 0;
    if (owner) *owner = ZONE[best].owner;
    return ZONE[best].ip;
}

static int zone_live(void) {
    int64_t now = esp_timer_get_time();
    int n = 0;
    for (int i = 0; i < ZONE_N; i++) if (ZONE[i].owner == POP_ID || now - ZONE[i].seen <= ZONE_TTL_US) n++;
    return n;
}

static void zone_announce(void) {
    uint8_t buf[sizeof(pop_frame_t) + 4 + 28];
    for (int i = 0; i < ZONE_N; i++) {
        if (ZONE[i].owner != POP_ID) continue;
        int nl = strlen(ZONE[i].name);
        pop_frame_t f = { POP_MAGIC, POP_ID, POP_MSG_REG, (uint8_t)nl, 0, 0, ++TX_SEQ };
        memcpy(buf, &f, sizeof(f));
        memcpy(buf + sizeof(f), &ZONE[i].ip, 4);
        memcpy(buf + sizeof(f) + 4, ZONE[i].name, nl);
        pop_send_raw(buf, sizeof(f) + 4 + nl);
        ZONE[i].seen = esp_timer_get_time();
    }
}

// ---------------- rate limit + global ban (1 B per client) ----------------
static inline uint8_t now_sec4(void) { return (uint8_t)((esp_timer_get_time() / 1000000) & 0xF); }

static int rate_hit(uint32_t idx, uint8_t kind, uint16_t cid) {
    uint8_t *r = (uint8_t *)FLEET_BUF + RATE_BASE + idx;
    uint8_t now = now_sec4(), e = *r >> 4, c = *r & 0xF;
    if (c == 0xF) {
        if (((now - e) & 0xF) < BAN_S) return 1;
        *r = (now << 4) | 1;
        return 0;
    }
    if (*r == 0 || e != now) { *r = (now << 4) | 1; return 0; }
    if (c + 1 > RATE_LIMIT) {
        *r = (now << 4) | 0xF;
        N_BANS++;
        pop_send_frame(POP_MSG_BAN, kind, cid, 0);
        char lbl[23];
        snprintf(lbl, sizeof(lbl), "BAN %c#%u", kind ? 'H' : 'D', (unsigned)cid);
        ev_push('B', RULE_RATE, 1, lbl);
        return 1;
    }
    *r = (now << 4) | (c + 1);
    return 0;
}

static void pop_espnow_rx(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
    if (len < (int)sizeof(pop_frame_t)) return;
    pop_frame_t f;
    memcpy(&f, data, sizeof(f));
    if (f.magic != POP_MAGIC || f.src == POP_ID) return;
    PEER_ID = f.src;
    if (info && info->rx_ctrl) PEER_RSSI = (int8_t)info->rx_ctrl->rssi;
    uint8_t *st = (uint8_t *)FLEET_BUF;
    const uint8_t *pl = data + sizeof(f);
    int pn = len - (int)sizeof(f);
    char lbl[23];
    switch (f.type) {
    case POP_MSG_STATE:
        st[(f.kind ? HTTP_BASE : 0) + (f.client % DNS_CLIENTS)] = f.val;
        N_SYNC_RX++;
        snprintf(lbl, sizeof(lbl), "%c#%u=%u <-%04X", f.kind ? 'H' : 'D', (unsigned)f.client, (unsigned)f.val, (unsigned)f.src);
        ev_push('S', 0, 0, lbl);
        break;
    case POP_MSG_ADAPTER:
        DK_AD = f.kind & DK_ALL; HK_AD = f.val & HK_ALL; N_SYNC_RX++;
        snprintf(lbl, sizeof(lbl), "AD %X/%X <-%04X", DK_AD, HK_AD, (unsigned)f.src);
        ev_push('A', 0, 0, lbl);
        break;
    case POP_MSG_RESET:
        memset(st, 0, 100000);
        N_DNS = N_DNS_BLK = N_HTTP = N_HTTP_BLK = MAX_US = N_BANS = 0;
        N_SYNC_RX++; UI_DIRTY = 1;
        break;
    case POP_MSG_BAN:
        st[RATE_BASE + (f.kind ? HTTP_BASE : 0) + (f.client % DNS_CLIENTS)] = (now_sec4() << 4) | 0xF;
        N_SYNC_RX++;
        snprintf(lbl, sizeof(lbl), "BAN %c#%u <-%04X", f.kind ? 'H' : 'D', (unsigned)f.client, (unsigned)f.src);
        ev_push('B', RULE_RATE, 1, lbl);
        break;
    case POP_MSG_BULK:
        for (int i = 0; i < f.kind && (i + 1) * 3 <= pn; i++) {
            uint16_t idx = pl[i * 3] | (pl[i * 3 + 1] << 8);
            if (idx < STATE_N) st[idx] = pl[i * 3 + 2];
        }
        N_BULK_RX += f.kind;
        snprintf(lbl, sizeof(lbl), "RESYNC %u <-%04X", (unsigned)f.kind, (unsigned)f.src);
        ev_push('R', 0, 0, lbl);
        break;
    case POP_MSG_REG:
        if (pn >= 4 + f.kind && f.kind > 0 && f.kind < 28) {
            char nm[28]; uint32_t ip;
            memcpy(&ip, pl, 4); memcpy(nm, pl + 4, f.kind); nm[f.kind] = 0;
            zone_put(nm, ip, f.src);
        }
        break;
    case POP_MSG_HELLO:
        NEED_DUMP = 1;
        break;
    case POP_MSG_PING:
        pop_send_frame(POP_MSG_PONG, 0, f.client, 0);
        break;
    case POP_MSG_PONG:
        if (f.client == PING_SEQ && PING_T0) { PING_RTT_US = (int32_t)(esp_timer_get_time() - PING_T0); PING_GOT_SEQ = f.client; UI_DIRTY = 1; }
        break;
    }
}

// anti-entropy: send every non-zero kernel state byte to a peer that just (re)booted
static void pop_dump_state(void) {
    const uint8_t *st = (const uint8_t *)FLEET_BUF;
    uint8_t buf[sizeof(pop_frame_t) + 79 * 3];
    int n = 0;
    for (uint32_t i = 0; i <= STATE_N; i++) {
        if (i < STATE_N && st[i]) {
            uint8_t *e = buf + sizeof(pop_frame_t) + n * 3;
            e[0] = i & 0xff; e[1] = i >> 8; e[2] = st[i];
            n++;
        }
        if (n == 79 || (i == STATE_N && n)) {
            pop_frame_t f = { POP_MAGIC, POP_ID, POP_MSG_BULK, (uint8_t)n, 0, 0, ++TX_SEQ };
            memcpy(buf, &f, sizeof(f));
            pop_send_raw(buf, sizeof(f) + n * 3);
            N_BULK_TX += n;
            n = 0;
            vTaskDelay(1);
        }
    }
}

static void pop_sync_task(void *arg) {
    int64_t last = 0;
    while (1) {
        if (NEED_DUMP) { NEED_DUMP = 0; vTaskDelay(pdMS_TO_TICKS(50)); pop_dump_state(); UI_DIRTY = 1; }
        int64_t now = esp_timer_get_time();
        if (now - last > 2000000) { last = now; zone_announce(); }
        vTaskDelay(pdMS_TO_TICKS(20));
    }
}

// ---------------- radio: AP (own mini-network) + STA (join a peer) + ESP-NOW backbone ----------------
static esp_netif_t *AP_IF = NULL, *STA_IF = NULL;
static volatile int STA_UP = 0;
static char AP_SSID[16];

static void pop_wifi_evt(void *arg, esp_event_base_t base, int32_t id, void *data) {
    if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) { STA_UP = 1; UI_DIRTY = 1; }
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) { STA_UP = 0; UI_DIRTY = 1; }
}

static void pop_radio_init(void) {
    uint8_t mac[6] = { 0 };
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    POP_ID = ((uint16_t)mac[4] << 8) | mac[5];
    esp_netif_init();
    esp_event_loop_create_default();
    AP_IF = esp_netif_create_default_wifi_ap();
    STA_IF = esp_netif_create_default_wifi_sta();
    esp_netif_ip_info_t ip = { 0 };
    esp_netif_set_ip4_addr(&ip.ip, 10, 77, POP_ID & 0xff, 1);
    esp_netif_set_ip4_addr(&ip.gw, 10, 77, POP_ID & 0xff, 1);
    esp_netif_set_ip4_addr(&ip.netmask, 255, 255, 255, 0);
    esp_netif_dhcps_stop(AP_IF);
    esp_netif_set_ip_info(AP_IF, &ip);
    esp_netif_dns_info_t dns = { 0 };
    dns.ip.type = ESP_IPADDR_TYPE_V4;
    dns.ip.u_addr.ip4.addr = ip.ip.addr;
    esp_netif_set_dns_info(AP_IF, ESP_NETIF_DNS_MAIN, &dns);
    uint8_t offer = 1;
    esp_netif_dhcps_option(AP_IF, ESP_NETIF_OP_SET, ESP_NETIF_DOMAIN_NAME_SERVER, &offer, sizeof(offer));
    esp_netif_dhcps_start(AP_IF);
    AP_IP = ip.ip.addr;
    esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, pop_wifi_evt, NULL);
    esp_event_handler_register(WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, pop_wifi_evt, NULL);
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_wifi_init(&cfg);
    esp_wifi_set_storage(WIFI_STORAGE_RAM);
    esp_wifi_set_mode(WIFI_MODE_APSTA);
    wifi_config_t ap = { 0 };
    snprintf(AP_SSID, sizeof(AP_SSID), "pop-%04x", (unsigned)POP_ID);
    memcpy(ap.ap.ssid, AP_SSID, strlen(AP_SSID));
    ap.ap.ssid_len = strlen(AP_SSID);
    ap.ap.channel = 1;
    ap.ap.max_connection = 4;
    ap.ap.authmode = WIFI_AUTH_OPEN;
    esp_wifi_set_config(WIFI_IF_AP, &ap);
    esp_wifi_start();
    esp_wifi_set_ps(WIFI_PS_NONE);
    esp_wifi_set_channel(1, WIFI_SECOND_CHAN_NONE);
    if (esp_now_init() == ESP_OK) {
        esp_now_register_recv_cb(pop_espnow_rx);
        esp_now_peer_info_t peer = { 0 };
        memcpy(peer.peer_addr, BCAST_MAC, 6);
        peer.channel = 1;
        peer.ifidx = WIFI_IF_STA;
        peer.encrypt = false;
        if (esp_now_add_peer(&peer) == ESP_OK) ESPNOW_OK = 1;
    }
    char nm[28];
    snprintf(nm, sizeof(nm), "%04x.pop", (unsigned)POP_ID);
    zone_put(nm, AP_IP, POP_ID);
    zone_put("hello.pop", AP_IP, POP_ID);   // anycast: every PoP hosts it, each answers with itself
}

// ---------------- decisions (shared by serial bridge and the PoP's own DNS server) ----------------
static uint8_t dns_decide(const uint8_t *pkt, int len, uint32_t cl, char *qname, int *qt, uint8_t *caps_out, uint32_t *us_out) {
    uint8_t *st = (uint8_t *)FLEET_BUF;
    int64_t t0 = esp_timer_get_time();
    uint16_t cid = (uint16_t)(cl % DNS_CLIENTS);
    int nl = dns_parse(pkt, len, qname, qt);
    uint8_t caps = 0, rules;
    int changed = 0;
    if (nl < 0) { rules = 0x80; qname[0] = '?'; qname[1] = 0; }
    else if (rate_hit(cid, 0, cid)) rules = RULE_RATE;
    else {
        uint8_t before = st[cid];
        rules = dk_step(&st[cid], caps = dns_caps(qname, nl, *qt), DK_AD);
        changed = st[cid] != before;
    }
    uint32_t us = (uint32_t)(esp_timer_get_time() - t0);
    if (changed) pop_send_frame(POP_MSG_STATE, 0, cid, st[cid]);
    N_DNS++; if (rules) N_DNS_BLK++;
    LAST_US = us; if (us > MAX_US) MAX_US = us;
    ev_push('D', rules, (rules & ~DK_RULE_NO_BLOCKLIST) != 0, qname);
    if (caps_out) *caps_out = caps;
    if (us_out) *us_out = us;
    return rules;
}

static uint8_t http_decide(const char *method, char *host, const char *path, uint32_t cl, uint8_t *caps_out, uint32_t *us_out) {
    uint8_t *st = (uint8_t *)FLEET_BUF;
    int hn = strlen(host);
    for (int i = 0; i < hn; i++) if (host[i] >= 'A' && host[i] <= 'Z') host[i] += 32;
    int64_t t0 = esp_timer_get_time();
    uint16_t cid = (uint16_t)(cl % HTTP_AGENTS);
    uint8_t caps = 0, rules;
    int changed = 0;
    if (rate_hit(HTTP_BASE + cid, 1, cid)) rules = RULE_RATE;
    else {
        caps = http_caps(method, host, hn, path);
        uint8_t before = st[HTTP_BASE + cid];
        rules = hk_step(&st[HTTP_BASE + cid], caps, HK_AD);
        changed = st[HTTP_BASE + cid] != before;
    }
    uint32_t us = (uint32_t)(esp_timer_get_time() - t0);
    if (changed) pop_send_frame(POP_MSG_STATE, 1, cid, st[HTTP_BASE + cid]);
    N_HTTP++; if (rules) N_HTTP_BLK++;
    LAST_US = us; if (us > MAX_US) MAX_US = us;
    ev_push('H', rules, (rules & (HK_RULE_NO_SECRET_EGRESS | RULE_RATE)) != 0, host);
    if (caps_out) *caps_out = caps;
    if (us_out) *us_out = us;
    return rules;
}

// ---------------- the PoP's own DNS server (UDP 53 on its AP): .pop zone + blocklist + kernels ----------------
// mode: 0 = A answer, 1 = NXDOMAIN, 2 = NODATA (NOERROR, 0 answers; required for AAAA/HTTPS queries on existing .pop names)
static int dns_answer(const uint8_t *q, int qlen, uint8_t *r, uint32_t ip, int mode) {
    int i = 12;
    while (i < qlen && q[i]) i += q[i] + 1;
    int qend = i + 5;
    if (qend > qlen || qend > 280) return -1;
    memcpy(r, q, qend);
    r[2] = 0x81; r[3] = (mode == 1) ? 0x83 : 0x80;
    r[4] = 0; r[5] = 1; r[6] = 0; r[7] = (mode == 0) ? 1 : 0; r[8] = r[9] = r[10] = r[11] = 0;
    if (mode != 0) return qend;
    static const uint8_t a[] = { 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x00, 0x04 };
    memcpy(r + qend, a, sizeof(a));
    memcpy(r + qend + sizeof(a), &ip, 4);
    return qend + sizeof(a) + 4;
}

static int is_captive_probe(const char *h) {
    return !strcmp(h, "captive.apple.com") || !strcmp(h, "connectivitycheck.gstatic.com") ||
           !strcmp(h, "clients3.google.com") || !strcmp(h, "www.msftconnecttest.com") ||
           !strcmp(h, "detectportal.firefox.com");
}

static void pop_dns_task(void *arg) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET; a.sin_port = htons(53); a.sin_addr.s_addr = htonl(INADDR_ANY);
    bind(s, (struct sockaddr *)&a, sizeof(a));
    static uint8_t q[300], r[320];
    static char qn[256];
    while (1) {
        struct sockaddr_in from; socklen_t fl = sizeof(from);
        int n = recvfrom(s, q, sizeof(q), 0, (struct sockaddr *)&from, &fl);
        if (n < 17) continue;
        int qt = 0;
        uint8_t rules = dns_decide(q, n, ntohl(from.sin_addr.s_addr) ^ 0x5000, qn, &qt, NULL, NULL);
        N_AP_DNS++;
        int nl = strlen(qn), rl;
        if (rules) rl = dns_answer(q, n, r, 0, qt == 1 ? 0 : 1);               // blocked: 0.0.0.0 (A) or NXDOMAIN
        else if (nl > 4 && !strcmp(qn + nl - 4, ".pop")) {
            uint32_t ip = zone_lookup(qn, NULL);
            rl = ip ? dns_answer(q, n, r, ip, qt == 1 ? 0 : 2) : dns_answer(q, n, r, 0, 1);
        } else if (is_captive_probe(qn)) {
            rl = dns_answer(q, n, r, AP_IP, qt == 1 ? 0 : 2);                    // captive portal probe -> keep phone on Wi-Fi
        } else rl = dns_answer(q, n, r, 0, 1);                                   // offline mini-internet: no upstream
        if (rl > 0) sendto(s, r, rl, 0, (struct sockaddr *)&from, fl);
    }
}

// ---------------- the PoP's own web origin (port 80 on its AP) ----------------
static char WEB[900];
static esp_err_t pop_web_handler(httpd_req_t *req) {
    char host[40] = "?";
    httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host));
    if (is_captive_probe(host) || !strcmp(req->uri, "/hotspot-detect.html") ||
        !strcmp(req->uri, "/generate_204") || !strcmp(req->uri, "/connecttest.txt") || !strcmp(req->uri, "/canonical.html")) {
        httpd_resp_set_status(req, "302 Found");
        httpd_resp_set_hdr(req, "Location", "http://hello.pop/");
        httpd_resp_set_hdr(req, "Cache-Control", "no-store");
        return httpd_resp_send(req, NULL, 0);
    }
    N_WEB++;
    int n = snprintf(WEB, sizeof(WEB),
        "<!doctype html><meta name=viewport content=width=device-width,initial-scale=1>"
        "<style>body{font:15px/1.5 system-ui;max-width:40rem;margin:1.5rem auto;padding:0 1rem;color:#18181b}"
        "pre{background:#f4f4f2;padding:.75rem;border-radius:8px;overflow:auto}</style>"
        "<title>pop %04x</title><h1>pop %04x served %s</h1>"
        "<p>a $15 ESP32 is this site's DNS, firewall and origin. backbone: ESP-NOW, %d live routes.</p><pre>",
        (unsigned)POP_ID, (unsigned)POP_ID, host, zone_live());
    int64_t now = esp_timer_get_time();
    for (int i = 0; i < ZONE_N && n < (int)sizeof(WEB) - 80; i++) {
        uint8_t *ip = (uint8_t *)&ZONE[i].ip;
        n += snprintf(WEB + n, sizeof(WEB) - n, "%-14s %u.%u.%u.%u via %04x age %lldms\n", ZONE[i].name, ip[0], ip[1], ip[2], ip[3],
            (unsigned)ZONE[i].owner, ZONE[i].owner == POP_ID ? 0LL : (long long)((now - ZONE[i].seen) / 1000));
    }
    n += snprintf(WEB + n, sizeof(WEB) - n, "</pre><p>dns %lu blocked %lu bans %lu</p>", (unsigned long)N_DNS, (unsigned long)N_DNS_BLK, (unsigned long)N_BANS);
    char lbl[23];
    snprintf(lbl, sizeof(lbl), "WEB %s", host);
    ev_push('W', 0, 0, lbl);
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, WEB, n);
}

static void pop_web_start(void) {
    httpd_config_t c = HTTPD_DEFAULT_CONFIG();
    c.max_open_sockets = 3;
    c.lru_purge_enable = true;
    c.uri_match_fn = httpd_uri_match_wildcard;
    httpd_handle_t srv = NULL;
    if (httpd_start(&srv, &c) == ESP_OK) {
        httpd_uri_t u = { .uri = "/*", .method = HTTP_GET, .handler = pop_web_handler };
        httpd_register_uri_handler(srv, &u);
    }
}

// ---------------- client side: join a peer PoP's network and fetch a .pop site over real IP ----------------
static int udp_dns_query(uint32_t server, const char *name, uint32_t *ip_out) {
    static uint8_t q[300], r[320];
    int n = 0;
    q[n++] = 0x13; q[n++] = 0x37; q[n++] = 0x01; q[n++] = 0x00; q[n++] = 0; q[n++] = 1;
    for (int i = 0; i < 6; i++) q[n++] = 0;
    const char *p = name;
    while (*p) {
        const char *d = strchr(p, '.');
        int l = d ? (int)(d - p) : (int)strlen(p);
        if (l <= 0 || l > 63 || n + l + 6 > (int)sizeof(q)) return -1;
        q[n++] = l; memcpy(q + n, p, l); n += l;
        p += l; if (*p == '.') p++;
    }
    q[n++] = 0; q[n++] = 0; q[n++] = 1; q[n++] = 0; q[n++] = 1;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct timeval tv = { 1, 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET; a.sin_port = htons(53); a.sin_addr.s_addr = server;
    sendto(s, q, n, 0, (struct sockaddr *)&a, sizeof(a));
    int rn = recv(s, r, sizeof(r), 0);
    close(s);
    if (rn < 12) return -1;
    if ((r[3] & 0x0f) == 3) return -4;                   // NXDOMAIN
    int an = (r[6] << 8) | r[7];
    if (!an) return -4;
    if (rn < n + 16) return -1;
    memcpy(ip_out, r + rn - 4, 4);
    return 0;
}

static char GBUF[700];
static int pop_fetch(const char *host, const char *path, char *out, int outn) {
    if (!STA_UP) return snprintf(out, outn, "@G -2 0 0 - not-joined\n");
    esp_netif_ip_info_t ii;
    esp_netif_get_ip_info(STA_IF, &ii);
    int64_t t0 = esp_timer_get_time();
    uint32_t ip = 0;
    int dr = udp_dns_query(ii.gw.addr, host, &ip);
    int64_t t1 = esp_timer_get_time();
    uint8_t *b = (uint8_t *)&ip;
    if (dr == -4) return snprintf(out, outn, "@G -4 %lld 0 - nxdomain\n", (long long)(t1 - t0));
    if (dr < 0) return snprintf(out, outn, "@G -1 %lld 0 - dns-timeout\n", (long long)(t1 - t0));
    if (ip == 0) return snprintf(out, outn, "@G -3 %lld 0 0.0.0.0 blocked-by-dns\n", (long long)(t1 - t0));
    int s = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval tv = { 2, 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET; a.sin_port = htons(80); a.sin_addr.s_addr = ip;
    if (connect(s, (struct sockaddr *)&a, sizeof(a)) != 0) { close(s); return snprintf(out, outn, "@G -5 %lld 0 %u.%u.%u.%u connect-failed\n", (long long)(t1 - t0), b[0], b[1], b[2], b[3]); }
    int rq = snprintf(GBUF, sizeof(GBUF), "GET %s HTTP/1.0\r\nHost: %s\r\n\r\n", path, host);
    send(s, GBUF, rq, 0);
    int got = 0, k;
    while (got < (int)sizeof(GBUF) - 1 && (k = recv(s, GBUF + got, sizeof(GBUF) - 1 - got, 0)) > 0) {
        got += k; GBUF[got] = 0;
        char *he = strstr(GBUF, "\r\n\r\n"), *cl = strcasestr(GBUF, "content-length:");
        if (he && cl && cl < he && got >= (int)(he + 4 - GBUF) + atoi(cl + 15)) break;   // full body: do not wait for close
    }
    close(s);
    GBUF[got] = 0;
    int64_t t2 = esp_timer_get_time();
    int status = 0;
    if (got > 12) status = atoi(GBUF + 9);
    char h1[64] = "-";
    char *h = strstr(GBUF, "<h1>");
    if (h) { h += 4; char *e = strstr(h, "</h1>"); int l = e ? (int)(e - h) : 0; if (l > 63) l = 63; memcpy(h1, h, l); h1[l] = 0; for (int i = 0; i < l; i++) if (h1[i] == ' ') h1[i] = '_'; }
    char lbl[23];
    snprintf(lbl, sizeof(lbl), "GET %s %d", host, status);
    ev_push('G', status == 200 ? 0 : 1, 0, lbl);
    return snprintf(out, outn, "@G %d %lld %lld %u.%u.%u.%u %s\n", status, (long long)(t1 - t0), (long long)(t2 - t1), b[0], b[1], b[2], b[3], h1);
}

// ---------------- serial protocol ----------------
static inline int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static uint8_t PKT[600];
static char QNAME[256];
static char OUT[1024];

static void reply(const char *s, int n) { uart_write_bytes(UART_NUM_0, s, n); }

static void handle_line(char *l) {
    char *out = OUT;
    int n = 0;
    const int on = sizeof(OUT);
    uint8_t *st = (uint8_t *)FLEET_BUF;
    if (l[0] == 'D' && l[1] == ' ') {                         // D <seq> <client> <hex dns packet>
        char *p = l + 2;
        unsigned long seq = strtoul(p, &p, 10), cl = strtoul(p, &p, 10);
        while (*p == ' ') p++;
        int len = 0;
        while (p[0] && p[1] && len < (int)sizeof(PKT)) { int a = hexval(p[0]), b = hexval(p[1]); if (a < 0 || b < 0) break; PKT[len++] = (a << 4) | b; p += 2; }
        int qt = 0; uint8_t caps = 0; uint32_t us = 0;
        uint8_t rules = dns_decide(PKT, len, cl, QNAME, &qt, &caps, &us);
        n = snprintf(out, on, "@D %lu %d %02x %02x %lu %02x\n", seq, rules ? 1 : 0, rules, caps, (unsigned long)us, st[(uint16_t)(cl % DNS_CLIENTS)]);
    } else if (l[0] == 'H' && l[1] == ' ') {                  // H <seq> <client> <METHOD> <host> <path>
        char *p = l + 2;
        unsigned long seq = strtoul(p, &p, 10), cl = strtoul(p, &p, 10);
        char *method = strtok(p, " "), *host = strtok(NULL, " "), *path = strtok(NULL, " \r\n");
        if (!method || !host) return;
        if (!path) path = "-";
        uint8_t caps = 0; uint32_t us = 0;
        uint8_t rules = http_decide(method, host, path, cl, &caps, &us);
        n = snprintf(out, on, "@H %lu %d %02x %02x %lu %02x\n", seq, rules ? 1 : 0, rules, caps, (unsigned long)us, st[HTTP_BASE + (uint16_t)(cl % HTTP_AGENTS)]);
    } else if (l[0] == 'A' && l[1] == ' ') {                  // A <dns adapter> <http adapter>, pushed to every PoP
        char *p = l + 2;
        DK_AD = (uint8_t)strtoul(p, &p, 16) & DK_ALL;
        HK_AD = (uint8_t)strtoul(p, &p, 16) & HK_ALL;
        UI_DIRTY = 1;
        pop_send_frame(POP_MSG_ADAPTER, DK_AD, 0, HK_AD);
        n = snprintf(out, on, "@A %02x %02x\n", DK_AD, HK_AD);
    } else if (l[0] == 'S') {
        esp_netif_ip_info_t ii = { 0 };
        if (STA_IF) esp_netif_get_ip_info(STA_IF, &ii);
        uint8_t *si = (uint8_t *)&ii.ip.addr;
        n = snprintf(out, on, "@S %lu %lu %lu %lu %lu %lu %lu %u %02x %02x %04X %04X %lu %lu %d %ld %lu %d %lu %lu %u %d %u.%u.%u.%u %lu %lu\n",
            (unsigned long)N_DNS, (unsigned long)N_DNS_BLK, (unsigned long)N_HTTP, (unsigned long)N_HTTP_BLK,
            (unsigned long)MAX_US, (unsigned long)BL_N, (unsigned long)BL_MMAP, (unsigned)esp_get_free_heap_size(),
            DK_AD, HK_AD, (unsigned)POP_ID, (unsigned)PEER_ID, (unsigned long)N_SYNC_TX, (unsigned long)N_SYNC_RX,
            (int)PEER_RSSI, (long)PING_RTT_US, (unsigned long)N_BANS, zone_live(), (unsigned long)N_BULK_TX, (unsigned long)N_BULK_RX,
            (unsigned)RATE_LIMIT, STA_UP, si[0], si[1], si[2], si[3], (unsigned long)N_AP_DNS, (unsigned long)N_WEB);
    } else if (l[0] == 'E') {                                 // E: screen mirror. head lastUs bat dnsStrip httpStrip events (newest first)
        n = snprintf(out, on, "@E %lu %lu %d ", (unsigned long)EV_HEAD, (unsigned long)LAST_US, axp192_battery_pct());
        pop_fold();
        for (int x = 0; x < 135; x++) out[n++] = '0' + STRIP[0][x];
        out[n++] = ' ';
        for (int x = 0; x < 135; x++) out[n++] = '0' + STRIP[1][x];
        out[n++] = ' ';
        for (int k = 0; k < 10 && (uint32_t)k < EV_HEAD && n < on - 40; k++) {
            pop_ev_t *e = &EV[(EV_HEAD - 1 - k) % 10];
            n += snprintf(out + n, on - n, "%s%c%02x%d", k ? "|" : "", e->kind, e->rules, e->temporal ? 1 : 0);
            for (const char *c = e->name; *c && n < on - 3; c++) out[n++] = (*c == ' ' || *c == '|') ? '~' : *c;
        }
        out[n++] = '\n';
    } else if (l[0] == 'R') {                                 // R = local reset, R 1 = reset every PoP
        memset(st, 0, 100000);
        N_DNS = N_DNS_BLK = N_HTTP = N_HTTP_BLK = MAX_US = N_SYNC_TX = N_SYNC_RX = N_BANS = N_BULK_TX = N_BULK_RX = 0;
        UI_DIRTY = 1;
        if (l[1] == ' ' && l[2] == '1') pop_send_frame(POP_MSG_RESET, 0, 0, 0);
        n = snprintf(out, on, "@R\n");
    } else if (l[0] == 'P') {                                 // ESP-NOW ping
        uint16_t s = ++PING_SEQ;
        PING_RTT_US = -1;
        PING_T0 = esp_timer_get_time();
        pop_send_frame(POP_MSG_PING, 0, s, 0);
        for (int i = 0; i < 20 && PING_GOT_SEQ != s; i++) vTaskDelay(1);
        n = snprintf(out, on, "@P %ld %04X %d\n", (long)PING_RTT_US, (unsigned)PEER_ID, (int)PEER_RSSI);
    } else if (l[0] == 'U' && l[1] == ' ') {                  // U <kind> <client> <val>: state from another edge, relayed over ESP-NOW
        char *p = l + 2;
        int kind = strtol(p, &p, 10); unsigned long cl = strtoul(p, &p, 10); int v = strtol(p, &p, 16);
        uint16_t cid = (uint16_t)(cl % DNS_CLIENTS);
        st[(kind ? HTTP_BASE : 0) + cid] = (uint8_t)v;
        pop_send_frame(POP_MSG_STATE, kind ? 1 : 0, cid, (uint8_t)v);
        char lbl[23]; snprintf(lbl, sizeof(lbl), "%c#%u=%u <-CLOUD", kind ? 'H' : 'D', (unsigned)cid, (unsigned)v);
        ev_push('S', 0, 0, lbl);
        n = snprintf(out, on, "@U %d %u %02x\n", kind, (unsigned)cid, v);
    } else if (l[0] == 'B' && l[1] == ' ') {                  // B <kind> <client>: ban from another edge, relayed over ESP-NOW
        char *p = l + 2;
        int kind = strtol(p, &p, 10); unsigned long cl = strtoul(p, &p, 10);
        uint16_t cid = (uint16_t)(cl % DNS_CLIENTS);
        st[RATE_BASE + (kind ? HTTP_BASE : 0) + cid] = (now_sec4() << 4) | 0xF;
        pop_send_frame(POP_MSG_BAN, kind ? 1 : 0, cid, 0);
        char lbl[23]; snprintf(lbl, sizeof(lbl), "BAN %c#%u <-CLOUD", kind ? 'H' : 'D', (unsigned)cid);
        ev_push('B', RULE_RATE, 1, lbl);
        n = snprintf(out, on, "@B %d %u\n", kind, (unsigned)cid);
    } else if (l[0] == 'L' && l[1] == ' ') {                  // L <requests per second>, 1..14
        int v = atoi(l + 2); if (v < 1) v = 1; if (v > 14) v = 14;
        RATE_LIMIT = v;
        n = snprintf(out, on, "@L %d\n", v);
    } else if (l[0] == 'N' && l[1] == ' ') {                  // N <name.pop>: host a site here and announce the route
        char *nm = l + 2;
        for (char *c = nm; *c; c++) if (*c >= 'A' && *c <= 'Z') *c += 32;
        zone_put(nm, AP_IP, POP_ID);
        zone_announce();
        n = snprintf(out, on, "@N %s\n", nm);
    } else if (l[0] == 'W' && l[1] == ' ') {                  // W <name.pop>: withdraw a route this PoP hosts
        char *nm = l + 2;
        for (int i = 0; i < ZONE_N; i++) if (ZONE[i].owner == POP_ID && !strcmp(ZONE[i].name, nm)) { ZONE[i] = ZONE[--ZONE_N]; break; }
        n = snprintf(out, on, "@W %s\n", nm);
    } else if (l[0] == 'T') {                                 // route table
        int64_t now = esp_timer_get_time();
        n = snprintf(out, on, "@T %d", ZONE_N);
        for (int i = 0; i < ZONE_N && n < on - 60; i++) {
            uint8_t *ip = (uint8_t *)&ZONE[i].ip;
            n += snprintf(out + n, on - n, " %s=%u.%u.%u.%u/%04X/%lld", ZONE[i].name, ip[0], ip[1], ip[2], ip[3], (unsigned)ZONE[i].owner,
                ZONE[i].owner == POP_ID ? 0LL : (long long)((now - ZONE[i].seen) / 1000));
        }
        n += snprintf(out + n, on - n, "\n");
    } else if (l[0] == 'J' && l[1] == ' ') {                  // J <ssid>: join a peer PoP's network as a client
        wifi_config_t sc = { 0 };
        strncpy((char *)sc.sta.ssid, l + 2, sizeof(sc.sta.ssid) - 1);
        sc.sta.channel = 1;
        esp_wifi_disconnect();
        STA_UP = 0;
        esp_wifi_set_config(WIFI_IF_STA, &sc);
        int64_t t0 = esp_timer_get_time();
        esp_wifi_connect();
        for (int i = 0; i < 1000 && !STA_UP; i++) vTaskDelay(1);
        esp_netif_ip_info_t ii = { 0 };
        esp_netif_get_ip_info(STA_IF, &ii);
        uint8_t *a = (uint8_t *)&ii.ip.addr, *g = (uint8_t *)&ii.gw.addr;
        n = snprintf(out, on, "@J %d %lld %u.%u.%u.%u %u.%u.%u.%u\n", STA_UP, (long long)((esp_timer_get_time() - t0) / 1000), a[0], a[1], a[2], a[3], g[0], g[1], g[2], g[3]);
    } else if (l[0] == 'G' && l[1] == ' ') {                  // G <host> [path]: fetch over the joined network
        char *host = strtok(l + 2, " "), *path = strtok(NULL, " \r\n");
        if (!host) return;
        n = pop_fetch(host, path ? path : "/", out, on);
    }
    if (n > 0) reply(out, n);
}

static char LINEBUF[1400];
static void pop_serial_task(void *arg) {
    uint8_t chunk[128];
    int ll = 0;
    while (1) {
        int r = uart_read_bytes(UART_NUM_0, chunk, 1, portMAX_DELAY);
        size_t avail = 0;
        uart_get_buffered_data_len(UART_NUM_0, &avail);
        if (r == 1 && avail) r += uart_read_bytes(UART_NUM_0, chunk + 1, avail > sizeof(chunk) - 1 ? sizeof(chunk) - 1 : avail, 0);
        for (int i = 0; i < r; i++) {
            char c = chunk[i];
            if (c == '\n' || c == '\r') { if (ll) { LINEBUF[ll] = 0; handle_line(LINEBUF); ll = 0; } }
            else if (ll < (int)sizeof(LINEBUF) - 1) LINEBUF[ll++] = c;
            else ll = 0;
        }
    }
}

// ---------------- screen ----------------
static void pop_strip(int y, int base) {
    for (int x = 0; x < 135; x++) {
        int a = STRIP[base ? 1 : 0][x];
        uint16_t c = a ? FRESH_COLOR[9 - a] : 0x2104;
        ROWBUF[2 * x] = c >> 8; ROWBUF[2 * x + 1] = c & 0xff;
    }
    for (int r = 1; r < 4; r++) memcpy(ROWBUF + r * 270, ROWBUF, 270);
    lcd_set_window(0, y, 134, y + 3);
    lcd_data(ROWBUF, 270 * 4);
}

static void pop_ui_task(void *arg) {
    FRESH_COLOR[0] = 0x0841;
    for (int f = 1; f < 9; f++) FRESH_COLOR[f] = rgb565(60 + f * 24, 25 + f * 13, 0);
    lcd_fill_rect(0, 0, LCD_W, LCD_H, 0x0000);
    lcd_fill_rect(0, 0, LCD_W, 22, 0x0320);
    char line[32];
    snprintf(line, sizeof(line), "CF POP %04X", (unsigned)POP_ID);
    lcd_text_fast(4, 7, line, 0x07E0, 0x0320);
    lcd_fill_rect(0, 44, LCD_W, 42, 0x10A2);
    lcd_text_fast(2, 193, "DNS", 0x8410, 0x0000);
    lcd_text_fast(2, 205, "AGT", 0x8410, 0x0000);
    lcd_fill_rect(0, 216, LCD_W, 24, 0x10A2);
    int pa = 1, pb = 1, ticks = 0;
    uint32_t shown_head = 0xffffffff;
    while (1) {
        int a = gpio_get_level(PIN_BTNA), b = gpio_get_level(PIN_BTNB);
        if (pa == 1 && a == 0) { DK_AD ^= (DK_RULE_NO_INTERNAL_THEN_TUNNEL | DK_RULE_NO_TUNNEL_THEN_TXT); pop_send_frame(POP_MSG_ADAPTER, DK_AD, 0, HK_AD); UI_DIRTY = 1; }
        if (pb == 1 && b == 0) { HK_AD ^= HK_RULE_NO_SECRET_EGRESS; pop_send_frame(POP_MSG_ADAPTER, DK_AD, 0, HK_AD); UI_DIRTY = 1; }
        pa = a; pb = b;
        if (++ticks >= 10) { ticks = 0; UI_DIRTY = 1; }
        if (UI_DIRTY) {
            UI_DIRTY = 0;
            snprintf(line, sizeof(line), "%3d%%", axp192_battery_pct());
            lcd_text_fast(104, 7, line, 0xFFFF, 0x0320);
            if (PEER_ID) snprintf(line, sizeof(line), "%luK BL PEER %04X %d ", (unsigned long)(BL_N / 1000), (unsigned)PEER_ID, (int)PEER_RSSI);
            else snprintf(line, sizeof(line), "%luK BL PEER WAIT     ", (unsigned long)(BL_N / 1000));
            lcd_text_fast(4, 25, line, PEER_ID ? 0x07E0 : 0xFFFF, 0x0000);
            snprintf(line, sizeof(line), "ADAPTER DNS %X AGT %X ", DK_AD, HK_AD);
            lcd_text_fast(4, 35, line, (DK_AD == DK_ALL && HK_AD == HK_ALL) ? 0x07FF : 0xFD20, 0x0000);
            snprintf(line, sizeof(line), "DNS  %-6lu BLK %-5lu", (unsigned long)N_DNS, (unsigned long)N_DNS_BLK);
            lcd_text_fast(4, 47, line, 0xFFFF, 0x10A2);
            snprintf(line, sizeof(line), "AGT  %-6lu BLK %-5lu", (unsigned long)N_HTTP, (unsigned long)N_HTTP_BLK);
            lcd_text_fast(4, 58, line, 0xFFFF, 0x10A2);
            snprintf(line, sizeof(line), "%4luUS SYNC %-3lu/%-3lu ", (unsigned long)LAST_US, (unsigned long)N_SYNC_TX, (unsigned long)N_SYNC_RX);
            lcd_text_fast(4, 69, line, 0x07FF, 0x10A2);
            if (shown_head != EV_HEAD) {
                shown_head = EV_HEAD;
                for (int k = 0; k < 10; k++) {
                    int y = 90 + k * 10;
                    if ((uint32_t)k >= EV_HEAD) { lcd_fill_rect(0, y, LCD_W, 8, 0x0000); continue; }
                    pop_ev_t *e = &EV[(EV_HEAD - 1 - k) % 10];
                    uint16_t fg = strchr("SARW", e->kind) ? 0x07FF : e->kind == 'B' ? 0xF81F : (!e->rules ? 0x07E0 : e->temporal ? 0xFD20 : 0xF800);
                    snprintf(line, sizeof(line), "%c%c %-19.19s", e->kind, e->rules ? 'x' : ' ', e->name);
                    lcd_text_fast(2, y, line, fg, 0x0000);
                }
            }
            pop_fold();
            pop_strip(193, 0);
            pop_strip(205, HTTP_BASE);
            snprintf(line, sizeof(line), "%s R%d B%-3lu %s ", AP_SSID, zone_live(), (unsigned long)N_BANS, STA_UP ? "J" : "-");
            lcd_text_fast(4, 219, line, 0xFD20, 0x10A2);
            snprintf(line, sizeof(line), "WEB %-4lu APDNS %-6lu", (unsigned long)N_WEB, (unsigned long)N_AP_DNS);
            lcd_text_fast(4, 230, line, 0x8410, 0x10A2);
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

static void pop_start(void) {
    memset(FLEET_BUF, 0, sizeof(FLEET_BUF));
    bl_init();
    pop_radio_init();
    pop_web_start();
    ESP_LOGI(TAG, "POP READY | id=%04X espnow=%d ap=%s | index=%d buckets in %lld us | blocklist=%lu domains (%lu B, mmap=%d) | clients=%d+%d x 1 B + rate %d B | free=%u B",
        (unsigned)POP_ID, ESPNOW_OK, AP_SSID, 1 << BL_IDX_BITS, (long long)BL_IDX_US,
        (unsigned long)BL_N, (unsigned long)(BL_N * 5), BL_MMAP, DNS_CLIENTS, HTTP_AGENTS, STATE_N, (unsigned)esp_get_free_heap_size());
    esp_log_level_set("*", ESP_LOG_ERROR);
    uart_driver_install(UART_NUM_0, 2048, 0, 0, NULL, 0);
    pop_send_frame(POP_MSG_HELLO, 0, 0, 0);
    xTaskCreate(pop_serial_task, "pop_io", 6144, NULL, 6, NULL);
    xTaskCreate(pop_ui_task, "pop_ui", 3584, NULL, 4, NULL);
    xTaskCreate(pop_sync_task, "pop_sync", 3072, NULL, 5, NULL);
    xTaskCreate(pop_dns_task, "pop_dns", 4096, NULL, 5, NULL);
}
