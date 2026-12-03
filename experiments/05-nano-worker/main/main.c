#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_http_server.h"
#include "nvs_flash.h"
#include "wasm3.h"
#include "lcd_m5stickc.h"

static const char *TAG = "nano-worker";

// Real valid WebAssembly module #1: (func (export "handle") (param i32) (result i32) (i32.add (local.get 0) (i32.const 42)))
static const uint8_t WASM_ADD42[] = {
    0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00,
    0x01,0x06,0x01,0x60,0x01,0x7f,0x01,0x7f,
    0x03,0x02,0x01,0x00,
    0x07,0x0a,0x01,0x06,0x68,0x61,0x6e,0x64,0x6c,0x65,0x00,0x00,
    0x0a,0x09,0x01,0x07,0x00,0x20,0x00,0x41,0x2a,0x6a,0x0b
};

// Real valid WebAssembly module #2: Boolean-circuit guard in WASM!
// (func (export "handle") (param i32) (result i32)
//   ;; bit0=secret, bit1=egress, bit2=rm, bit3=sudo -> BLOCK(1) if (b0&b1) | b2 | b3
//   (i32.ne (i32.or (i32.eq (i32.and (local.get 0) (i32.const 3)) (i32.const 3))
//                   (i32.ne (i32.and (local.get 0) (i32.const 12)) (i32.const 0)))
//           (i32.const 0)))
static const uint8_t WASM_GUARD[] = {
    0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,0x01,0x06,0x01,0x60,0x01,0x7f,0x01,0x7f,
    0x03,0x02,0x01,0x00,0x07,0x0a,0x01,0x06,0x68,0x61,0x6e,0x64,0x6c,0x65,0x00,0x00,
    0x0a,0x15,0x01,0x13,0x00,0x20,0x00,0x41,0x03,0x71,0x41,0x03,0x46,0x20,0x00,0x41,
    0x0c,0x71,0x41,0x00,0x47,0x72,0x0b
};

static uint8_t ACTIVE_WASM[4096];
static uint32_t ACTIVE_WASM_LEN = 0;
static const char *HANDLER_NAME = "WASM-GUARD";
static uint32_t HANDLER_GEN = 1;
static uint32_t CALL_COUNT = 0;
static int64_t AVG_US = 0;
static int LAST_OUT = 0;
static int SLOT = 0;

static IM3Environment m3_env = NULL;
static IM3Runtime m3_rt = NULL;
static IM3Function m3_fn = NULL;

static bool load_wasm_handler(const uint8_t *bytes, uint32_t len, const char *name) {
    if (len == 0 || len > sizeof(ACTIVE_WASM)) return false;
    memcpy(ACTIVE_WASM, bytes, len);
    ACTIVE_WASM_LEN = len;
    if (m3_rt) { m3_FreeRuntime(m3_rt); m3_rt = NULL; }
    if (m3_env) { m3_FreeEnvironment(m3_env); m3_env = NULL; }
    m3_env = m3_NewEnvironment();
    m3_rt = m3_NewRuntime(m3_env, 2048, NULL);
    IM3Module mod = NULL;
    M3Result r = m3_ParseModule(m3_env, &mod, ACTIVE_WASM, ACTIVE_WASM_LEN);
    if (r) { ESP_LOGE(TAG, "parse fail: %s", r); return false; }
    r = m3_LoadModule(m3_rt, mod);
    if (r) { ESP_LOGE(TAG, "load fail: %s", r); return false; }
    r = m3_FindFunction(&m3_fn, m3_rt, "handle");
    if (r) { ESP_LOGE(TAG, "find handle fail: %s", r); return false; }
    HANDLER_NAME = name;
    return true;
}

static int run_wasm_once(int32_t arg, int64_t *out_us) {
    int64_t t0 = esp_timer_get_time();
    if (!m3_fn) return -1;
    M3Result r = m3_CallV(m3_fn, arg);
    uint32_t ret = 0;
    if (!r) m3_GetResultsV(m3_fn, &ret);
    if (out_us) *out_us = esp_timer_get_time() - t0;
    return (int)ret;
}

static void bench_wasm_100x(void) {
    gpio_set_level(PIN_LED, 0);
    int64_t t0 = esp_timer_get_time();
    int res = 0;
    for (int i = 0; i < 100; i++) res = run_wasm_once(3, NULL);
    AVG_US = (esp_timer_get_time() - t0) / 100;
    LAST_OUT = res;
    CALL_COUNT += 100;
    gpio_set_level(PIN_LED, 1);
}

static void draw_nano_worker(void) {
    const uint16_t BG = 0x0841, CARD = 0x10A2, CYAN = 0x07FF, AMBER = 0xFD20, GREEN = 0x07E0, WHITE = 0xFFFF, MUTED = 0x8410;
    lcd_fill_rect(0, 0, LCD_W, LCD_H, BG);
    lcd_fill_rect(0, 0, LCD_W, 24, 0x2010);
    lcd_text(6, 8, "NANO-WORKER", CYAN, 0x2010, 1);
    char bat[10]; snprintf(bat, sizeof(bat), "%d%%", axp192_battery_pct());
    lcd_text(104, 8, bat, WHITE, 0x2010, 1);

    lcd_fill_rect(6, 32, LCD_W - 12, 54, CARD);
    lcd_text(12, 38, "WASM3 HANDLER", MUTED, CARD, 1);
    lcd_text(12, 50, HANDLER_NAME, AMBER, CARD, 2);
    char spec[24]; snprintf(spec, sizeof(spec), "%uB GEN:%u OUT:%d", (unsigned)ACTIVE_WASM_LEN, (unsigned)HANDLER_GEN, LAST_OUT);
    lcd_text(12, 72, spec, WHITE, CARD, 1);

    lcd_fill_rect(6, 94, LCD_W - 12, 54, CARD);
    lcd_text(12, 100, "WASM EVAL (100X)", MUTED, CARD, 1);
    char us[20]; snprintf(us, sizeof(us), "%lld US", (long long)AVG_US);
    lcd_text(12, 114, us, GREEN, CARD, 2);
    char heap[24]; snprintf(heap, sizeof(heap), "FREE:%uKB", (unsigned)(esp_get_free_heap_size() / 1024));
    lcd_text(12, 134, heap, CYAN, CARD, 1);

    lcd_fill_rect(6, 156, LCD_W - 12, 42, CARD);
    lcd_text(12, 162, "AP:NANO-WORKER", CYAN, CARD, 1);
    lcd_text(12, 174, "POST /FETCH", WHITE, CARD, 1);
    lcd_text(12, 186, "POST /HANDLER.WASM", GREEN, CARD, 1);

    lcd_text(6, 208, "A:BENCH 100X", AMBER, BG, 1);
    lcd_text(6, 222, "B:SWAP WASM", CYAN, BG, 1);
}

static void btn_task(void *arg) {
    int pa = 1, pb = 1, ticks = 0;
    while (1) {
        int a = gpio_get_level(PIN_BTNA);
        int b = gpio_get_level(PIN_BTNB);
        if (pa == 1 && a == 0) { bench_wasm_100x(); draw_nano_worker(); }
        if (pb == 1 && b == 0) {
            SLOT = (SLOT + 1) & 1;
            HANDLER_GEN++;
            if (SLOT == 0) load_wasm_handler(WASM_GUARD, sizeof(WASM_GUARD), "GUARD");
            else load_wasm_handler(WASM_ADD42, sizeof(WASM_ADD42), "ADD42");
            bench_wasm_100x();
            draw_nano_worker();
        }
        pa = a; pb = b;
        if (++ticks >= 300) { ticks = 0; draw_nano_worker(); }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

static esp_err_t info_handler(httpd_req_t *req) {
    char resp[320];
    snprintf(resp, sizeof(resp),
        "{\"board\":\"M5StickC Plus #2\",\"runtime\":\"nano-worker-wasm3\",\"handler\":\"%s\",\"wasmBytes\":%u,\"gen\":%u,\"avgUs\":%lld,\"calls\":%u,\"freeHeap\":%u,\"batPct\":%d}\n",
        HANDLER_NAME, (unsigned)ACTIVE_WASM_LEN, (unsigned)HANDLER_GEN, (long long)AVG_US,
        (unsigned)CALL_COUNT, (unsigned)esp_get_free_heap_size(), axp192_battery_pct());
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, resp);
}

static esp_err_t fetch_handler(httpd_req_t *req) {
    char buf[64] = {0};
    int n = httpd_req_recv(req, buf, sizeof(buf) - 1);
    int32_t arg = n > 0 ? atoi(buf) : 3;
    int64_t us = 0;
    int out = run_wasm_once(arg, &us);
    CALL_COUNT++; AVG_US = us; LAST_OUT = out;
    draw_nano_worker();
    char resp[192];
    snprintf(resp, sizeof(resp), "{\"handler\":\"%s\",\"input\":%d,\"output\":%d,\"us\":%lld,\"gen\":%u}\n",
        HANDLER_NAME, (int)arg, out, (long long)us, (unsigned)HANDLER_GEN);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, resp);
}

static esp_err_t wasm_ota_handler(httpd_req_t *req) {
    if (req->content_len <= 8 || req->content_len > 4096) {
        httpd_resp_set_status(req, "400 Bad Request");
        return httpd_resp_sendstr(req, "{\"error\":\"wasm must be 9..4096 bytes\"}\n");
    }
    uint8_t tmp[4096];
    size_t got = 0;
    while (got < (size_t)req->content_len) {
        int r = httpd_req_recv(req, (char *)(tmp + got), req->content_len - got);
        if (r <= 0) return ESP_FAIL;
        got += (size_t)r;
    }
    if (!load_wasm_handler(tmp, got, "OTA-WASM")) {
        httpd_resp_set_status(req, "400 Bad Request");
        return httpd_resp_sendstr(req, "{\"error\":\"invalid wasm module or missing handle()\"}\n");
    }
    HANDLER_GEN++;
    bench_wasm_100x();
    draw_nano_worker();
    char resp[192];
    snprintf(resp, sizeof(resp), "{\"ok\":true,\"gen\":%u,\"wasmBytes\":%u,\"avgUs\":%lld}\n",
        (unsigned)HANDLER_GEN, (unsigned)got, (long long)AVG_US);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, resp);
}

static void start_ap(void) {
    esp_netif_init();
    esp_event_loop_create_default();
    esp_netif_create_default_wifi_ap();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_wifi_init(&cfg);
    wifi_config_t ap_cfg = { .ap = { .ssid = "nano-worker", .ssid_len = 11, .max_connection = 4, .authmode = WIFI_AUTH_OPEN } };
    esp_wifi_set_mode(WIFI_MODE_AP);
    esp_wifi_set_config(WIFI_IF_AP, &ap_cfg);
    esp_wifi_start();
}

void app_main(void) {
    nvs_flash_init();
    m5stickc_lcd_init();
    load_wasm_handler(WASM_GUARD, sizeof(WASM_GUARD), "GUARD");
    bench_wasm_100x();
    draw_nano_worker();
    xTaskCreate(btn_task, "btns", 4096, NULL, 5, NULL);
    start_ap();
    httpd_config_t hcfg = HTTPD_DEFAULT_CONFIG();
    httpd_handle_t srv = NULL;
    if (httpd_start(&srv, &hcfg) == ESP_OK) {
        httpd_uri_t u1 = { .uri = "/info", .method = HTTP_GET, .handler = info_handler };
        httpd_uri_t u2 = { .uri = "/fetch", .method = HTTP_POST, .handler = fetch_handler };
        httpd_uri_t u3 = { .uri = "/handler.wasm", .method = HTTP_POST, .handler = wasm_ota_handler };
        httpd_register_uri_handler(srv, &u1);
        httpd_register_uri_handler(srv, &u2);
        httpd_register_uri_handler(srv, &u3);
        ESP_LOGI(TAG, "NANO-WORKER WASM3 LIVE | handler=%s (%u B) | avg=%lld us | free=%u B | bat=%d%%",
            HANDLER_NAME, (unsigned)ACTIVE_WASM_LEN, (long long)AVG_US, (unsigned)esp_get_free_heap_size(), axp192_battery_pct());
    }
}
