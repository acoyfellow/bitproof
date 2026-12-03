#pragma once
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "driver/i2c.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

// M5StickC Plus (ESP32-PICO-D4, ST7789V2 135x240)
#define PIN_LED   10
#define PIN_BTNA  37
#define PIN_BTNB  39
#define PIN_MOSI  15
#define PIN_SCLK  13
#define PIN_CS    5
#define PIN_DC    23
#define PIN_RST   18
#define PIN_SDA   21
#define PIN_SCL   22

#define LCD_W 135
#define LCD_H 240

static spi_device_handle_t lcd_spi = NULL;

static void axp192_write(uint8_t reg, uint8_t val) {
    i2c_cmd_handle_t cmd = i2c_cmd_link_create();
    i2c_master_start(cmd);
    i2c_master_write_byte(cmd, (0x34 << 1) | I2C_MASTER_WRITE, true);
    i2c_master_write_byte(cmd, reg, true);
    i2c_master_write_byte(cmd, val, true);
    i2c_master_stop(cmd);
    i2c_master_cmd_begin(I2C_NUM_0, cmd, pdMS_TO_TICKS(100));
    i2c_cmd_link_delete(cmd);
}

static uint8_t axp192_read(uint8_t reg) {
    uint8_t val = 0;
    i2c_cmd_handle_t cmd = i2c_cmd_link_create();
    i2c_master_start(cmd);
    i2c_master_write_byte(cmd, (0x34 << 1) | I2C_MASTER_WRITE, true);
    i2c_master_write_byte(cmd, reg, true);
    i2c_master_start(cmd);
    i2c_master_write_byte(cmd, (0x34 << 1) | I2C_MASTER_READ, true);
    i2c_master_read_byte(cmd, &val, I2C_MASTER_NACK);
    i2c_master_stop(cmd);
    i2c_master_cmd_begin(I2C_NUM_0, cmd, pdMS_TO_TICKS(100));
    i2c_cmd_link_delete(cmd);
    return val;
}

// Read live LiPo battery % from AXP192 (registers 0x78/0x79: 1.1mV/LSB)
static int axp192_battery_pct(void) {
    uint16_t hi = axp192_read(0x78);
    uint16_t lo = axp192_read(0x79);
    uint16_t raw = (hi << 4) | (lo & 0x0F);
    float v = raw * 1.1f / 1000.0f;
    if (v <= 3.2f) return 0;
    if (v >= 4.15f) return 100;
    return (int)((v - 3.2f) / (4.15f - 3.2f) * 100.0f);
}

static void lcd_cmd(uint8_t c) {
    gpio_set_level(PIN_DC, 0);
    spi_transaction_t t = { .length = 8, .tx_buffer = &c };
    spi_device_polling_transmit(lcd_spi, &t);
}

static void lcd_data(const uint8_t *d, int len) {
    if (len <= 0) return;
    gpio_set_level(PIN_DC, 1);
    spi_transaction_t t = { .length = len * 8, .tx_buffer = d };
    spi_device_polling_transmit(lcd_spi, &t);
}

static void lcd_data1(uint8_t d) { lcd_data(&d, 1); }

static void lcd_set_window(uint16_t x0, uint16_t y0, uint16_t x1, uint16_t y1) {
    uint16_t xa = x0 + 52, xb = x1 + 52;
    uint16_t ya = y0 + 40, yb = y1 + 40;
    uint8_t col[4] = { xa >> 8, xa & 0xFF, xb >> 8, xb & 0xFF };
    uint8_t row[4] = { ya >> 8, ya & 0xFF, yb >> 8, yb & 0xFF };
    lcd_cmd(0x2A); lcd_data(col, 4);
    lcd_cmd(0x2B); lcd_data(row, 4);
    lcd_cmd(0x2C);
}

static void lcd_fill_rect(uint16_t x, uint16_t y, uint16_t w, uint16_t h, uint16_t color) {
    if (x >= LCD_W || y >= LCD_H) return;
    if (x + w > LCD_W) w = LCD_W - x;
    if (y + h > LCD_H) h = LCD_H - y;
    lcd_set_window(x, y, x + w - 1, y + h - 1);
    uint8_t hi = color >> 8, lo = color & 0xFF;
    uint8_t buf[512];
    int total = w * h;
    for (int i = 0; i < 256; i++) { buf[2*i] = hi; buf[2*i+1] = lo; }
    while (total > 0) {
        int n = total > 256 ? 256 : total;
        lcd_data(buf, n * 2);
        total -= n;
    }
}

static void glyph_5x7(char c, uint8_t out[5]) {
    memset(out, 0, 5);
    if (c >= 'a' && c <= 'z') c -= 32;
    switch (c) {
        case 'A': { uint8_t g[5]={0x7E,0x11,0x11,0x11,0x7E}; memcpy(out,g,5); break; }
        case 'B': { uint8_t g[5]={0x7F,0x49,0x49,0x49,0x36}; memcpy(out,g,5); break; }
        case 'C': { uint8_t g[5]={0x3E,0x41,0x41,0x41,0x22}; memcpy(out,g,5); break; }
        case 'D': { uint8_t g[5]={0x7F,0x41,0x41,0x22,0x1C}; memcpy(out,g,5); break; }
        case 'E': { uint8_t g[5]={0x7F,0x49,0x49,0x49,0x41}; memcpy(out,g,5); break; }
        case 'F': { uint8_t g[5]={0x7F,0x09,0x09,0x09,0x01}; memcpy(out,g,5); break; }
        case 'G': { uint8_t g[5]={0x3E,0x41,0x49,0x49,0x7A}; memcpy(out,g,5); break; }
        case 'H': { uint8_t g[5]={0x7F,0x08,0x08,0x08,0x7F}; memcpy(out,g,5); break; }
        case 'I': { uint8_t g[5]={0x00,0x41,0x7F,0x41,0x00}; memcpy(out,g,5); break; }
        case 'K': { uint8_t g[5]={0x7F,0x08,0x14,0x22,0x41}; memcpy(out,g,5); break; }
        case 'L': { uint8_t g[5]={0x7F,0x40,0x40,0x40,0x40}; memcpy(out,g,5); break; }
        case 'M': { uint8_t g[5]={0x7F,0x02,0x0C,0x02,0x7F}; memcpy(out,g,5); break; }
        case 'N': { uint8_t g[5]={0x7F,0x04,0x08,0x10,0x7F}; memcpy(out,g,5); break; }
        case 'O': { uint8_t g[5]={0x3E,0x41,0x41,0x41,0x3E}; memcpy(out,g,5); break; }
        case 'P': { uint8_t g[5]={0x7F,0x09,0x09,0x09,0x06}; memcpy(out,g,5); break; }
        case 'Q': { uint8_t g[5]={0x3E,0x41,0x51,0x21,0x5E}; memcpy(out,g,5); break; }
        case 'R': { uint8_t g[5]={0x7F,0x09,0x19,0x29,0x46}; memcpy(out,g,5); break; }
        case 'S': { uint8_t g[5]={0x46,0x49,0x49,0x49,0x31}; memcpy(out,g,5); break; }
        case 'T': { uint8_t g[5]={0x01,0x01,0x7F,0x01,0x01}; memcpy(out,g,5); break; }
        case 'U': { uint8_t g[5]={0x3F,0x40,0x40,0x40,0x3F}; memcpy(out,g,5); break; }
        case 'V': { uint8_t g[5]={0x1F,0x20,0x40,0x20,0x1F}; memcpy(out,g,5); break; }
        case 'W': { uint8_t g[5]={0x3F,0x40,0x38,0x40,0x3F}; memcpy(out,g,5); break; }
        case 'X': { uint8_t g[5]={0x63,0x14,0x08,0x14,0x63}; memcpy(out,g,5); break; }
        case 'Y': { uint8_t g[5]={0x07,0x08,0x70,0x08,0x07}; memcpy(out,g,5); break; }
        case 'Z': { uint8_t g[5]={0x61,0x51,0x49,0x45,0x43}; memcpy(out,g,5); break; }
        case '0': { uint8_t g[5]={0x3E,0x51,0x49,0x45,0x3E}; memcpy(out,g,5); break; }
        case '1': { uint8_t g[5]={0x00,0x42,0x7F,0x40,0x00}; memcpy(out,g,5); break; }
        case '2': { uint8_t g[5]={0x42,0x61,0x51,0x49,0x46}; memcpy(out,g,5); break; }
        case '3': { uint8_t g[5]={0x21,0x41,0x45,0x4B,0x31}; memcpy(out,g,5); break; }
        case '4': { uint8_t g[5]={0x18,0x14,0x12,0x7F,0x10}; memcpy(out,g,5); break; }
        case '5': { uint8_t g[5]={0x27,0x45,0x45,0x45,0x39}; memcpy(out,g,5); break; }
        case '6': { uint8_t g[5]={0x3C,0x4A,0x49,0x49,0x30}; memcpy(out,g,5); break; }
        case '7': { uint8_t g[5]={0x01,0x71,0x09,0x05,0x03}; memcpy(out,g,5); break; }
        case '8': { uint8_t g[5]={0x36,0x49,0x49,0x49,0x36}; memcpy(out,g,5); break; }
        case '9': { uint8_t g[5]={0x06,0x49,0x49,0x29,0x1E}; memcpy(out,g,5); break; }
        case '.': { uint8_t g[5]={0x00,0x60,0x60,0x00,0x00}; memcpy(out,g,5); break; }
        case ':': { uint8_t g[5]={0x00,0x36,0x36,0x00,0x00}; memcpy(out,g,5); break; }
        case '-': { uint8_t g[5]={0x08,0x08,0x08,0x08,0x08}; memcpy(out,g,5); break; }
        case '/': { uint8_t g[5]={0x20,0x10,0x08,0x04,0x02}; memcpy(out,g,5); break; }
        case '%': { uint8_t g[5]={0x23,0x13,0x08,0x64,0x62}; memcpy(out,g,5); break; }
        default: break;
    }
}

static void lcd_text(uint16_t x, uint16_t y, const char *s, uint16_t fg, uint16_t bg, uint8_t scale) {
    while (*s && x + 6 * scale <= LCD_W) {
        uint8_t g[5];
        glyph_5x7(*s++, g);
        for (int col = 0; col < 5; col++) {
            for (int row = 0; row < 7; row++) {
                uint16_t c = (g[col] & (1 << row)) ? fg : bg;
                lcd_fill_rect(x + col * scale, y + row * scale, scale, scale, c);
            }
        }
        x += 6 * scale;
    }
}

static void m5stickc_lcd_init(void) {
    gpio_set_direction(PIN_LED, GPIO_MODE_OUTPUT);
    gpio_set_level(PIN_LED, 0);
    gpio_set_direction(PIN_BTNA, GPIO_MODE_INPUT);
    gpio_set_direction(PIN_BTNB, GPIO_MODE_INPUT);

    i2c_config_t icfg = {
        .mode = I2C_MODE_MASTER, .sda_io_num = PIN_SDA, .scl_io_num = PIN_SCL,
        .sda_pullup_en = GPIO_PULLUP_ENABLE, .scl_pullup_en = GPIO_PULLUP_ENABLE,
        .master.clk_speed = 400000,
    };
    i2c_param_config(I2C_NUM_0, &icfg);
    i2c_driver_install(I2C_NUM_0, I2C_MODE_MASTER, 0, 0, 0);
    axp192_write(0x28, 0xCC);
    axp192_write(0x12, 0x4D);
    axp192_write(0x82, 0xFF); // Enable ADC for battery voltage reading
    vTaskDelay(pdMS_TO_TICKS(50));

    gpio_set_direction(PIN_DC, GPIO_MODE_OUTPUT);
    gpio_set_direction(PIN_RST, GPIO_MODE_OUTPUT);
    spi_bus_config_t bus = {
        .mosi_io_num = PIN_MOSI, .miso_io_num = -1, .sclk_io_num = PIN_SCLK,
        .quadwp_io_num = -1, .quadhd_io_num = -1, .max_transfer_sz = 4096,
    };
    spi_bus_initialize(SPI2_HOST, &bus, SPI_DMA_CH_AUTO);
    spi_device_interface_config_t dev = {
        .clock_speed_hz = 20 * 1000 * 1000, .mode = 0, .spics_io_num = PIN_CS, .queue_size = 4,
    };
    spi_bus_add_device(SPI2_HOST, &dev, &lcd_spi);

    gpio_set_level(PIN_RST, 0); vTaskDelay(pdMS_TO_TICKS(20));
    gpio_set_level(PIN_RST, 1); vTaskDelay(pdMS_TO_TICKS(120));

    lcd_cmd(0x01); vTaskDelay(pdMS_TO_TICKS(120));
    lcd_cmd(0x11); vTaskDelay(pdMS_TO_TICKS(120));
    lcd_cmd(0x21);
    lcd_cmd(0x3A); lcd_data1(0x05);
    lcd_cmd(0x36); lcd_data1(0x00);
    lcd_cmd(0x29); vTaskDelay(pdMS_TO_TICKS(20));

    lcd_fill_rect(0, 0, LCD_W, LCD_H, 0x0841);
    gpio_set_level(PIN_LED, 1);
}

static void m5stickc_draw_micromodel(const char *model_name, uint32_t bytes, const char *acc_str,
                                     int64_t avg_us, uint32_t gen, uint32_t runs, int bat_pct) {
    const uint16_t BG    = 0x0841;
    const uint16_t CARD  = 0x10A2;
    const uint16_t GREEN = 0x07E0;
    const uint16_t CYAN  = 0x07FF;
    const uint16_t WHITE = 0xFFFF;
    const uint16_t AMBER = 0xFD20;
    const uint16_t MUTED = 0x8410;

    lcd_fill_rect(0, 0, LCD_W, LCD_H, BG);

    // Top bar: title + live battery %
    lcd_fill_rect(0, 0, LCD_W, 24, 0x0320);
    lcd_text(6, 8, "MICRO-MODELS", GREEN, 0x0320, 1);
    char bat[12];
    snprintf(bat, sizeof(bat), "%d%%", bat_pct);
    lcd_text(104, 8, bat, WHITE, 0x0320, 1);

    // Active brain card
    lcd_fill_rect(6, 32, LCD_W - 12, 54, CARD);
    lcd_text(12, 38, "ACTIVE BRAIN", MUTED, CARD, 1);
    lcd_text(12, 50, model_name, CYAN, CARD, 2);
    char spec[24];
    snprintf(spec, sizeof(spec), "%uB 0XMUL %s", (unsigned)bytes, acc_str);
    lcd_text(12, 72, spec, WHITE, CARD, 1);

    // Live on-chip benchmark card
    lcd_fill_rect(6, 94, LCD_W - 12, 54, CARD);
    lcd_text(12, 100, "ESP32 BENCH", MUTED, CARD, 1);
    char us_str[24];
    snprintf(us_str, sizeof(us_str), "%lld US", (long long)avg_us);
    lcd_text(12, 114, us_str, AMBER, CARD, 2);
    char gen_str[24];
    snprintf(gen_str, sizeof(gen_str), "GEN:%u RUNS:%u", (unsigned)gen, (unsigned)runs);
    lcd_text(12, 134, gen_str, GREEN, CARD, 1);

    // Wi-Fi + OTA card
    lcd_fill_rect(6, 156, LCD_W - 12, 42, CARD);
    lcd_text(12, 162, "AP:TERNARY-ESP32", CYAN, CARD, 1);
    lcd_text(12, 174, "192.168.4.1/ROUTE", WHITE, CARD, 1);
    lcd_text(12, 186, "POST /WEIGHTS OTA", GREEN, CARD, 1);

    // Button legend at bottom
    lcd_text(6, 208, "A:BENCH 50X", AMBER, BG, 1);
    lcd_text(6, 222, "B:NEXT BRAIN", CYAN, BG, 1);
}
