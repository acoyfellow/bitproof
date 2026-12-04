// PoP build entry point. Drop-in for the end of nano-worker-esp32/main/main.c (after its helpers):
//   #include "bk_fleet.inc"
//   #include "pop.inc"
// The wasm3 guard, SAT verifier and boot benches from receipts 005-023 stay in main.c but are not run:
// skipping them frees ~87 KB of heap (496 B -> 88 KB free with Wi-Fi AP+STA, DNS server and web origin up).
void app_main(void) {
    nvs_flash_init();
    m5stickc_lcd_init();
    (void)init_sat_verifier; (void)bench_10k_actors; (void)bench_100k_compact; (void)bench_023_kernel;
    (void)load_handler; (void)run_prove_and_exec; (void)draw_ui; (void)btn_task; (void)fleet_task; (void)start_ap;
    pop_start();
}
