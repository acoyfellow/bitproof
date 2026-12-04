// Compact bitproof step for firmware. One table load, 1 byte of state per session.
#if BP_K != 2
#error "bp_step.h is written for 2 first-capabilities (2 x 4-bit ages = 1 byte)"
#endif
static inline int bp_step(uint8_t *st, uint8_t mask) {
    uint8_t e = BP_TABLE[mask];
    if (e & 0x80) return 1;                       // deny rule
    uint8_t s = *st, uses = (e >> 3) & 7;
    uint8_t a0 = s & 0x0f, a1 = s >> 4;
    uint8_t seen = uses | (a0 ? 1 : 0) | (a1 ? 2 : 0);
    if (e & 7 & seen) return 1;                   // denyAfter rule
    a0 = (uses & 1) ? 1 : (a0 == 0 || a0 >= 8) ? 0 : a0 + 1;
    a1 = (uses & 2) ? 1 : (a1 == 0 || a1 >= 8) ? 0 : a1 + 1;
    *st = (uint8_t)(a0 | (a1 << 4));
    return 0;
}
