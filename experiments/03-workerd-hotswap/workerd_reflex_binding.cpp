#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <vector>

static uint8_t WBUF[8256];
static inline uint32_t fnv1a(const char* s, size_t n) {
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 16777619u; }
  return h;
}
static int classify(const char* text, size_t len) {
  uint8_t x[512] = {0};
  size_t start = 0;
  for (size_t i = 0; i <= len; i++) {
    char c = (i < len) ? text[i] : ' ';
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) continue;
    if (i > start) x[fnv1a(text + start, i - start) & 511] = 1;
    start = i + 1;
  }
  const uint8_t* w1 = WBUF + 16;
  const uint8_t* w2 = w1 + 8192;
  int32_t h[64];
  for (int j = 0; j < 64; j++) {
    int32_t acc = 0;
    const uint8_t* row = w1 + j * 128;
    for (int i = 0; i < 512; i++) {
      if (!x[i]) continue;
      uint8_t code = (row[i >> 2] >> ((i & 3) * 2)) & 3;
      if (code == 1) acc += 1;
      else if (code == 2) acc -= 1;
    }
    h[j] = acc > 0 ? acc : 0;
  }
  int best = 0, bestAcc = -1000000;
  for (int c = 0; c < 4; c++) {
    int32_t acc = 0;
    const uint8_t* row = w2 + c * 16;
    for (int j = 0; j < 64; j++) {
      if (!h[j]) continue;
      uint8_t code = (row[j >> 2] >> ((j & 3) * 2)) & 3;
      if (code == 1) acc += h[j];
      else if (code == 2) acc -= h[j];
    }
    if (acc > bestAcc) { bestAcc = acc; best = c; }
  }
  return best;
}

int main() {
  std::ifstream f("router.tbin", std::ios::binary);
  f.read((char*)WBUF, 8256);
  const char* sample = "run wrangler deploy to staging and verify health endpoint";
  size_t slen = std::strlen(sample);
  volatile int sink = 0;
  for (int i = 0; i < 1000; i++) sink += classify(sample, slen);
  const int N = 100000;
  auto t0 = std::chrono::high_resolution_clock::now();
  for (int i = 0; i < N; i++) sink += classify(sample, slen);
  auto t1 = std::chrono::high_resolution_clock::now();
  double us = std::chrono::duration<double, std::micro>(t1 - t0).count() / N;
  std::printf("{\"cpp_binding_us\": %.3f, \"calls\": %d, \"bytes\": 8256, \"linear_muls\": 0}\n", us, N);
  return 0;
}
