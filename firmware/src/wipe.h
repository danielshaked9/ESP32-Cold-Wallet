// Erasing secrets from RAM. The volatile writes cannot be optimised away.
#pragma once
#include <Arduino.h>
#include <new>

static inline void secureWipe(void *p, size_t n) {
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n--) *v++ = 0;
}

// Wipes a buffer when the enclosing block is left, by return or by throw
struct Scrub {
  void *p;
  size_t n;
  ~Scrub() { secureWipe(p, n); }
};
#define WIPE_ON_EXIT(x) Scrub x##_scrub{x, sizeof x}

// For vectors: every buffer is wiped before it is freed, including when it grows
template <class T>
struct WipeAlloc {
  typedef T value_type;
  WipeAlloc() {}
  template <class U> WipeAlloc(const WipeAlloc<U> &) {}
  T *allocate(size_t n) { return static_cast<T *>(::operator new(n * sizeof(T))); }
  void deallocate(T *p, size_t n) {
    secureWipe(p, n * sizeof(T));
    ::operator delete(p);
  }
};
template <class T, class U> bool operator==(const WipeAlloc<T> &, const WipeAlloc<U> &) { return true; }
template <class T, class U> bool operator!=(const WipeAlloc<T> &, const WipeAlloc<U> &) { return false; }

// Clears the stack below the caller, where library code may have left copies of a key
static __attribute__((noinline)) void scrubStack() {
  uint8_t area[8192];
  secureWipe(area, sizeof area);
}
