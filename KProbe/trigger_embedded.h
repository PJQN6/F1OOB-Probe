// trigger_embedded.h — in-process arm64 iOS 27.2 concurrent leaf-table trigger
//
// Originally shipped as a standalone signed helper (trigger_v2.c).  iOS
// refuses to posix_spawn helper binaries from a sideloaded app bundle
// (EPERM), so the exact same logic is compiled into KProbe and invoked
// directly from the Trigger / Baseline buttons.
//
// Lock domain A: mprotect -> vm_map_protect (exclusive map+0x30) ->
//   pmap_protect_options -> 0xa3979e0 -> ep43/ep44.
// Lock domain B: madvise + MAP_FIXED + per-page write -> vm_object/pmap
//   paths without holding the same vm_map exclusive lock.
// MODE_SERIAL_BASELINE equivalent: both threads run domain A.

#ifndef KP_TRIGGER_EMBEDDED_H
#define KP_TRIGGER_EMBEDDED_H

#include <pthread.h>
#include <sys/mman.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>

#define KP_TRIG_PAGE_SIZE 0x4000U   // A15 / T8110: 16 KiB
#define KP_TRIG_NPAGES    64        // 64 * 16 KiB = 1 MiB (one leaf-table span)

typedef void (*kp_trig_log_fn)(const char *line, void *ctx);

static kp_trig_log_fn kp_trig_log_cb = NULL;
static void *kp_trig_log_ctx = NULL;
static char *kp_trig_region = NULL;
static size_t kp_trig_region_len = 0;
static char *kp_trig_a_region = NULL;
static size_t kp_trig_a_len = 0;
static char *kp_trig_b_region = NULL;
static size_t kp_trig_b_len = 0;
static long kp_trig_iters = 0;
static int kp_trig_baseline = 0;
static atomic_int kp_trig_go = 0;
static atomic_long kp_trig_a_calls = 0, kp_trig_b_calls = 0;
static atomic_long kp_trig_a_err = 0, kp_trig_b_err = 0;

static void kp_trig_emit(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (kp_trig_log_cb) kp_trig_log_cb(buf, kp_trig_log_ctx);
}

static inline void kp_trig_spin_until_go(void) {
    while (!atomic_load_explicit(&kp_trig_go, memory_order_acquire)) {
        __asm__ volatile("yield" ::: "memory");
    }
}

static void *kp_trig_thread_protect(void *arg) {
    int prot = (int)(intptr_t)arg;
    kp_trig_spin_until_go();
    for (long i = 0; i < kp_trig_iters; i++) {
        atomic_fetch_add_explicit(&kp_trig_a_calls, 1, memory_order_relaxed);
        if (mprotect(kp_trig_a_region, kp_trig_a_len, prot) != 0)
            atomic_fetch_add_explicit(&kp_trig_a_err, 1, memory_order_relaxed);
        prot = (prot == PROT_READ) ? (PROT_READ | PROT_WRITE) : PROT_READ;
    }
    return NULL;
}

static void *kp_trig_thread_object(void *arg) {
    (void)arg;
    kp_trig_spin_until_go();
    for (long i = 0; i < kp_trig_iters; i++) {
        atomic_fetch_add_explicit(&kp_trig_b_calls, 1, memory_order_relaxed);
#ifdef MADV_DONTNEED
        if (madvise(kp_trig_b_region, kp_trig_b_len, MADV_DONTNEED) != 0)
            atomic_fetch_add_explicit(&kp_trig_b_err, 1, memory_order_relaxed);
#else
        if (madvise(kp_trig_b_region, kp_trig_b_len, MADV_FREE) != 0)
            atomic_fetch_add_explicit(&kp_trig_b_err, 1, memory_order_relaxed);
#endif
        if (mmap(kp_trig_b_region, kp_trig_b_len, PROT_READ | PROT_WRITE,
                 MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED) {
            atomic_fetch_add_explicit(&kp_trig_b_err, 1, memory_order_relaxed);
            continue;
        }
        for (size_t off = 0; off < kp_trig_b_len; off += KP_TRIG_PAGE_SIZE)
            kp_trig_b_region[off] = (char)(i & 0xff);
    }
    return NULL;
}

static int kp_trigger_run(long iters, int baseline,
                          kp_trig_log_fn logger, void *ctx) {
    kp_trig_log_cb = logger;
    kp_trig_log_ctx = ctx;
    kp_trig_iters = iters > 0 ? iters : 200000;
    kp_trig_baseline = baseline;
    atomic_store(&kp_trig_go, 0);
    atomic_store(&kp_trig_a_calls, 0);
    atomic_store(&kp_trig_b_calls, 0);
    atomic_store(&kp_trig_a_err, 0);
    atomic_store(&kp_trig_b_err, 0);

    kp_trig_region_len = KP_TRIG_PAGE_SIZE * KP_TRIG_NPAGES;
    void *raw = mmap(NULL, kp_trig_region_len + (1U << 20),
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw == MAP_FAILED) {
        kp_trig_emit("mmap failed");
        return 1;
    }
    uintptr_t aligned = ((uintptr_t)raw + (1U << 20) - 1) & ~((uintptr_t)(1U << 20) - 1);
    kp_trig_region = (char *)aligned;
    for (size_t i = 0; i < kp_trig_region_len; i += KP_TRIG_PAGE_SIZE)
        kp_trig_region[i] = 1;

    if (baseline) {
        // Control group: both mprotect threads cover the whole 1 MiB span.
        kp_trig_a_region = kp_trig_region;
        kp_trig_a_len = kp_trig_region_len;
        kp_trig_b_region = NULL;
        kp_trig_b_len = 0;
    } else {
        // Split the same 1 MiB leaf-table span into disjoint halves so A's
        // PROT_READ window cannot make B's user-space store fault with
        // SIGSEGV.  Both sides still drive the same leaf-table pmap/SPTM
        // paths; the race is in kernel retype, not in user protection.
        kp_trig_a_region = kp_trig_region;
        kp_trig_a_len = kp_trig_region_len / 2;
        kp_trig_b_region = kp_trig_region + kp_trig_region_len / 2;
        kp_trig_b_len = kp_trig_region_len / 2;
    }
    kp_trig_emit("region=%p len=0x%zx (1MiB-aligned) iters=%ld mode=%s A=[0x%zx,0x%zx) B=[0x%zx,0x%zx)",
                 (void *)kp_trig_region, kp_trig_region_len, kp_trig_iters,
                 baseline ? "baseline" : "concurrent",
                 (size_t)(kp_trig_a_region - kp_trig_region),
                 (size_t)(kp_trig_a_region - kp_trig_region) + kp_trig_a_len,
                 kp_trig_b_region ? (size_t)(kp_trig_b_region - kp_trig_region) : 0,
                 kp_trig_b_region ? (size_t)(kp_trig_b_region - kp_trig_region) + kp_trig_b_len : 0);

    pthread_t t1, t2;
    int rc1 = pthread_create(&t1, NULL, kp_trig_thread_protect,
                             (void *)(intptr_t)PROT_READ);
    int rc2 = pthread_create(&t2, NULL,
                             baseline ? kp_trig_thread_protect : kp_trig_thread_object,
                             (void *)(intptr_t)(PROT_READ | PROT_WRITE));
    if (rc1 != 0 || rc2 != 0) {
        kp_trig_emit("pthread_create failed rc1=%d rc2=%d", rc1, rc2);
        return 2;
    }
    atomic_store_explicit(&kp_trig_go, 1, memory_order_release);
    pthread_join(t1, NULL);
    pthread_join(t2, NULL);
    munmap(raw, kp_trig_region_len + (1U << 20));
    kp_trig_region = NULL;

    kp_trig_emit("done: A=%ld(err=%ld) B=%ld(err=%ld)",
                 atomic_load(&kp_trig_a_calls), atomic_load(&kp_trig_a_err),
                 atomic_load(&kp_trig_b_calls), atomic_load(&kp_trig_b_err));
    return 0;
}

#endif /* KP_TRIGGER_EMBEDDED_H */
