#import <Foundation/Foundation.h>
#import "krw/krw.h"

NS_ASSUME_NONNULL_BEGIN

/// Read-only task sampler for iPhone14,2 / iOS 27.2 (24B119).
/// Never issues a write: every access goes through krw_kreadbuf().
///
/// Progress is appended to Documents/KProbe/taskwalk_progress.log and fsync'd
/// BEFORE each field read, so the last line on disk names the exact read that
/// was in flight when the kernel died.
///
/// Tunables live in Documents/KProbe/taskwalk.cfg (key=value, one per line):
///   batch_reads=8   reads per throttle window
///   sleep_ms=50     yield between windows
///   max_tasks=64    walk cap
///   scan_lo=0x0     task struct scan start (linkage discovery)
///   scan_hi=0x200   task struct scan end
///   map_off=0x28    task->map offset (KProbe main.m calibrated value)
///   do_walk=1       0 = phases 0..2 only
///
/// Phase 0.5 runs two read-only dynamic-infrastructure checks before phase 1:
///   [TWLANDMARK] 0xfffffff00ad20000 + slide must start with
///                "Reading startup extensions."; if not, kread on __DATA is
///                unreliable and tw_run aborts with rc=5 before phase 1.
///   [TWWINDOW]   reads -0x8000/+0x4000/+0x8000 around 0xfffffff03fac42d8
///                looking for a small hi16 (0x000c..0x0038) descriptor shift;
///                hits are fed to phase 1 as candidate descriptor addresses,
///                so a constant offset in TW_PID_HASH_DESC_BASE is corrected
///                automatically. All 0xff37... means kread is unreliable.
/// Returns 0 when the requested phases completed without aborting.
FOUNDATION_EXPORT int tw_run(uint64_t kernelSlide, krw_log_block_t log);

NS_ASSUME_NONNULL_END
