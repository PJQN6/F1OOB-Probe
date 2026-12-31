#import <UIKit/UIKit.h>
#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <sys/utsname.h>
#import <sys/sysctl.h>
#import "krw/krw.h"
#import "krw/target_profile.h"

static NSMutableString *gLog;
static NSString *gLogPath;

static void L(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    [gLog appendString:s]; [gLog appendString:@"\n"];
    [gLog writeToFile:gLogPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    NSLog(@"[KP] %@", s);
}

static uint64_t kread64(uint64_t addr) {
    uint64_t v = 0;
    int st = krw_kreadbuf(addr, &v, 8);
    if (st != KRWStatusOK) {
        L(@"[KP] kread64(0x%llx) failed st=%d err=%@", addr, st, krw_last_error());
    }
    return v;
}

// ---------------- iPhone14,2 24B119 (kernelcache sha256 eca347bf...5561) ----------------
// task->map = 0x28 (ptrauth-signed pointer; NOT 0x3c8 - 0x3c8 is task_proc_ro:
//   [task+0x3c8] object has backref +0x8 == task, created by proc_ro_ref_task)
// proc->p_proc_ro = 0x18 ; proc_ro->pr_task = 0x08
// vm_map.hdr.links.next = map+0x0 (fallback 0x8) ; hdr.nentries 0x28 ; page_shift 0x2c ; lock 0x30 ; pmap 0x58
// vm_map_entry: links.next 0x08, vme_start 0x10, vme_end 0x18, vme_object 0x28
#define KP_TASK_MAP_OFF       0x28ULL
#define KP_TASK_PROC_RO_OFF   0x3c8ULL
#define KP_PROC_PROC_RO_OFF   0x18ULL
#define KP_PROC_RO_TASK_OFF   0x08ULL
#define KP_SOCKET_PID_HASH_DESCRIPTOR 0xfffffff00adf42d8ULL

#define KP_MAP_HDR_LINKS_OFF  0x00ULL
#define KP_VME_NEXT_OFF       0x08ULL
#define KP_VME_START_OFF      0x10ULL
#define KP_VME_END_OFF        0x18ULL
#define KP_VME_OBJECT_OFF     0x28ULL

static BOOL kp_is_kptr(uint64_t v) { return v >= 0xfffffff000000000ULL; }

static uint32_t kp_pid_hash(uint32_t pid) {
    pid ^= pid >> 16;
    pid *= 0x7feb352dU;
    pid ^= pid >> 15;
    pid *= 0x846ca68bU;
    pid ^= pid >> 16;
    return pid;
}

// TODO(1) filled: socket PID hash -> proc -> proc_ro -> task (same path krw.m uses)
static uint64_t ktask_from_pid(uint64_t slide) {
    uint64_t desc = kread64(KP_SOCKET_PID_HASH_DESCRIPTOR + slide);
    if (!desc) return 0;
    unsigned shift = (unsigned)((desc >> 48) & 0xff);
    if (shift < 32 || shift > 63) { L(@"[KP] pid-hash shift invalid %u", shift); return 0; }
    uint64_t mask = UINT64_MAX >> shift;
    uint64_t hashTable = desc | 0x00ff000000000000ULL;
    uint64_t index = kp_pid_hash((uint32_t)getpid()) & mask;
    if (mask < 7 || mask > UINT32_MAX || (mask & (mask + 1)) != 0 || index + 5 > mask) {
        L(@"[KP] pid hash geometry invalid mask=0x%llx index=0x%llx", mask, index);
        return 0;
    }
    uint64_t link = kread64(hashTable + index * 8);
    uint64_t proc = 0;
    for (unsigned depth = 0; depth < 16 && link; depth++) {
        uint64_t pidWord = 0;
        if (krw_kreadbuf(link - 0x40, &pidWord, 4) != KRWStatusOK) break;
        if ((uint32_t)pidWord == (uint32_t)getpid()) { proc = link - 0xa0; break; }
        uint64_t next = 0;
        if (krw_kreadbuf(link, &next, 8) != KRWStatusOK) break;
        link = next;
    }
    if (!proc) { L(@"[KP] pid %d absent from its hash bucket", getpid()); return 0; }
    uint64_t procRO = kread64(proc + KP_PROC_PROC_RO_OFF);
    uint64_t task = kread64(procRO + KP_PROC_RO_TASK_OFF);
    L(@"[KP] pid=%d proc=0x%llx proc_ro=0x%llx task=0x%llx", getpid(), proc, procRO, task);
    return task;
}

static void kprobe_run(void) {
    L(@"=== KProbe start ===");
    struct utsname un;
    uname(&un);
    char build[64] = {0};
    size_t len = sizeof(build);
    if (sysctlbyname("kern.osversion", build, &len, NULL, 0) != 0) build[0] = 0;
    const KRWTargetProfile *p = KRWTargetProfileFind(@(un.machine), @(build));
    L(@"[KP] machine=%s build=%s profile=%@", un.machine, build,
      p ? KRWTargetProfileName(p) : @"<none>");

    if (krw_init(nil) != KRWStatusOK) {
        L(@"[KP] krw_init failed: %@", krw_last_error());
        L(@"=== KProbe aborted ===");
        return;
    }
    KRWInfo info = krw_info();
    L(@"[KP] base=0x%llx slide=0x%llx", info.kernelBase, info.kernelSlide);

    uint64_t task = ktask_from_pid(info.kernelSlide);
    if (task) {
        uint64_t map = kread64(task + KP_TASK_MAP_OFF);
        L(@"[KP] task=0x%llx map=0x%llx", task, map);
        if (kp_is_kptr(map)) {
            L(@"[KP] map header dump:");
            for (int i = 0; i < 0x40; i += 8)
                L(@"[KP]   map+0x%02x = 0x%016llx", i,
                  (unsigned long long)kread64(map + i));

            uint64_t linkOff = KP_MAP_HDR_LINKS_OFF;
            uint64_t head = kread64(map + linkOff);
            if (!kp_is_kptr(head)) {
                uint64_t alt = kread64(map + 0x8);
                if (kp_is_kptr(alt)) { linkOff = 0x8; head = alt; }
            }
            L(@"[KP] hdr.links.next@+0x%llx = 0x%llx", linkOff, head);
            uint64_t e = head;
            for (int i = 0; i < 16 && kp_is_kptr(e); i++) {
                if (e == map + linkOff) break;
                uint64_t s = kread64(e + KP_VME_START_OFF);
                uint64_t en = kread64(e + KP_VME_END_OFF);
                uint64_t obj = kread64(e + KP_VME_OBJECT_OFF);
                uint64_t nx = kread64(e + KP_VME_NEXT_OFF);
                L(@"[KP] entry[%d]=0x%llx start=0x%llx end=0x%llx next=0x%llx object=0x%llx",
                  i, e, s, en, nx, obj);
                e = nx;
            }
        }
    } else {
        L(@"[KP] task_t not resolved");
        uint64_t kt = info.kernelBase;
        L(@"[KP] sanity read kernelBase: 0x%016llx",
          (unsigned long long)kread64(kt));
    }

    krw_deinit();
    L(@"=== KProbe done ===");
}

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@property (nonatomic, strong) UITextView *tv;
@end

@implementation AppDelegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)opts {
    gLog = [NSMutableString new];
    NSString *docs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
    NSString *dir = [docs stringByAppendingPathComponent:@"KProbe"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir
                              withIntermediateDirectories:YES attributes:nil error:nil];
    gLogPath = [dir stringByAppendingPathComponent:@"latest.log"];
    [gLog writeToFile:gLogPath atomically:YES encoding:NSUTF8StringEncoding error:nil];

    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    UIViewController *vc = [UIViewController new];
    self.tv = [[UITextView alloc] initWithFrame:vc.view.bounds];
    self.tv.editable = NO;
    self.tv.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    [vc.view addSubview:self.tv];
    self.window.rootViewController = vc;
    [self.window makeKeyAndVisible];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool { kprobe_run(); }
            dispatch_async(dispatch_get_main_queue(), ^{
                self.tv.text = [gLog copy];
            });
        });
    });
    return YES;
}
@end

int main(int argc, char **argv) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([AppDelegate class]));
    }
}
