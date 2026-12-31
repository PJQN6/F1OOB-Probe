// f1oob_probe_fragments.m
// F1OOB-Probe 片段文件：① mach_vm_region_recurse 指纹探针（6 参数版）② IOSurface no-copy MTLBuffer 构造（含 16KB 对齐守卫）
//
// 用法：与 main.m 一起编进同一个 Theos target：
//   Makefile:  F1OOBPoC_FILES := main.m f1oob_probe_fragments.m
//   main.m:    #import "f1oob_probe_fragments.h"，并删掉 main.m 里同名的
//              static fingerprint / f1_no_copy_buffer 旧定义，否则 main.m 内部调用会命中它自己的副本。

#import <Foundation/Foundation.h>
#import <IOSurface/IOSurface.h>
#import <Metal/Metal.h>
#import <mach/mach.h>
#import <mach/mach_vm.h>
#import <mach/vm_region.h>

#import "f1oob_probe_fragments.h"

// 日志统一走 main.m 提供的 L()（同时写 NSLog + Documents/F1OOB-PoC/latest.log 并更新界面 gLog）。
// 注意：main.m 里必须把 static void L(NSString *fmt, ...) 去掉 static，改为普通函数。
// —— ① 指纹探针：mach_vm_region_recurse 只有 6 个参数，没有 object_name 出口 ——
void fingerprint(const char *tag, mach_vm_address_t addr) {
    mach_vm_address_t a = addr;
    mach_vm_size_t sz = 0;
    natural_t depth = 0;
    vm_region_submap_info_data_64_t info;
    memset(&info, 0, sizeof(info));
    mach_msg_type_number_t cnt = VM_REGION_SUBMAP_INFO_COUNT_64;

    kern_return_t kr = mach_vm_region_recurse(
        mach_task_self(), &a, &sz, &depth,
        (vm_region_recurse_info_t)&info, &cnt);

    if (kr != KERN_SUCCESS) {
        L(@"[TAG:%s] addr=0x%llx kr=0x%x", tag, addr, kr);
        return;
    }
    mach_vm_address_t a0 = a;
    mach_vm_size_t sz0 = sz;

    while (info.is_submap && depth < 8) {
        depth++;
        cnt = VM_REGION_SUBMAP_INFO_COUNT_64;
        kr = mach_vm_region_recurse(mach_task_self(), &a, &sz, &depth,
                                    (vm_region_recurse_info_t)&info, &cnt);
        if (kr != KERN_SUCCESS) {
            L(@"[TAG:%s] addr=0x%llx submap_kr=0x%x", tag, addr, kr);
            return;
        }
    }
    L(@"[TAG:%s] addr=0x%llx d0=0x%llx/0x%llx dN=0x%llx/0x%llx "
          @"prot=0x%x maxprot=0x%x user_tag=%u share=%u depth=%u "
          @"resident=%u shared_priv=%u external=%u object_id=%u",
          tag, addr, (unsigned long long)a0, (unsigned long long)sz0,
          (unsigned long long)a, (unsigned long long)sz,
          info.protection, info.max_protection,
          (unsigned)info.user_tag, (unsigned)info.share_mode, (unsigned)depth,
          (unsigned)info.pages_resident, (unsigned)info.pages_shared_now_private,
          (unsigned)info.external_pager, (unsigned)info.object_id);
}

// —— ② IOSurface base 的 no-copy MTLBuffer 构造，带 16KB 对齐守卫 ——
id<MTLBuffer> f1_no_copy_buffer(id<MTLDevice> dev, IOSurfaceRef surf) {
    void *base = IOSurfaceGetBaseAddress(surf);
    size_t alloc = IOSurfaceGetAllocSize(surf);
    if (!base || alloc < 0x10000) {
        L(@"[METAL] bad surface base=%p alloc=0x%zx", base, alloc);
        return nil;
    }
    L(@"[METAL] base=%p alloc=0x%zx align16k=%d", base, alloc,
          (int)(((uintptr_t)base) % 0x4000 == 0));

    // 若基址未按 16KB 对齐，优先取 plane 首地址；仍不对齐则明确终止
    if (((uintptr_t)base) % 0x4000 != 0) {
        void *pb = IOSurfaceGetBaseAddressOfPlane(surf, 0);
        L(@"[METAL] base not 16KB aligned, plane0=%p align16k=%d", pb,
              (int)((pb != NULL) && (((uintptr_t)pb) % 0x4000 == 0)));
        if (pb && ((uintptr_t)pb) % 0x4000 == 0) {
            base = pb;
        } else {
            L(@"[METAL] no aligned no-copy base, abort metal path");
            return nil;
        }
    }

    id<MTLBuffer> f1buf = [dev newBufferWithBytesNoCopy:base
                                                 length:0x10000
                                                options:MTLResourceStorageModeShared
                                            deallocator:nil];
    if (!f1buf) {
        L(@"[METAL] f1buf nil (alignment or length rejected), base=%p", base);
        return nil;
    }
    return f1buf;
}