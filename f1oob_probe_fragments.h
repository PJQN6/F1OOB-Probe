// f1oob_probe_fragments.h
// F1OOB 探针片段对外接口（供 main.m 调用）
#ifndef F1OOB_PROBE_FRAGMENTS_H
#define F1OOB_PROBE_FRAGMENTS_H

#import <Foundation/Foundation.h>
#import <IOSurface/IOSurface.h>
#import <Metal/Metal.h>
#import <mach/mach.h>

// 日志函数：由 main.m 提供（原 static void L 去掉 static 后导出）
void L(NSString *fmt, ...);

// ① mach_vm_region_recurse 指纹探针（6 参数版）
void fingerprint(const char *tag, mach_vm_address_t addr);

// ② IOSurface base 的 no-copy MTLBuffer 构造（带 16KB 对齐守卫）
id<MTLBuffer> f1_no_copy_buffer(id<MTLDevice> dev, IOSurfaceRef surf);

#endif /* F1OOB_PROBE_FRAGMENTS_H */