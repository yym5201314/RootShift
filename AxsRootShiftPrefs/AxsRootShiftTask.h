#pragma once

#import <Foundation/Foundation.h>

/// 按 deb 命名规则算出转换后的输出路径：
///   com.foo_1.0_iphoneos-arm64e.deb -> com.foo_1.0_iphoneos-arm64.deb
/// 名字不合规时追加 _rootless；与输入同名时追加 _converted。
FOUNDATION_EXPORT NSString *AxsRootShiftOutputPathForInput(NSString *input);

/// 运行结果摘要（完成/失败 + 用时 + 输出路径）。
FOUNDATION_EXPORT NSString *AxsRootShiftSummaryForStatus(int status, NSTimeInterval elapsed,
                                                        NSString *outputPath);
