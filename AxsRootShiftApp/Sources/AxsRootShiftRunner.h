#pragma once

#import <Foundation/Foundation.h>

typedef void (^AxsRootShiftRunnerCompletion)(int status, NSString *output, NSTimeInterval elapsed);

/// 在后台通过 posix_spawn 调用原生引擎 /usr/bin/rootshift，stdout/stderr 合并回传。
@interface AxsRootShiftRunner : NSObject

+ (instancetype)axs_rootshift_sharedRunner;
+ (NSString *)axs_rootshift_toolPath;
+ (NSString *)axs_rootshift_workingDirectory;

- (BOOL)axs_rootshift_isBusy;
- (void)axs_rootshift_runArguments:(NSArray<NSString *> *)arguments
                        completion:(AxsRootShiftRunnerCompletion)completion;

@end
