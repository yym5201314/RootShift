#import "AxsRootShiftTask.h"

NSString *AxsRootShiftOutputPathForInput(NSString *input) {
    NSString *name = input.lastPathComponent;
    NSString *extension = name.pathExtension;
    if (![extension.lowercaseString isEqualToString:@"deb"]) return nil;

    NSString *stem = [name stringByDeletingPathExtension];
    NSArray<NSString *> *parts = [stem componentsSeparatedByString:@"_"];
    NSString *newStem = nil;
    if (parts.count >= 3) {
        NSString *arch = parts.lastObject;
        if ([arch.lowercaseString hasPrefix:@"iphoneos-arm"]) {
            NSString *package = [[parts subarrayWithRange:NSMakeRange(0, parts.count - 2)]
                                 componentsJoinedByString:@"_"];
            NSString *version = parts[parts.count - 2];
            if (package.length && version.length) {
                newStem = [NSString stringWithFormat:@"%@_%@_iphoneos-arm64", package, version];
            }
        }
    }
    if (!newStem.length) {
        newStem = [stem stringByAppendingString:@"_rootless"];
    }

    NSString *directory = [input stringByDeletingLastPathComponent];
    NSString *output = [newStem stringByAppendingPathExtension:extension];
    if (directory.length) {
        output = [directory stringByAppendingPathComponent:output];
    }
    if ([[output stringByStandardizingPath] isEqualToString:[input stringByStandardizingPath]]) {
        NSString *alternate = [[stem stringByAppendingString:@"_converted"]
                               stringByAppendingPathExtension:extension];
        output = directory.length ? [directory stringByAppendingPathComponent:alternate] : alternate;
    }
    return output;
}

NSString *AxsRootShiftSummaryForStatus(int status, NSTimeInterval elapsed, NSString *outputPath) {
    NSString *state;
    if (status == 0) {
        state = @"完成";
    } else if (status == 2) {
        state = @"完成，但报告里有 ERROR 项，请先人工复核";
    } else if (status == 127) {
        state = @"失败：未找到转换引擎 /usr/bin/rootshift";
    } else if (status > 128) {
        state = [NSString stringWithFormat:@"失败：进程收到信号 %d", status - 128];
    } else {
        state = [NSString stringWithFormat:@"失败（退出码 %d）", status];
    }

    NSMutableString *summary = [NSMutableString stringWithFormat:@"%@ · 用时 %.1f 秒", state, elapsed];
    if (outputPath.length) {
        [summary appendFormat:@"\n输出：%@", outputPath];
    }
    return summary;
}
