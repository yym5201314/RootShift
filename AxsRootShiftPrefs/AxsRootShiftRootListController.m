#import "AxsRootShiftRootListController.h"
#import "AxsRootShiftRunner.h"
#import "AxsRootShiftResultController.h"
#import "AxsRootShiftPreferences.h"
#import <Preferences/PSSpecifier.h>
#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

@interface AxsRootShiftRootListController () <UIDocumentPickerDelegate>
@property (nonatomic, strong) PSSpecifier *axs_rootshift_environmentGroup;
@property (nonatomic, copy) NSString *axs_rootshift_sessionPath;
@end

@implementation AxsRootShiftRootListController

#pragma mark - 面板

- (NSMutableArray *)specifiers {
    if (!_specifiers) {
        NSMutableArray *items = [[self loadSpecifiersFromPlistName:@"AxsRootShiftRoot" target:self] mutableCopy];
        if (!items) {
            items = [NSMutableArray array];
        }

        PSSpecifier *input = [self axs_rootshift_specifierForKey:@"inputPath" inItems:items];
        NSUInteger insertIndex = input ? [items indexOfObject:input] + 1 : items.count;
        PSSpecifier *choose = [PSSpecifier preferenceSpecifierNamed:@"选择 deb 文件…" target:self
                              set:nil get:nil detail:nil cell:PSButtonCell edit:nil];
        choose.buttonAction = @selector(axs_rootshift_chooseFile:);
        [items insertObject:choose atIndex:insertIndex];

        [self axs_rootshift_addButton:@"扫描（只读体检）" action:@selector(axs_rootshift_runScan:) to:items];
        [self axs_rootshift_addButton:@"转换为无根 deb" action:@selector(axs_rootshift_runConvert:) to:items];

        PSSpecifier *environment = [PSSpecifier preferenceSpecifierNamed:@"运行环境" target:self
                                   set:nil get:nil detail:nil cell:PSGroupCell edit:nil];
        [environment setProperty:[self axs_rootshift_environmentFooterText] forKey:@"footerText"];
        [items addObject:environment];
        self.axs_rootshift_environmentGroup = environment;

        [items addObject:[PSSpecifier preferenceSpecifierNamed:@"关于我们" target:self
                     set:nil get:nil detail:nil cell:PSGroupCell edit:nil]];
        [self axs_rootshift_addButton:@"Sileo 越狱源" action:@selector(axs_rootshift_openRepository:) to:items];
        [self axs_rootshift_addButton:@"TG分享频道" action:@selector(axs_rootshift_openTelegram:) to:items];
        [self axs_rootshift_addButton:@"QQ交流群组" action:@selector(axs_rootshift_openQQ:) to:items];

        _specifiers = items;
    }
    return _specifiers;
}

- (PSSpecifier *)axs_rootshift_specifierForKey:(NSString *)key inItems:(NSArray *)items {
    for (PSSpecifier *item in items) {
        if (![item isKindOfClass:[PSSpecifier class]]) continue;
        NSString *itemKey = [item propertyForKey:@"key"];
        if ([itemKey isKindOfClass:[NSString class]] && [itemKey isEqualToString:key]) {
            return item;
        }
    }
    return nil;
}

- (void)axs_rootshift_addButton:(NSString *)title action:(SEL)action to:(NSMutableArray *)items {
    PSSpecifier *item = [PSSpecifier preferenceSpecifierNamed:title target:self
                          set:nil get:nil detail:nil cell:PSButtonCell edit:nil];
    item.buttonAction = action;
    [items addObject:item];
}

- (id)readPreferenceValue:(PSSpecifier *)specifier {
    NSString *key = [specifier propertyForKey:@"key"];
    if (![key isKindOfClass:[NSString class]] || key.length == 0) return nil;
    if ([key isEqualToString:@"inputPath"] && self.axs_rootshift_sessionPath.length) {
        return self.axs_rootshift_sessionPath;
    }
    return axs_rootshift_readPreferences()[key] ?: [specifier propertyForKey:@"default"];
}

- (void)setPreferenceValue:(id)value specifier:(PSSpecifier *)specifier {
    NSString *key = [specifier propertyForKey:@"key"];
    if (![key isKindOfClass:[NSString class]] || key.length == 0) return;

    if ([key isEqualToString:@"inputPath"] && [value isKindOfClass:[NSString class]]) {
        // 写入失败也保留本次会话的选择，避免无法发起转换。
        self.axs_rootshift_sessionPath = value;
    }

    NSError *error = nil;
    if (!axs_rootshift_writePreference(key, value, &error)) {
        [self axs_rootshift_showAlertWithTitle:@"设置未保存"
                                       message:error.localizedDescription ?: @"请检查配置文件路径和写入权限。"];
        [self reloadSpecifiers];
    }
}

- (NSString *)axs_rootshift_inputPath {
    NSString *path = self.axs_rootshift_sessionPath;
    if (!path.length) {
        id stored = axs_rootshift_readPreferences()[@"inputPath"];
        if ([stored isKindOfClass:[NSString class]]) path = stored;
    }
    return [path stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

#pragma mark - 环境

- (NSString *)axs_rootshift_environmentFooterText {
    NSString *tool = [AxsRootShiftRunner axs_rootshift_toolPath];
    if (tool.length) {
        return [NSString stringWithFormat:@"引擎：%@（原生，无需 Python）\n打包：dpkg-deb", tool];
    }
    return @"未检测到转换引擎 /usr/bin/rootshift，请重新安装 RootShift。";
}

- (void)axs_rootshift_refreshEnvironmentFooter {
    if (!self.axs_rootshift_environmentGroup) return;
    [self.axs_rootshift_environmentGroup setProperty:[self axs_rootshift_environmentFooterText]
                                              forKey:@"footerText"];
    [self reloadSpecifier:self.axs_rootshift_environmentGroup];
}

#pragma mark - 文件选择

- (void)axs_rootshift_chooseFile:(id)sender {
    UIDocumentPickerViewController *picker =
        [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeItem] asCopy:YES];
    picker.delegate = self;
    picker.allowsMultipleSelection = NO;
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller
    didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *url = urls.firstObject;
    if (!url) return;

    NSString *name = url.lastPathComponent;
    if (![name.pathExtension.lowercaseString isEqualToString:@"deb"]) {
        [self axs_rootshift_showAlertWithTitle:@"不是 deb 包" message:@"请选择扩展名为 .deb 的文件。"];
        return;
    }

    NSString *directory = [AxsRootShiftRunner axs_rootshift_workingDirectory];
    if (!directory.length) {
        [self axs_rootshift_showAlertWithTitle:@"无法写入文件" message:@"没有可写的文件目录，请检查越狱环境。"];
        return;
    }

    NSFileManager *manager = [NSFileManager defaultManager];
    NSString *destination = [directory stringByAppendingPathComponent:name];
    BOOL samePath = [[url.path stringByStandardizingPath] isEqualToString:[destination stringByStandardizingPath]];
    if (!samePath) {
        [manager removeItemAtPath:destination error:NULL];

        BOOL scoped = [url startAccessingSecurityScopedResource];
        NSError *error = nil;
        BOOL copied = [manager copyItemAtURL:url toURL:[NSURL fileURLWithPath:destination] error:&error];
        if (scoped) [url stopAccessingSecurityScopedResource];
        if (!copied) {
            [self axs_rootshift_showAlertWithTitle:@"复制失败"
                                           message:error.localizedDescription ?: @"无法把文件复制到工作目录。"];
            return;
        }
    }

    self.axs_rootshift_sessionPath = destination;
    NSError *writeError = nil;
    if (!axs_rootshift_writePreference(@"inputPath", destination, &writeError)) {
        [self axs_rootshift_showAlertWithTitle:@"设置未保存"
                                       message:writeError.localizedDescription ?: @"请检查配置文件写入权限。"];
    }
    [self reloadSpecifiers];
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
}

#pragma mark - 执行

- (void)axs_rootshift_runScan:(id)sender {
    [self axs_rootshift_startTaskConverting:NO];
}

- (void)axs_rootshift_runConvert:(id)sender {
    [self axs_rootshift_startTaskConverting:YES];
}

- (void)axs_rootshift_startTaskConverting:(BOOL)converting {
    if ([[AxsRootShiftRunner axs_rootshift_sharedRunner] axs_rootshift_isBusy]) {
        return;
    }

    NSString *input = [self axs_rootshift_inputPath];
    if (!input.length) {
        [self axs_rootshift_showAlertWithTitle:@"还没有选择 deb"
                                       message:@"先点“选择 deb 文件…”，或在上方填写完整路径。"];
        return;
    }

    BOOL directory = NO;
    if (![[NSFileManager defaultManager] fileExistsAtPath:input isDirectory:&directory] || directory) {
        [self axs_rootshift_showAlertWithTitle:@"文件不存在" message:input];
        return;
    }
    if (![input.pathExtension.lowercaseString isEqualToString:@"deb"]) {
        [self axs_rootshift_showAlertWithTitle:@"不是 deb 包" message:@"请选择扩展名为 .deb 的文件。"];
        return;
    }

    NSDictionary *preferences = axs_rootshift_readPreferences();
    BOOL dryRun = [preferences[@"dryRun"] boolValue];
    NSMutableArray<NSString *> *arguments =
        [NSMutableArray arrayWithObjects:(converting ? @"convert" : @"scan"), input, nil];

    NSString *outputPath = nil;
    if (converting) {
        outputPath = [self axs_rootshift_outputPathForInput:input];
        if (!outputPath.length) {
            [self axs_rootshift_showAlertWithTitle:@"无法生成输出路径" message:input];
            return;
        }
        [arguments addObjectsFromArray:@[@"-o", outputPath]];
        if ([preferences[@"bump"] boolValue]) [arguments addObject:@"--bump"];
        if ([preferences[@"fixScripts"] boolValue]) [arguments addObject:@"--fix-scripts"];
        if (dryRun) [arguments addObject:@"--dry-run"];
    }

    UIAlertController *progress = [self axs_rootshift_presentProgressWithTitle:(converting ? @"正在转换…" : @"正在扫描…")];
    __weak typeof(self) weakSelf = self;
    [[AxsRootShiftRunner axs_rootshift_sharedRunner] axs_rootshift_runArguments:arguments
        completion:^(int status, NSString *report, NSTimeInterval elapsed) {
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;
            [progress dismissViewControllerAnimated:YES completion:^{
                NSString *summary = [strongSelf axs_rootshift_summaryForStatus:status
                                                                        elapsed:elapsed
                                                                     outputPath:((converting && !dryRun) ? outputPath : nil)];
                [strongSelf axs_rootshift_presentReport:report
                                                 status:summary
                                                  title:(converting ? @"转换结果" : @"扫描结果")];
                [strongSelf axs_rootshift_refreshEnvironmentFooter];
            }];
        }];
}

- (NSString *)axs_rootshift_outputPathForInput:(NSString *)input {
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

- (NSString *)axs_rootshift_summaryForStatus:(int)status
                                     elapsed:(NSTimeInterval)elapsed
                                  outputPath:(NSString *)outputPath {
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

#pragma mark - 提示

- (UIAlertController *)axs_rootshift_presentProgressWithTitle:(NSString *)title {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title
        message:@"\n\n请保持设置界面在前台，不要锁屏。" preferredStyle:UIAlertControllerStyleAlert];
    UIActivityIndicatorView *spinner =
        [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
    spinner.translatesAutoresizingMaskIntoConstraints = NO;
    [spinner startAnimating];
    [alert.view addSubview:spinner];
    [NSLayoutConstraint activateConstraints:@[
        [spinner.centerXAnchor constraintEqualToAnchor:alert.view.centerXAnchor],
        [spinner.bottomAnchor constraintEqualToAnchor:alert.view.bottomAnchor constant:-24.0],
    ]];
    [self presentViewController:alert animated:YES completion:nil];
    return alert;
}

- (void)axs_rootshift_presentReport:(NSString *)report status:(NSString *)status title:(NSString *)title {
    AxsRootShiftResultController *controller = [[AxsRootShiftResultController alloc] init];
    [controller axs_rootshift_configureWithTitle:title
                                          status:status
                                          report:report.length ? report : @"（引擎没有输出内容）"];
    UINavigationController *navigation = [[UINavigationController alloc] initWithRootViewController:controller];
    navigation.modalPresentationStyle = UIModalPresentationPageSheet;
    [self presentViewController:navigation animated:YES completion:nil];
}

- (void)axs_rootshift_showAlertWithTitle:(NSString *)title message:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title
        message:message preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"确定" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

#pragma mark - 关于我们

- (void)axs_rootshift_openURL:(NSURL *)url fallback:(NSURL *)fallback {
    if (!url) return;
    [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:^(BOOL success) {
        if (success) return;
        if (fallback) {
            [self axs_rootshift_openURL:fallback fallback:nil];
        } else {
            UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"无法打开链接"
                message:@"请确认已安装对应应用。" preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:@"确定" style:UIAlertActionStyleDefault handler:nil]];
            [self presentViewController:alert animated:YES completion:nil];
        }
    }];
}

- (void)axs_rootshift_openRepository:(id)sender {
    NSString *source = @"https://axs66.github.io/pro";
    NSString *encoded = [source stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet];
    NSURL *primary = [NSURL URLWithString:[@"sileo://source/" stringByAppendingString:encoded ?: source]];
    [self axs_rootshift_openURL:primary fallback:[NSURL URLWithString:source]];
}

- (void)axs_rootshift_openTelegram:(id)sender {
    [self axs_rootshift_openURL:[NSURL URLWithString:@"tg://resolve?domain=wxfx6"]
                       fallback:[NSURL URLWithString:@"https://t.me/wxfx6"]];
}

- (void)axs_rootshift_openQQ:(id)sender {
    [self axs_rootshift_openURL:[NSURL URLWithString:@"mqqapi://card/show_pslcard?src_type=internal&version=1&uin=678055716&card_type=group&source=qrcode"]
                       fallback:nil];
}

@end
