#import "AxsRootShiftHomeController.h"

#import "AxsRootShiftPreferences.h"
#import "AxsRootShiftResultController.h"
#import "AxsRootShiftRunner.h"
#import "AxsRootShiftTask.h"

#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

typedef NS_ENUM(NSInteger, AxsRootShiftSection) {
    AxsRootShiftSectionInput = 0,
    AxsRootShiftSectionOptions,
    AxsRootShiftSectionActions,
    AxsRootShiftSectionAbout,
    AxsRootShiftSectionCount
};

typedef NS_ENUM(NSInteger, AxsRootShiftOption) {
    AxsRootShiftOptionBump = 0,
    AxsRootShiftOptionFixScripts,
    AxsRootShiftOptionDryRun
};

@interface AxsRootShiftHomeController () <UIDocumentPickerDelegate>
@property (nonatomic, copy) NSString *axs_rootshift_inputPath;
@property (nonatomic, copy) NSString *axs_rootshift_outputPath;
@property (nonatomic, copy) NSString *axs_rootshift_lastReport;
@property (nonatomic, copy) NSString *axs_rootshift_lastStatus;
- (NSString *)axs_rootshift_storedInputPath;
- (NSString *)axs_rootshift_keyForOption:(AxsRootShiftOption)option;
- (BOOL)axs_rootshift_boolForOption:(AxsRootShiftOption)option;
- (void)axs_rootshift_setBool:(BOOL)value forOption:(AxsRootShiftOption)option;
- (UITableViewCell *)axs_rootshift_cellWithStyle:(UITableViewCellStyle)style
                                      identifier:(NSString *)identifier;
- (void)axs_rootshift_chooseFile;
- (void)axs_rootshift_copyInputPath;
- (void)axs_rootshift_startConverting:(BOOL)converting;
- (UIAlertController *)axs_rootshift_progressAlert:(BOOL)converting;
- (void)axs_rootshift_presentReport:(NSString *)report
                             status:(NSString *)status
                              title:(NSString *)title;
- (void)axs_rootshift_shareOutput;
- (void)axs_rootshift_alertWithTitle:(NSString *)title message:(NSString *)message;
- (void)axs_rootshift_openURL:(NSURL *)url fallback:(NSURL *)fallback;
- (void)axs_rootshift_openRepository;
@end

@implementation AxsRootShiftHomeController

#pragma mark - 生命周期

- (instancetype)init {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self) {
        _axs_rootshift_inputPath = [self axs_rootshift_storedInputPath];
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"RootShift";
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeAlways;
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 48.0;
}

- (NSString *)axs_rootshift_storedInputPath {
    id stored = axs_rootshift_readPreferences()[@"inputPath"];
    return [stored isKindOfClass:[NSString class]] ? stored : nil;
}

#pragma mark - 选项

- (BOOL)axs_rootshift_boolForOption:(AxsRootShiftOption)option {
    NSString *key = [self axs_rootshift_keyForOption:option];
    return [axs_rootshift_readPreferences()[key] boolValue];
}

- (NSString *)axs_rootshift_keyForOption:(AxsRootShiftOption)option {
    switch (option) {
        case AxsRootShiftOptionBump: return @"bump";
        case AxsRootShiftOptionFixScripts: return @"fixScripts";
        case AxsRootShiftOptionDryRun: return @"dryRun";
    }
    return @"";
}

- (void)axs_rootshift_setBool:(BOOL)value forOption:(AxsRootShiftOption)option {
    axs_rootshift_writePreference([self axs_rootshift_keyForOption:option], @(value), NULL);
}

#pragma mark - 表格数据

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView {
    return AxsRootShiftSectionCount;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    switch (section) {
        case AxsRootShiftSectionInput:
            return self.axs_rootshift_inputPath.length ? 2 : 1;
        case AxsRootShiftSectionOptions:
            return 3;
        case AxsRootShiftSectionActions:
            return 2 + (self.axs_rootshift_lastReport.length ? 1 : 0)
                     + (self.axs_rootshift_outputPath.length ? 1 : 0);
        case AxsRootShiftSectionAbout:
            return 3;
    }
    return 0;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    switch (section) {
        case AxsRootShiftSectionInput: return @"要转换的包";
        case AxsRootShiftSectionOptions: return @"选项";
        case AxsRootShiftSectionActions: return @"执行";
        case AxsRootShiftSectionAbout: return @"关于";
    }
    return nil;
}

- (NSString *)tableView:(UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == AxsRootShiftSectionInput) {
        NSString *engine = [AxsRootShiftRunner axs_rootshift_toolPath];
        NSString *status = engine.length
            ? [NSString stringWithFormat:@"引擎：%@（原生，无需 Python）", engine]
            : @"未检测到转换引擎 /usr/bin/rootshift，请重新安装 RootShift。";
        NSString *output = self.axs_rootshift_outputPath.length
            ? [NSString stringWithFormat:@"成品：%@", self.axs_rootshift_outputPath]
            : nil;
        return output ? [NSString stringWithFormat:@"%@\n%@", status, output] : status;
    }
    if (section == AxsRootShiftSectionOptions) {
        return @"选项保存在 /var/mobile/Library/Preferences/com.axs.rootshift.plist，重装后仍保留。";
    }
    return nil;
}

- (UITableViewCell *)axs_rootshift_cellWithStyle:(UITableViewCellStyle)style
                                       identifier:(NSString *)identifier {
    UITableViewCell *cell = [self.tableView dequeueReusableCellWithIdentifier:identifier];
    if (!cell) {
        cell = [[UITableViewCell alloc] initWithStyle:style reuseIdentifier:identifier];
    }
    return cell;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    if (indexPath.section == AxsRootShiftSectionInput) {
        if (indexPath.row == 0) {
            UITableViewCell *cell = [self axs_rootshift_cellWithStyle:UITableViewCellStyleDefault
                                                          identifier:@"input.choose"];
            cell.textLabel.text = @"选择 deb 文件…";
            cell.textLabel.textColor = self.view.tintColor;
            cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
            return cell;
        }
        UITableViewCell *cell = [self axs_rootshift_cellWithStyle:UITableViewCellStyleSubtitle
                                                       identifier:@"input.current"];
        cell.textLabel.text = self.axs_rootshift_inputPath.lastPathComponent;
        cell.textLabel.adjustsFontSizeToFitWidth = YES;
        cell.detailTextLabel.text = [self.axs_rootshift_inputPath stringByDeletingLastPathComponent];
        cell.detailTextLabel.textColor = [UIColor secondaryLabelColor];
        cell.detailTextLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
        cell.accessoryType = UITableViewCellAccessoryDetailButton;
        return cell;
    }

    if (indexPath.section == AxsRootShiftSectionOptions) {
        UITableViewCell *cell = [self axs_rootshift_cellWithStyle:UITableViewCellStyleSubtitle
                                                       identifier:@"option"];
        AxsRootShiftOption option = (AxsRootShiftOption)indexPath.row;
        UISwitch *toggle = [[UISwitch alloc] init];
        toggle.on = [self axs_rootshift_boolForOption:option];
        toggle.tag = indexPath.row;
        [toggle addTarget:self action:@selector(axs_rootshift_toggleChanged:)
         forControlEvents:UIControlEventValueChanged];
        cell.accessoryView = toggle;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        switch (option) {
            case AxsRootShiftOptionBump:
                cell.textLabel.text = @"版本号 +1";
                cell.detailTextLabel.text = @"1.0-1 → 1.0-2，方便覆盖安装";
                break;
            case AxsRootShiftOptionFixScripts:
                cell.textLabel.text = @"修复安装脚本";
                cell.detailTextLabel.text = @"给 postinst/prerm 里的路径加 /var/jb";
                break;
            case AxsRootShiftOptionDryRun:
                cell.textLabel.text = @"只演练";
                cell.detailTextLabel.text = @"只出报告，不写成品";
                break;
        }
        cell.detailTextLabel.textColor = [UIColor secondaryLabelColor];
        return cell;
    }

    UITableViewCell *cell = [self axs_rootshift_cellWithStyle:UITableViewCellStyleDefault
                                                  identifier:@"action"];
    cell.textLabel.textColor = self.view.tintColor;
    cell.accessoryType = UITableViewCellAccessoryNone;

    if (indexPath.section == AxsRootShiftSectionActions) {
        BOOL hasReport = self.axs_rootshift_lastReport.length > 0;
        if (indexPath.row == 0) {
            cell.textLabel.text = @"扫描（只读体检）";
        } else if (indexPath.row == 1) {
            cell.textLabel.text = @"转换为无根 deb";
        } else if (hasReport && indexPath.row == 2) {
            cell.textLabel.text = @"上次结果";
        } else {
            cell.textLabel.text = @"分享成品 deb";
            cell.textLabel.textColor = [UIColor labelColor];
        }
        return cell;
    }

    cell.textLabel.textColor = [UIColor labelColor];
    if (indexPath.row == 0) cell.textLabel.text = @"Sileo 越狱源";
    else if (indexPath.row == 1) cell.textLabel.text = @"TG 分享频道";
    else cell.textLabel.text = @"QQ 交流群";
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];

    if (indexPath.section == AxsRootShiftSectionInput) {
        if (indexPath.row == 0) {
            [self axs_rootshift_chooseFile];
        } else {
            [self axs_rootshift_copyInputPath];
        }
        return;
    }
    if (indexPath.section == AxsRootShiftSectionOptions) return;

    if (indexPath.section == AxsRootShiftSectionActions) {
        BOOL hasReport = self.axs_rootshift_lastReport.length > 0;
        if (indexPath.row == 0) {
            [self axs_rootshift_startConverting:NO];
        } else if (indexPath.row == 1) {
            [self axs_rootshift_startConverting:YES];
        } else if (hasReport && indexPath.row == 2) {
            [self axs_rootshift_presentReport:self.axs_rootshift_lastReport
                                       status:self.axs_rootshift_lastStatus
                                        title:@"上次结果"];
        } else {
            [self axs_rootshift_shareOutput];
        }
        return;
    }

    if (indexPath.row == 0) {
        [self axs_rootshift_openRepository];
    } else if (indexPath.row == 1) {
        [self axs_rootshift_openURL:[NSURL URLWithString:@"tg://resolve?domain=wxfx6"]
                           fallback:[NSURL URLWithString:@"https://t.me/wxfx6"]];
    } else {
        [self axs_rootshift_openURL:[NSURL URLWithString:@"mqqapi://card/show_pslcard?src_type=internal&version=1&uin=678055716&card_type=group&source=qrcode"]
                           fallback:nil];
    }
}

- (void)tableView:(UITableView *)tableView accessoryButtonTappedForRowWithIndexPath:(NSIndexPath *)indexPath {
    if (indexPath.section == AxsRootShiftSectionInput && indexPath.row == 1) {
        [self axs_rootshift_copyInputPath];
    }
}

- (void)axs_rootshift_toggleChanged:(UISwitch *)toggle {
    [self axs_rootshift_setBool:toggle.isOn forOption:(AxsRootShiftOption)toggle.tag];
}

#pragma mark - 文件选择

- (void)axs_rootshift_chooseFile {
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
        [self axs_rootshift_alertWithTitle:@"不是 deb 包" message:@"请选择扩展名为 .deb 的文件。"];
        return;
    }

    NSString *directory = [AxsRootShiftRunner axs_rootshift_workingDirectory];
    if (!directory.length) {
        [self axs_rootshift_alertWithTitle:@"无法写入文件" message:@"没有可写的文件目录，请检查越狱环境。"];
        return;
    }

    NSFileManager *manager = [NSFileManager defaultManager];
    NSString *destination = [directory stringByAppendingPathComponent:name];
    if (![[url.path stringByStandardizingPath] isEqualToString:[destination stringByStandardizingPath]]) {
        [manager removeItemAtPath:destination error:NULL];
        BOOL scoped = [url startAccessingSecurityScopedResource];
        NSError *error = nil;
        BOOL copied = [manager copyItemAtURL:url
                                      toURL:[NSURL fileURLWithPath:destination]
                                      error:&error];
        if (scoped) [url stopAccessingSecurityScopedResource];
        if (!copied) {
            [self axs_rootshift_alertWithTitle:@"复制失败"
                                       message:error.localizedDescription ?: @"无法把文件复制到工作目录。"];
            return;
        }
    }

    self.axs_rootshift_inputPath = destination;
    self.axs_rootshift_outputPath = nil;
    self.axs_rootshift_lastReport = nil;
    axs_rootshift_writePreference(@"inputPath", destination, NULL);
    [self.tableView reloadData];
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
}

- (void)axs_rootshift_copyInputPath {
    if (!self.axs_rootshift_inputPath.length) return;
    [UIPasteboard generalPasteboard].string = self.axs_rootshift_inputPath;
    [self axs_rootshift_alertWithTitle:@"已复制路径" message:self.axs_rootshift_inputPath];
}

#pragma mark - 执行

- (void)axs_rootshift_startConverting:(BOOL)converting {
    if ([[AxsRootShiftRunner axs_rootshift_sharedRunner] axs_rootshift_isBusy]) {
        [self axs_rootshift_alertWithTitle:@"正在运行" message:@"上一个任务还没结束，请稍候。"];
        return;
    }

    NSString *input = self.axs_rootshift_inputPath;
    if (!input.length) {
        [self axs_rootshift_alertWithTitle:@"还没有选择 deb"
                                   message:@"先点“选择 deb 文件…”，从「文件」里挑一个 deb。"];
        return;
    }

    BOOL directory = NO;
    if (![[NSFileManager defaultManager] fileExistsAtPath:input isDirectory:&directory] || directory) {
        [self axs_rootshift_alertWithTitle:@"文件不存在" message:input];
        return;
    }
    if (![input.pathExtension.lowercaseString isEqualToString:@"deb"]) {
        [self axs_rootshift_alertWithTitle:@"不是 deb 包" message:@"请选择扩展名为 .deb 的文件。"];
        return;
    }

    BOOL dryRun = [self axs_rootshift_boolForOption:AxsRootShiftOptionDryRun];
    NSMutableArray<NSString *> *arguments =
        [NSMutableArray arrayWithObjects:(converting ? @"convert" : @"scan"), input, nil];

    NSString *outputPath = nil;
    if (converting) {
        outputPath = AxsRootShiftOutputPathForInput(input);
        if (!outputPath.length) {
            [self axs_rootshift_alertWithTitle:@"无法生成输出路径" message:input];
            return;
        }
        [arguments addObjectsFromArray:@[@"-o", outputPath]];
        if ([self axs_rootshift_boolForOption:AxsRootShiftOptionBump]) [arguments addObject:@"--bump"];
        if ([self axs_rootshift_boolForOption:AxsRootShiftOptionFixScripts]) {
            [arguments addObject:@"--fix-scripts"];
        }
        if (dryRun) [arguments addObject:@"--dry-run"];
    }

    UIAlertController *progress = [self axs_rootshift_progressAlert:converting];
    __weak typeof(self) weakSelf = self;
    [[AxsRootShiftRunner axs_rootshift_sharedRunner] axs_rootshift_runArguments:arguments
        completion:^(int status, NSString *report, NSTimeInterval elapsed) {
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;
            [progress dismissViewControllerAnimated:YES completion:^{
                strongSelf.axs_rootshift_lastReport = report.length ? report : @"（引擎没有输出内容）";
                strongSelf.axs_rootshift_lastStatus =
                    AxsRootShiftSummaryForStatus(status, elapsed,
                                                 (converting && !dryRun) ? outputPath : nil);
                if (converting && !dryRun && status != 1
                    && [[NSFileManager defaultManager] fileExistsAtPath:outputPath]) {
                    strongSelf.axs_rootshift_outputPath = outputPath;
                }
                [strongSelf.tableView reloadData];
                [strongSelf axs_rootshift_presentReport:strongSelf.axs_rootshift_lastReport
                                                 status:strongSelf.axs_rootshift_lastStatus
                                                  title:(converting ? @"转换结果" : @"扫描结果")];
            }];
        }];
}

- (UIAlertController *)axs_rootshift_progressAlert:(BOOL)converting {
    UIAlertController *alert = [UIAlertController
        alertControllerWithTitle:(converting ? @"正在转换…" : @"正在扫描…")
                         message:@"\n\n请保持本界面在前台，不要锁屏。"
                  preferredStyle:UIAlertControllerStyleAlert];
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

- (void)axs_rootshift_presentReport:(NSString *)report
                             status:(NSString *)status
                              title:(NSString *)title {
    AxsRootShiftResultController *controller = [[AxsRootShiftResultController alloc] init];
    [controller axs_rootshift_configureWithTitle:title status:status report:report];
    UINavigationController *navigation = [[UINavigationController alloc] initWithRootViewController:controller];
    navigation.modalPresentationStyle = UIModalPresentationPageSheet;
    [self presentViewController:navigation animated:YES completion:nil];
}

- (void)axs_rootshift_shareOutput {
    if (!self.axs_rootshift_outputPath.length) return;
    NSURL *url = [NSURL fileURLWithPath:self.axs_rootshift_outputPath];
    UIActivityViewController *share =
        [[UIActivityViewController alloc] initWithActivityItems:@[url] applicationActivities:nil];
    share.popoverPresentationController.sourceView = self.view;
    share.popoverPresentationController.sourceRect =
        CGRectMake(CGRectGetMidX(self.view.bounds), CGRectGetMidY(self.view.bounds), 1, 1);
    [self presentViewController:share animated:YES completion:nil];
}

#pragma mark - 提示与链接

- (void)axs_rootshift_alertWithTitle:(NSString *)title message:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:title
        message:message preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)axs_rootshift_openURL:(NSURL *)url fallback:(NSURL *)fallback {
    if (!url) return;
    [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:^(BOOL success) {
        if (success) return;
        if (fallback) {
            [self axs_rootshift_openURL:fallback fallback:nil];
        } else {
            [self axs_rootshift_alertWithTitle:@"无法打开链接" message:@"请确认已安装对应应用。"];
        }
    }];
}

- (void)axs_rootshift_openRepository {
    NSString *source = @"https://axs66.github.io/pro";
    NSString *encoded = [source stringByAddingPercentEncodingWithAllowedCharacters:NSCharacterSet.URLQueryAllowedCharacterSet];
    NSURL *primary = [NSURL URLWithString:[@"sileo://source/" stringByAppendingString:encoded ?: source]];
    [self axs_rootshift_openURL:primary fallback:[NSURL URLWithString:source]];
}

@end
