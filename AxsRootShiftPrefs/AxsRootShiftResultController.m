#import "AxsRootShiftResultController.h"

@interface AxsRootShiftResultController ()
@property (nonatomic, copy) NSString *axs_rootshift_statusText;
@property (nonatomic, copy) NSString *axs_rootshift_reportText;
@property (nonatomic, strong) UITextView *axs_rootshift_textView;
@end

@implementation AxsRootShiftResultController

- (instancetype)axs_rootshift_initWithTitle:(NSString *)title
                                     status:(NSString *)status
                                     report:(NSString *)report {
    self = [super initWithNibName:nil bundle:nil];
    if (self) {
        self.title = title;
        _axs_rootshift_statusText = [status copy];
        _axs_rootshift_reportText = [report copy];
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor systemBackgroundColor];

    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"完成"
        style:UIBarButtonItemStyleDone target:self action:@selector(axs_rootshift_dismiss:)];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"复制"
        style:UIBarButtonItemStylePlain target:self action:@selector(axs_rootshift_copyReport:)];

    UILabel *statusLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    statusLabel.numberOfLines = 0;
    statusLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];
    statusLabel.textColor = [UIColor secondaryLabelColor];
    statusLabel.text = self.axs_rootshift_statusText;

    UITextView *textView = [[UITextView alloc] initWithFrame:CGRectZero];
    textView.editable = NO;
    textView.selectable = YES;
    textView.alwaysBounceVertical = YES;
    textView.font = [UIFont monospacedSystemFontOfSize:12.0 weight:UIFontWeightRegular];
    textView.textContainerInset = UIEdgeInsetsMake(8.0, 8.0, 8.0, 8.0);
    textView.backgroundColor = [UIColor secondarySystemBackgroundColor];
    textView.textColor = [UIColor labelColor];
    textView.layer.cornerRadius = 10.0;
    textView.layer.borderWidth = 1.0;
    textView.layer.borderColor = [UIColor separatorColor].CGColor;
    textView.text = self.axs_rootshift_reportText;
    [textView setContentCompressionResistancePriority:UILayoutPriorityDefaultLow
                                              forAxis:UILayoutConstraintAxisVertical];
    self.axs_rootshift_textView = textView;

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[statusLabel, textView]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12.0;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack];

    UILayoutGuide *guide = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:guide.topAnchor constant:12.0],
        [stack.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor constant:16.0],
        [stack.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor constant:-16.0],
        [stack.bottomAnchor constraintEqualToAnchor:guide.bottomAnchor constant:-12.0],
        [textView.heightAnchor constraintGreaterThanOrEqualToConstant:200.0],
    ]];
}

- (void)axs_rootshift_dismiss:(id)sender {
    [self dismissViewControllerAnimated:YES completion:nil];
}

- (void)axs_rootshift_copyReport:(id)sender {
    UIPasteboard.generalPasteboard.string = [NSString stringWithFormat:@"%@\n\n%@",
        self.axs_rootshift_statusText ?: @"", self.axs_rootshift_reportText ?: @""];
    self.navigationItem.rightBarButtonItem.title = @"已复制";
    __weak typeof(self) weakSelf = self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.2 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        weakSelf.navigationItem.rightBarButtonItem.title = @"复制";
    });
}

@end
