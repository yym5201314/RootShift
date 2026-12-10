#import "AxsRootShiftAppDelegate.h"
#import "AxsRootShiftHomeController.h"

@implementation AxsRootShiftAppDelegate

- (BOOL)application:(UIApplication *)application
    didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];

    AxsRootShiftHomeController *home = [[AxsRootShiftHomeController alloc] init];
    UINavigationController *navigation = [[UINavigationController alloc] initWithRootViewController:home];
    navigation.navigationBar.prefersLargeTitles = YES;

    self.window.rootViewController = navigation;
    self.window.tintColor = [UIColor colorWithRed:0.0 green:0.478 blue:1.0 alpha:1.0];
    [self.window makeKeyAndVisible];
    return YES;
}

@end
