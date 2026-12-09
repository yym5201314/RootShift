#import "AxsRootShiftRunner.h"
#import "AxsRootShiftPaths.h"

#import <errno.h>
#import <signal.h>
#import <spawn.h>
#import <stdlib.h>
#import <string.h>
#import <sys/wait.h>
#import <unistd.h>

extern char **environ;

static char **axs_rootshift_make_environment(void) {
    NSMutableDictionary<NSString *, NSString *> *values = [NSMutableDictionary dictionary];
    for (char **entry = environ; entry && *entry; entry++) {
        NSString *line = [NSString stringWithUTF8String:*entry];
        if (!line.length) continue;
        NSRange separator = [line rangeOfString:@"="];
        if (separator.location == NSNotFound) continue;
        values[[line substringToIndex:separator.location]] = [line substringFromIndex:separator.location + 1];
    }
    // 设置 App 的 PATH 通常不含越狱前缀，引擎内部可能调用 zstd。
    values[@"PATH"] = @"/var/jb/usr/bin:/usr/bin:/bin:/usr/sbin:/sbin";
    values[@"PYTHONIOENCODING"] = @"utf-8";
    values[@"PYTHONDONTWRITEBYTECODE"] = @"1";
    values[@"LANG"] = @"en_US.UTF-8";
    values[@"LC_ALL"] = @"en_US.UTF-8";

    char **environment = calloc(values.count + 1, sizeof(char *));
    if (!environment) return NULL;
    NSUInteger index = 0;
    for (NSString *key in values) {
        NSString *line = [NSString stringWithFormat:@"%@=%@", key, values[key]];
        environment[index++] = strdup(line.UTF8String ?: "");
    }
    environment[index] = NULL;
    return environment;
}

static void axs_rootshift_free_environment(char **environment) {
    if (!environment) return;
    for (char **entry = environment; *entry; entry++) free(*entry);
    free(environment);
}

static void axs_rootshift_finish(AxsRootShiftRunnerCompletion completion, int status,
                                 NSString *output, NSTimeInterval elapsed) {
    if (!completion) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        completion(status, output, elapsed);
    });
}

static NSString *axs_rootshift_execute(NSString *executable, NSArray<NSString *> *arguments, int *status) {
    if (!executable.length) {
        if (status) *status = -1;
        return @"没有可执行文件。";
    }

    NSMutableArray<NSString *> *all = [NSMutableArray arrayWithObject:executable];
    [all addObjectsFromArray:arguments ?: @[]];

    char **argv = calloc(all.count + 1, sizeof(char *));
    if (!argv) {
        if (status) *status = -1;
        return @"内存不足。";
    }
    for (NSUInteger index = 0; index < all.count; index++) {
        argv[index] = strdup(all[index].UTF8String ?: "");
    }
    argv[all.count] = NULL;

    int fds[2] = { -1, -1 };
    if (pipe(fds) != 0) {
        for (NSUInteger index = 0; index < all.count; index++) free(argv[index]);
        free(argv);
        if (status) *status = -1;
        return @"创建输出管道失败。";
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, fds[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, fds[0]);
    posix_spawn_file_actions_addclose(&actions, fds[1]);

    char **environment = axs_rootshift_make_environment();
    pid_t pid = 0;
    int spawnResult = posix_spawn(&pid, executable.fileSystemRepresentation,
                                  &actions, NULL, argv, environment ? environment : environ);
    int spawnError = errno;

    posix_spawn_file_actions_destroy(&actions);
    axs_rootshift_free_environment(environment);
    for (NSUInteger index = 0; index < all.count; index++) free(argv[index]);
    free(argv);
    close(fds[1]);

    if (spawnResult != 0) {
        close(fds[0]);
        if (status) *status = -1;
        return [NSString stringWithFormat:@"无法启动 Python 进程（errno %d）。", spawnError];
    }

    NSMutableData *buffer = [NSMutableData data];
    char chunk[4096];
    for (;;) {
        ssize_t count = read(fds[0], chunk, sizeof(chunk));
        if (count > 0) {
            if (buffer.length < 8 * 1024 * 1024) {
                [buffer appendBytes:chunk length:(NSUInteger)count];
            }
            continue;
        }
        if (count < 0 && errno == EINTR) continue;
        break;
    }
    close(fds[0]);

    int waitStatus = 0;
    while (waitpid(pid, &waitStatus, 0) == -1 && errno == EINTR) {
    }
    if (WIFEXITED(waitStatus)) {
        if (status) *status = WEXITSTATUS(waitStatus);
    } else if (WIFSIGNALED(waitStatus)) {
        if (status) *status = 128 + WTERMSIG(waitStatus);
    } else if (status) {
        *status = -1;
    }

    NSString *text = [[NSString alloc] initWithData:buffer encoding:NSUTF8StringEncoding];
    if (!text) {
        text = [[NSString alloc] initWithData:buffer encoding:NSISOLatin1StringEncoding];
    }
    return text ?: @"";
}

@interface AxsRootShiftRunner () {
    BOOL _busy;
}
@end

@implementation AxsRootShiftRunner

+ (instancetype)axs_rootshift_sharedRunner {
    static AxsRootShiftRunner *runner;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        runner = [[self alloc] init];
    });
    return runner;
}

+ (NSString *)axs_rootshift_pythonPath {
    NSArray<NSString *> *candidates = @[
        axs_rootshift_resourcePath(@"/usr/bin/python3"),
        axs_rootshift_resourcePath(@"/usr/bin/python3.9"),
        @"/var/jb/usr/bin/python3",
        @"/var/jb/usr/bin/python3.9",
        @"/usr/bin/python3",
        @"/usr/bin/python3.9",
    ];
    NSFileManager *manager = [NSFileManager defaultManager];
    for (NSString *path in candidates) {
        if (path.length && [manager isExecutableFileAtPath:path]) {
            return path;
        }
    }
    return nil;
}

+ (NSString *)axs_rootshift_enginePath {
    return axs_rootshift_resourcePath(@"/usr/share/rootshift/r2r.py");
}

+ (NSString *)axs_rootshift_workingDirectory {
    NSMutableArray<NSString *> *candidates = [NSMutableArray array];
    [candidates addObject:@"/var/mobile/Documents/RootShift"];
    NSString *documents = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (documents.length) {
        [candidates addObject:[documents stringByAppendingPathComponent:@"RootShift"]];
    }

    NSFileManager *manager = [NSFileManager defaultManager];
    for (NSString *path in candidates) {
        if (![manager createDirectoryAtPath:path withIntermediateDirectories:YES attributes:nil error:NULL]) {
            continue;
        }
        NSString *probe = [path stringByAppendingPathComponent:@".rootshift-write-test"];
        if ([@"ok" writeToFile:probe atomically:YES encoding:NSUTF8StringEncoding error:NULL]) {
            [manager removeItemAtPath:probe error:NULL];
            return path;
        }
    }
    return nil;
}

- (BOOL)axs_rootshift_isBusy {
    @synchronized (self) {
        return _busy;
    }
}

- (void)axs_rootshift_runArguments:(NSArray<NSString *> *)arguments
                        completion:(AxsRootShiftRunnerCompletion)completion {
    NSString *python = [AxsRootShiftRunner axs_rootshift_pythonPath];
    NSString *engine = [AxsRootShiftRunner axs_rootshift_enginePath];
    NSFileManager *manager = [NSFileManager defaultManager];

    if (!python.length || ![manager isExecutableFileAtPath:python]) {
        axs_rootshift_finish(completion, 127,
            @"未检测到 python3。请先在 Sileo 安装 Procursus 的 Python 3 包，再回到此面板重试。", 0);
        return;
    }
    if (!engine.length || ![manager fileExistsAtPath:engine]) {
        axs_rootshift_finish(completion, 127,
            [NSString stringWithFormat:@"找不到转换引擎：%@", engine ?: @"r2r.py"], 0);
        return;
    }

    @synchronized (self) {
        if (_busy) {
            axs_rootshift_finish(completion, -1, @"已有任务在运行，请等待完成。", 0);
            return;
        }
        _busy = YES;
    }

    NSString *script = engine;
    NSArray<NSString *> *all = [@[script] arrayByAddingObjectsFromArray:arguments ?: @[]];
    NSDate *started = [NSDate date];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        int status = -1;
        NSString *output = axs_rootshift_execute(python, all, &status);
        NSTimeInterval elapsed = -started.timeIntervalSinceNow;

        @synchronized (self) {
            self->_busy = NO;
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            if (completion) completion(status, output, elapsed);
        });
    });
}

@end
