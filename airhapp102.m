#import <AppKit/AppKit.h>
#include <arpa/inet.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static NSString *const ProxyURL = @"http://127.0.0.1:17890";
static NSString *const CheckURL = @"https://example.com/";
static const int ProxyPort = 17890;

static BOOL matches(NSString *value, NSString *pattern) {
    return [value rangeOfString:pattern options:NSRegularExpressionSearch].location != NSNotFound;
}

static BOOL validKey(NSString *value, NSUInteger length) {
    if (!value.length || !matches(value, @"^[A-Za-z0-9_-]+$")) return NO;
    NSMutableString *base64 = [[value stringByReplacingOccurrencesOfString:@"-" withString:@"+"] mutableCopy];
    [base64 replaceOccurrencesOfString:@"_" withString:@"/" options:0 range:NSMakeRange(0, base64.length)];
    while (base64.length % 4) [base64 appendString:@"="];
    return [[NSData alloc] initWithBase64EncodedString:base64 options:0].length == length;
}

static NSDictionary *invalid(NSString **reason, NSString *message) {
    if (reason) *reason = message;
    return nil;
}

static NSDictionary *profileFromLink(NSString *input, NSString **reason) {
    NSString *link = [input stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if ([link hasPrefix:@"vless\\://"]) {
        link = [@"vless://" stringByAppendingString:[link substringFromIndex:9]];
    }
    if (link.length > 16384 || [link rangeOfCharacterFromSet:NSCharacterSet.whitespaceAndNewlineCharacterSet].location != NSNotFound) {
        return invalid(reason, @"Вставьте одну VLESS-ссылку целиком.");
    }
    NSURLComponents *url = [NSURLComponents componentsWithString:link];
    NSUUID *identifier = [[NSUUID alloc] initWithUUIDString:url.user ?: @""];
    if (![url.scheme isEqualToString:@"vless"] || !url.host.length || !identifier ||
        url.port.integerValue < 1 || url.port.integerValue > 65535 || url.password || url.path.length) {
        return invalid(reason, @"Проверьте адрес, порт и UUID в VLESS-ссылке.");
    }
    NSSet *supported = [NSSet setWithArray:@[@"type", @"security", @"encryption", @"extra", @"flow",
        @"fp", @"host", @"mode", @"path", @"pbk", @"pqv", @"sid", @"sni", @"spx",
        @"support-x25519mlkem768", @"x_padding_bytes"]];
    NSMutableDictionary<NSString *, NSString *> *query = [NSMutableDictionary dictionary];
    for (NSURLQueryItem *item in url.queryItems) {
        if (![supported containsObject:item.name] || query[item.name] || !item.value) {
            return invalid(reason, @"В ссылке есть повторяющийся или неподдерживаемый параметр.");
        }
        query[item.name] = item.value;
    }
    if (![query[@"type"] isEqualToString:@"xhttp"] || ![query[@"security"] isEqualToString:@"reality"] ||
        ![(query[@"encryption"] ?: @"none") isEqualToString:@"none"] || query[@"flow"].length) {
        return invalid(reason, @"Поддерживается VLESS + XHTTP + REALITY с encryption=none.");
    }
    NSString *fingerprint = query[@"fp"] ?: @"chrome";
    if (![@[@"chrome", @"firefox", @"safari"] containsObject:fingerprint] ||
        ![(query[@"support-x25519mlkem768"] ?: @"true") isEqualToString:@"true"]) {
        return invalid(reason, @"Для REALITY нужен профиль Chrome, Firefox или Safari с ML-KEM.");
    }
    NSString *shortID = query[@"sid"] ?: @"";
    if (!validKey(query[@"pbk"], 32) || !matches(shortID, @"^(?:[0-9a-fA-F]{2}){0,8}$")) {
        return invalid(reason, @"Проверьте ключ и короткий идентификатор REALITY.");
    }
    NSMutableDictionary *reality = [@{@"fingerprint": fingerprint, @"serverName": query[@"sni"].length ? query[@"sni"] : url.host,
        @"password": query[@"pbk"], @"shortId": shortID} mutableCopy];
    if (query[@"pqv"].length) {
        if (!validKey(query[@"pqv"], 1952)) return invalid(reason, @"Проверьте ключ ML-DSA-65.");
        reality[@"mldsa65Verify"] = query[@"pqv"];
    }
    if (query[@"spx"].length) reality[@"spiderX"] = query[@"spx"];

    NSDictionary *extra = @{};
    if (query[@"extra"].length) {
        id parsed = [NSJSONSerialization JSONObjectWithData:[query[@"extra"] dataUsingEncoding:NSUTF8StringEncoding]
                                                   options:0 error:NULL];
        if (![parsed isKindOfClass:NSDictionary.class]) return invalid(reason, @"Проверьте JSON в XHTTP extra.");
        extra = parsed;
        for (NSString *key in extra) {
            if (![@[@"mode", @"xPaddingBytes"] containsObject:key]) {
                return invalid(reason, @"В XHTTP extra поддерживаются mode и xPaddingBytes.");
            }
        }
    }
    id mode = extra[@"mode"] ?: query[@"mode"] ?: @"auto";
    if (![@[@"auto", @"packet-up", @"stream-up", @"stream-one"] containsObject:mode] ||
        (query[@"mode"] && ![query[@"mode"] isEqual:mode])) {
        return invalid(reason, @"Проверьте режим XHTTP.");
    }
    NSMutableDictionary *xhttp = [@{@"mode":mode, @"path":query[@"path"].length ? query[@"path"] : @"/"} mutableCopy];
    if (query[@"host"].length) xhttp[@"host"] = query[@"host"];
    id padding = extra[@"xPaddingBytes"] ?: query[@"x_padding_bytes"];
    if (padding) {
        if (![padding isKindOfClass:NSString.class] || !matches(padding, @"^[0-9]{1,8}-[0-9]{1,8}$") ||
            (query[@"x_padding_bytes"] && ![padding isEqual:query[@"x_padding_bytes"]])) {
            return invalid(reason, @"Проверьте диапазон заполнения XHTTP.");
        }
        NSArray<NSString *> *limits = [padding componentsSeparatedByString:@"-"];
        if (limits[0].integerValue > limits[1].integerValue ||
            (!limits[0].integerValue && limits[1].integerValue)) {
            return invalid(reason, @"Проверьте границы заполнения XHTTP.");
        }
        xhttp[@"xPaddingBytes"] = padding;
    }

    NSDictionary *config = @{
        @"log": @{@"loglevel": @"warning"},
        @"inbounds": @[@{@"listen": @"127.0.0.1", @"port": @(ProxyPort), @"protocol": @"http", @"settings": @{}}],
        @"outbounds": @[@{
            @"protocol": @"vless",
            @"settings": @{@"address": url.host, @"port": url.port, @"id": identifier.UUIDString.lowercaseString,
                           @"encryption": @"none"},
            @"streamSettings": @{@"network": @"xhttp", @"security": @"reality",
                                 @"xhttpSettings": xhttp, @"realitySettings": reality}
        }]
    };
    NSString *label = [url.fragment stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!label.length) label = [NSString stringWithFormat:@"%@:%@", url.host, url.port];
    return @{@"link": link, @"label": label, @"config": config};
}

static BOOL proxyIsListening(void) {
    int descriptor = socket(AF_INET, SOCK_STREAM, 0);
    if (descriptor < 0) return NO;
    struct sockaddr_in address = {.sin_len = sizeof(address), .sin_family = AF_INET,
        .sin_port = htons(ProxyPort), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    BOOL listening = connect(descriptor, (struct sockaddr *)&address, sizeof(address)) == 0;
    close(descriptor);
    return listening;
}

@interface Client : NSObject <NSApplicationDelegate, NSWindowDelegate>
@property (strong) NSWindow *window;
@property (strong) NSTextField *name;
@property (strong) NSTextField *status;
@property (strong) NSButton *add;
@property (strong) NSButton *connect;
@property (strong) NSButton *browser;
@property (strong) NSURL *directory;
@property (strong) NSURL *savedLink;
@property (strong) NSDictionary *profile;
@property (strong) NSTask *core;
@property (strong) NSTask *probe;
@end

@implementation Client

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    NSFileManager *files = NSFileManager.defaultManager;
    self.directory = [[files URLsForDirectory:NSApplicationSupportDirectory inDomains:NSUserDomainMask].firstObject
                      URLByAppendingPathComponent:@"Mojave Proxy" isDirectory:YES];
    self.savedLink = [self.directory URLByAppendingPathComponent:@"connection.txt"];
    NSString *saved = [NSString stringWithContentsOfURL:self.savedLink encoding:NSUTF8StringEncoding error:NULL];
    if (saved) self.profile = profileFromLink(saved, NULL);

    NSRect bounds = NSMakeRect(0, 0, 520, 151);
    self.window = [[NSWindow alloc] initWithContentRect:bounds
        styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable
        backing:NSBackingStoreBuffered defer:NO];
    self.window.title = @"airhapp102";
    self.window.delegate = self;
    self.window.releasedWhenClosed = NO;

    self.name = [NSTextField labelWithString:self.profile[@"label"] ?: @"Добавьте подключение"];
    self.name.font = [NSFont boldSystemFontOfSize:19];
    self.name.lineBreakMode = NSLineBreakByTruncatingTail;
    self.name.frame = NSMakeRect(22, 104, 476, 26);
    [self.window.contentView addSubview:self.name];
    self.status = [NSTextField wrappingLabelWithString:saved && !self.profile ?
        @"Не удалось прочитать сохранённую ссылку. Добавьте её заново." : @"Отключено."];
    self.status.frame = NSMakeRect(22, 59, 476, 40);
    [self.window.contentView addSubview:self.status];

    self.add = [self button:self.profile ? @"Заменить ссылку" : @"Добавить" action:@selector(addProfile:) x:18 width:151];
    self.connect = [self button:@"Подключить" action:@selector(toggle:) x:174 width:148];
    self.browser = [self button:@"Открыть браузер" action:@selector(openBrowser:) x:328 width:174];
    self.connect.enabled = self.profile != nil;
    self.browser.enabled = NO;

    NSMenu *menu = [[NSMenu alloc] init];
    NSMenuItem *appItem = [[NSMenuItem alloc] init];
    [menu addItem:appItem];
    NSMenu *appMenu = [[NSMenu alloc] init];
    [appMenu addItemWithTitle:@"Выйти из airhapp102" action:@selector(terminate:) keyEquivalent:@"q"];
    appItem.submenu = appMenu;
    NSMenuItem *editItem = [[NSMenuItem alloc] init];
    NSMenu *editMenu = [[NSMenu alloc] initWithTitle:@"Правка"];
    [editMenu addItemWithTitle:@"Вставить" action:@selector(paste:) keyEquivalent:@"v"];
    [editMenu addItemWithTitle:@"Выбрать всё" action:@selector(selectAll:) keyEquivalent:@"a"];
    editItem.submenu = editMenu;
    [menu addItem:editItem];
    NSApp.mainMenu = menu;
    [self.window center];
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (NSButton *)button:(NSString *)title action:(SEL)action x:(CGFloat)x width:(CGFloat)width {
    NSButton *button = [NSButton buttonWithTitle:title target:self action:action];
    button.frame = NSMakeRect(x, 19, width, 30);
    [self.window.contentView addSubview:button];
    return button;
}

- (void)alert:(NSString *)message {
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = message;
    [alert runModal];
}

- (void)addProfile:(id)sender {
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = @"Добавить VLESS-подключение";
    alert.informativeText = @"Скопируйте ссылку целиком и нажмите «Импортировать из буфера».";
    NSSecureTextField *field = [[NSSecureTextField alloc] initWithFrame:NSMakeRect(0, 0, 390, 24)];
    alert.accessoryView = field;
    [alert addButtonWithTitle:@"Импортировать из буфера"];
    [alert addButtonWithTitle:@"Сохранить введённую"];
    [alert addButtonWithTitle:@"Отмена"];
    alert.window.initialFirstResponder = field;
    NSModalResponse response = [alert runModal];
    NSString *link;
    if (response == NSAlertFirstButtonReturn) {
        link = [NSPasteboard.generalPasteboard stringForType:NSPasteboardTypeString];
        if (!link.length) {
            [self alert:@"В буфере обмена нет текста. Скопируйте VLESS-ссылку целиком."];
            return;
        }
    } else if (response == NSAlertSecondButtonReturn) {
        link = field.stringValue;
    } else {
        return;
    }
    NSString *reason = nil;
    NSDictionary *profile = profileFromLink(link, &reason);
    if (!profile) {
        [self alert:reason];
        return;
    }
    NSFileManager *files = NSFileManager.defaultManager;
    if (![files createDirectoryAtURL:self.directory withIntermediateDirectories:YES
                          attributes:@{NSFilePosixPermissions: @0700} error:NULL] ||
        chmod(self.directory.fileSystemRepresentation, 0700) != 0 ||
        ![profile[@"link"] writeToURL:self.savedLink atomically:YES encoding:NSUTF8StringEncoding error:NULL]) {
        [self alert:@"Не удалось сохранить ссылку."];
        return;
    }
    chmod(self.savedLink.fileSystemRepresentation, 0600);
    self.profile = profile;
    self.name.stringValue = profile[@"label"];
    self.add.title = @"Заменить ссылку";
    self.connect.enabled = YES;
    self.status.stringValue = @"Отключено.";
}

- (void)toggle:(id)sender {
    if (self.core) {
        [self stop:@"Отключено."];
        return;
    }
    if (proxyIsListening()) {
        self.status.stringValue = @"Порт 17890 уже занят.";
        return;
    }
    NSURL *executable = [NSBundle.mainBundle URLForResource:@"xray" withExtension:nil];
    NSData *configuration = [NSJSONSerialization dataWithJSONObject:self.profile[@"config"] options:0 error:NULL];
    if (!executable || !configuration) {
        self.status.stringValue = @"Ядро Xray или конфигурация недоступны.";
        return;
    }
    self.status.stringValue = @"Запуск Xray…";
    NSTask *task = [[NSTask alloc] init];
    NSPipe *input = [NSPipe pipe];
    task.executableURL = executable;
    task.arguments = @[@"run", @"-config", @"stdin:"];
    task.standardInput = input;
    task.standardOutput = NSFileHandle.fileHandleWithNullDevice;
    task.standardError = NSFileHandle.fileHandleWithNullDevice;
    __weak Client *client = self;
    task.terminationHandler = ^(NSTask *ended) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (client.core == ended) [client stop:@"Xray завершился. Проверьте профиль и подключитесь снова."];
        });
    };
    if (![task launchAndReturnError:NULL]) {
        self.status.stringValue = @"Не удалось запустить Xray.";
        return;
    }
    self.core = task;
    self.add.enabled = NO;
    self.connect.title = @"Отключить";
    NSFileHandle *writer = input.fileHandleForWriting;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @try {
            [writer writeData:configuration];
        } @catch (NSException *exception) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (client.core == task) [client stop:@"Не удалось передать профиль в Xray."];
            });
        } @finally {
            [writer closeFile];
        }
    });
    [self waitForProxy:task attempts:50];
}

- (void)waitForProxy:(NSTask *)task attempts:(NSUInteger)attempts {
    if (self.core != task) return;
    if (proxyIsListening() && task.isRunning) {
        [self checkHTTPS:task];
        return;
    }
    if (!attempts) {
        [self stop:@"Xray не запустил прокси."];
        return;
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        [self waitForProxy:task attempts:attempts - 1];
    });
}

- (void)checkHTTPS:(NSTask *)task {
    self.status.stringValue = @"Проверка HTTPS через сервер…";
    NSTask *curl = [[NSTask alloc] init];
    NSPipe *output = [NSPipe pipe];
    curl.executableURL = [NSURL fileURLWithPath:@"/usr/bin/curl"];
    curl.arguments = @[@"-q", @"--proxy", ProxyURL, @"--noproxy", @"", @"--silent",
        @"--output", @"/dev/null", @"--write-out", @"%{http_code}",
        @"--connect-timeout", @"4", @"--max-time", @"8", CheckURL];
    curl.standardOutput = output;
    curl.standardError = NSFileHandle.fileHandleWithNullDevice;
    __weak Client *client = self;
    curl.terminationHandler = ^(NSTask *ended) {
        NSData *data = [output.fileHandleForReading readDataToEndOfFile];
        NSString *code = [[NSString alloc] initWithData:data encoding:NSASCIIStringEncoding];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (client.core != task || client.probe != ended) return;
            client.probe = nil;
            if (ended.terminationStatus == 0 && [code isEqualToString:@"200"] && task.isRunning) {
                client.status.stringValue = @"Подключено · 127.0.0.1:17890";
                client.browser.enabled = YES;
            } else {
                [client stop:@"HTTPS через сервер недоступен. Проверьте ссылку и сеть."];
            }
        });
    };
    self.probe = curl;
    if (![curl launchAndReturnError:NULL]) [self stop:@"Не удалось запустить проверку HTTPS."];
}

- (void)stop:(NSString *)status {
    NSTask *probe = self.probe;
    NSTask *core = self.core;
    self.probe = nil;
    self.core = nil;
    if (probe.isRunning) [probe terminate];
    if (core.isRunning) [core terminate];
    self.add.enabled = YES;
    self.connect.title = @"Подключить";
    self.browser.enabled = NO;
    self.status.stringValue = status;
}

- (void)openBrowser:(id)sender {
    NSFileManager *files = NSFileManager.defaultManager;
    NSArray<NSString *> *browsers = @[@"Google Chrome", @"Chromium", @"Firefox"];
    for (NSURL *applications in [files URLsForDirectory:NSApplicationDirectory inDomains:NSLocalDomainMask | NSUserDomainMask]) {
        for (NSString *name in browsers) {
            BOOL firefox = [name isEqualToString:@"Firefox"];
            NSURL *bundle = [applications URLByAppendingPathComponent:[name stringByAppendingString:@".app"]];
            NSURL *executable = [[bundle URLByAppendingPathComponent:@"Contents/MacOS"] URLByAppendingPathComponent:firefox ? @"firefox" : name];
            if (![files isExecutableFileAtPath:executable.path]) continue;
            NSURL *profile = [self.directory URLByAppendingPathComponent:[@"Browser-" stringByAppendingString:firefox ? @"firefox" : name]];
            if (![files createDirectoryAtURL:profile withIntermediateDirectories:YES
                                  attributes:@{NSFilePosixPermissions: @0700} error:NULL]) {
                [self alert:@"Не удалось создать профиль браузера."];
                return;
            }
            NSArray *arguments;
            if (firefox) {
                NSString *prefs = @"user_pref(\"network.proxy.type\", 1);\n"
                    "user_pref(\"network.proxy.http\", \"127.0.0.1\");\n"
                    "user_pref(\"network.proxy.http_port\", 17890);\n"
                    "user_pref(\"network.proxy.ssl\", \"127.0.0.1\");\n"
                    "user_pref(\"network.proxy.ssl_port\", 17890);\n"
                    "user_pref(\"network.proxy.no_proxies_on\", \"\");\n"
                    "user_pref(\"network.http.http3.enable\", false);\n";
                if (![prefs writeToURL:[profile URLByAppendingPathComponent:@"user.js"] atomically:YES
                             encoding:NSUTF8StringEncoding error:NULL]) {
                    [self alert:@"Не удалось настроить прокси Firefox."];
                    return;
                }
                arguments = @[@"-no-remote", @"-profile", profile.path, CheckURL];
            } else {
                arguments = @[[@"--user-data-dir=" stringByAppendingString:profile.path],
                    [@"--proxy-server=" stringByAppendingString:ProxyURL], @"--disable-quic", @"--no-first-run", CheckURL];
            }
            NSTask *browser = [[NSTask alloc] init];
            browser.executableURL = executable;
            browser.arguments = arguments;
            browser.standardOutput = NSFileHandle.fileHandleWithNullDevice;
            browser.standardError = NSFileHandle.fileHandleWithNullDevice;
            if (![browser launchAndReturnError:NULL]) [self alert:@"Не удалось запустить браузер."];
            return;
        }
    }
    [self alert:@"Установите Chrome, Chromium или Firefox, либо укажите в браузере HTTP-прокси 127.0.0.1:17890."];
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    return YES;
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    [self stop:@"Отключено."];
}

@end

int main(void) {
    @autoreleasepool {
        signal(SIGPIPE, SIG_IGN);
        NSApplication *application = NSApplication.sharedApplication;
        __attribute__((objc_precise_lifetime)) Client *client = [[Client alloc] init];
        application.delegate = client;
        [application setActivationPolicy:NSApplicationActivationPolicyRegular];
        [application run];
    }
    return 0;
}
