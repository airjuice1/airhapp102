#import "SystemProxy.h"
#import <Security/Authorization.h>
#import <SystemConfiguration/SystemConfiguration.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static NSString *const ProxyHost = @"127.0.0.1";

static BOOL fail(NSString **reason, NSString *message) {
    if (reason) *reason = message;
    return NO;
}

static NSSet<NSString *> *primaryServices(void) {
    NSMutableSet<NSString *> *services = [NSMutableSet set];
    for (NSString *key in @[@"State:/Network/Global/IPv4", @"State:/Network/Global/IPv6"]) {
        NSDictionary *state = CFBridgingRelease(SCDynamicStoreCopyValue(NULL, (__bridge CFStringRef)key));
        NSString *identifier = state[(__bridge NSString *)kSCDynamicStorePropNetPrimaryService];
        if (identifier.length) [services addObject:identifier];
    }
    return services;
}

static SCNetworkProtocolRef copyProxyProtocol(SCPreferencesRef preferences, NSString *identifier) {
    SCNetworkServiceRef service = SCNetworkServiceCopy(preferences, (__bridge CFStringRef)identifier);
    if (!service) return NULL;
    SCNetworkProtocolRef protocol = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeProxies);
    CFRelease(service);
    return protocol;
}

static NSDictionary *valuesForKeys(NSDictionary *configuration, NSArray<NSString *> *keys) {
    NSMutableDictionary *values = [NSMutableDictionary dictionary];
    for (NSString *key in keys) {
        if (configuration[key]) values[key] = configuration[key];
    }
    return values;
}

@implementation SystemProxy {
    NSURL *_directory;
    NSURL *_backupURL;
    NSDictionary *_http;
    NSDictionary *_https;
    NSArray<NSDictionary *> *_groups;
    AuthorizationRef _authorization;
    int _lock;
}

- (instancetype)initWithDirectory:(NSURL *)directory port:(NSInteger)port {
    self = [super init];
    if (self) {
        _directory = directory;
        _backupURL = [directory URLByAppendingPathComponent:@"system-proxy-backup.plist"];
        _lock = -1;
        _http = @{@"HTTPEnable": @1, @"HTTPProxy": ProxyHost, @"HTTPPort": @(port)};
        _https = @{@"HTTPSEnable": @1, @"HTTPSProxy": ProxyHost, @"HTTPSPort": @(port)};
        _groups = @[_http, _https, @{@"ProxyAutoConfigEnable": @0},
                    @{@"ProxyAutoDiscoveryEnable": @0}, @{@"SOCKSEnable": @0}];
    }
    return self;
}

- (void)dealloc {
    if (_lock != -1) close(_lock);
    if (_authorization) AuthorizationFree(_authorization, kAuthorizationFlagDefaults);
}

- (BOOL)hasBackup {
    return [NSFileManager.defaultManager fileExistsAtPath:_backupURL.path];
}

- (BOOL)isEffective {
    if (!self.hasBackup) return NO;
    NSDictionary *settings = CFBridgingRelease(SCDynamicStoreCopyProxies(NULL));
    return [valuesForKeys(settings, _http.allKeys) isEqualToDictionary:_http] &&
           [valuesForKeys(settings, _https.allKeys) isEqualToDictionary:_https] &&
           ![settings[@"ProxyAutoConfigEnable"] boolValue] &&
           ![settings[@"ProxyAutoDiscoveryEnable"] boolValue] && ![settings[@"SOCKSEnable"] boolValue];
}

- (BOOL)lockBackup:(NSString **)reason {
    if (_lock != -1) return YES;
    if (![NSFileManager.defaultManager createDirectoryAtURL:_directory withIntermediateDirectories:YES
                                                  attributes:@{NSFilePosixPermissions: @0700} error:NULL] ||
        chmod(_directory.fileSystemRepresentation, 0700) != 0) {
        return fail(reason, @"Не удалось открыть папку для резервной копии прокси.");
    }
    NSURL *lockURL = [_directory URLByAppendingPathComponent:@"system-proxy.lock"];
    int descriptor = open(lockURL.fileSystemRepresentation, O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_RDWR, 0600);
    if (descriptor < 0) return fail(reason, @"Не удалось открыть файл блокировки прокси.");
    if (flock(descriptor, LOCK_EX | LOCK_NB) != 0) {
        close(descriptor);
        return fail(reason, @"Системным прокси управляет другой экземпляр airhapp102.");
    }
    _lock = descriptor;
    return YES;
}

- (void)unlockBackup {
    if (_lock != -1) close(_lock);
    _lock = -1;
}

- (SCPreferencesRef)copyLockedPreferences:(NSString **)reason CF_RETURNS_RETAINED {
    if (!_authorization &&
        AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults,
                            &_authorization) != errAuthorizationSuccess) {
        fail(reason, @"Не удалось запросить разрешение на изменение сети.");
        return NULL;
    }
    SCPreferencesRef preferences = SCPreferencesCreateWithAuthorization(NULL, CFSTR("airhapp102"), NULL, _authorization);
    if (preferences && SCPreferencesLock(preferences, false)) return preferences;
    if (preferences) CFRelease(preferences);
    fail(reason, @"Не удалось получить доступ к настройкам сети. Проверьте разрешение macOS и повторите.");
    return NULL;
}

- (BOOL)enable:(NSString **)reason {
    if (![self lockBackup:reason]) return NO;
    if (self.hasBackup) {
        return fail(reason, @"Сначала восстановите прежние настройки прокси.");
    }
    SCPreferencesRef preferences = [self copyLockedPreferences:reason];
    if (!preferences) {
        [self unlockBackup];
        return NO;
    }
    BOOL enabled = [self enableInPreferences:preferences reason:reason];
    SCPreferencesUnlock(preferences);
    CFRelease(preferences);
    if (!enabled && !self.hasBackup) [self unlockBackup];
    return enabled;
}

- (BOOL)enableInPreferences:(SCPreferencesRef)preferences reason:(NSString **)reason {
    NSSet<NSString *> *services = primaryServices();
    if (!services.count) return fail(reason, @"Не найдено активное сетевое подключение.");

    NSMutableDictionary *original = [NSMutableDictionary dictionary];
    for (NSString *identifier in services) {
        SCNetworkProtocolRef protocol = copyProxyProtocol(preferences, identifier);
        if (!protocol) return fail(reason, @"Активное подключение не поддерживает настройку прокси.");
        NSDictionary *current = (__bridge NSDictionary *)SCNetworkProtocolGetConfiguration(protocol);
        NSMutableDictionary *updated = [current mutableCopy] ?: [NSMutableDictionary dictionary];
        NSMutableDictionary *snapshot = [NSMutableDictionary dictionary];
        for (NSDictionary *group in _groups) {
            [snapshot addEntriesFromDictionary:valuesForKeys(current, group.allKeys)];
            [updated addEntriesFromDictionary:group];
        }
        BOOL wasEnabled = SCNetworkProtocolGetEnabled(protocol);
        BOOL staged = SCNetworkProtocolSetConfiguration(protocol, (__bridge CFDictionaryRef)updated) &&
                      (wasEnabled || SCNetworkProtocolSetEnabled(protocol, true));
        CFRelease(protocol);
        if (!staged) return fail(reason, @"Не удалось подготовить настройки прокси.");
        original[identifier] = @{@"values": snapshot, @"enabled": @(wasEnabled)};
    }
    if (![original writeToURL:_backupURL atomically:YES] ||
        chmod(_backupURL.fileSystemRepresentation, 0600) != 0) {
        return fail(reason, @"Не удалось сохранить прежние настройки прокси.");
    }
    if (!SCPreferencesCommitChanges(preferences) || !SCPreferencesApplyChanges(preferences)) {
        return fail(reason, @"macOS не применила настройки системного прокси.");
    }
    return YES;
}

- (BOOL)restore:(NSString **)reason {
    if (!self.hasBackup) return YES;
    if (![self lockBackup:reason]) return NO;
    // Another instance may have restored its settings before releasing the lock.
    if (!self.hasBackup) {
        [self unlockBackup];
        return YES;
    }
    NSDictionary *backup = [NSDictionary dictionaryWithContentsOfURL:_backupURL];
    if (!backup.count) return fail(reason, @"Резервная копия прокси недоступна. Проверьте настройки сети вручную.");
    SCPreferencesRef preferences = [self copyLockedPreferences:reason];
    if (!preferences) return NO;
    BOOL restored = [self restoreBackup:backup preferences:preferences reason:reason];
    SCPreferencesUnlock(preferences);
    CFRelease(preferences);
    if (!restored) return NO;
    if (![NSFileManager.defaultManager removeItemAtURL:_backupURL error:NULL]) {
        return fail(reason, @"Настройки восстановлены, но не удалось удалить резервную копию.");
    }
    [self unlockBackup];
    return YES;
}

- (BOOL)restoreBackup:(NSDictionary *)backup preferences:(SCPreferencesRef)preferences reason:(NSString **)reason {
    for (NSString *identifier in backup) {
        NSDictionary *entry = backup[identifier];
        if (![entry isKindOfClass:NSDictionary.class] || ![entry[@"values"] isKindOfClass:NSDictionary.class] ||
            ![entry[@"enabled"] isKindOfClass:NSNumber.class]) {
            return fail(reason, @"Резервная копия настроек прокси повреждена.");
        }
        SCNetworkProtocolRef protocol = copyProxyProtocol(preferences, identifier);
        if (!protocol) continue;
        NSDictionary *current = (__bridge NSDictionary *)SCNetworkProtocolGetConfiguration(protocol);
        NSMutableDictionary *restored = [current mutableCopy] ?: [NSMutableDictionary dictionary];
        BOOL matchesAll = YES;
        for (NSDictionary *group in _groups) {
            NSArray<NSString *> *keys = group.allKeys;
            if (![valuesForKeys(current, keys) isEqualToDictionary:group]) {
                matchesAll = NO;
                continue;
            }
            [restored removeObjectsForKeys:keys];
            [restored addEntriesFromDictionary:valuesForKeys(entry[@"values"], keys)];
        }
        BOOL staged = ([restored isEqualToDictionary:current ?: @{}] ||
                       SCNetworkProtocolSetConfiguration(protocol, restored.count ? (__bridge CFDictionaryRef)restored : NULL)) &&
                      (!matchesAll || [entry[@"enabled"] boolValue] || SCNetworkProtocolSetEnabled(protocol, false));
        CFRelease(protocol);
        if (!staged) return fail(reason, @"Не удалось подготовить восстановление системного прокси.");
    }
    if (!SCPreferencesCommitChanges(preferences) || !SCPreferencesApplyChanges(preferences)) {
        return fail(reason, @"macOS не применила прежние настройки прокси. Повторите восстановление.");
    }
    return YES;
}

@end
