#import <Foundation/Foundation.h>

@interface SystemProxy : NSObject

- (instancetype)initWithDirectory:(NSURL *)directory port:(NSInteger)port;
@property (nonatomic, readonly) BOOL hasBackup;
@property (nonatomic, readonly) BOOL isEffective;
- (BOOL)enable:(NSString **)reason;
- (BOOL)restore:(NSString **)reason;

@end
