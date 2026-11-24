#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <dispatch/dispatch.h>

static int cpqa_auth_error(NSError *error) {
    if (![error.domain isEqualToString:LAErrorDomain]) return 1;
    switch (error.code) {
        case LAErrorUserCancel:
        case LAErrorAppCancel:
        case LAErrorSystemCancel:
        case LAErrorUserFallback:
            return 2;
        case LAErrorAuthenticationFailed:
            return 3;
        default:
            return 1;
    }
}

int cpqa_macos_check_verification(void) {
    @autoreleasepool {
        LAContext *context = [[LAContext alloc] init];
        NSError *error = nil;
        BOOL available = [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&error];
        [context invalidate];
        return available ? 0 : cpqa_auth_error(error);
    }
}

int cpqa_macos_confirm(const char *message) {
    @autoreleasepool {
        if (!message) return 1;
        NSString *reason = [NSString stringWithUTF8String:message];
        if (!reason.length) return 1;
        // Never reuse a context or an earlier Touch ID authentication for a new request.
        LAContext *context = [[LAContext alloc] init];
        context.touchIDAuthenticationAllowableReuseDuration = 0;
        NSError *error = nil;
        if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&error]) {
            [context invalidate];
            return cpqa_auth_error(error);
        }
        dispatch_semaphore_t completed = dispatch_semaphore_create(0);
        __block int status = 1;
        [context evaluatePolicy:LAPolicyDeviceOwnerAuthentication localizedReason:reason
                          reply:^(BOOL success, NSError *failure) {
            status = success ? 0 : cpqa_auth_error(failure);
            dispatch_semaphore_signal(completed);
        }];
        // The LocalAuthentication reply runs on a private queue, including when
        // the caller is Safari's native extension. Do not block that reply queue.
        long timedOut = dispatch_semaphore_wait(completed,
            dispatch_time(DISPATCH_TIME_NOW, 120 * NSEC_PER_SEC));
        [context invalidate];
        return timedOut ? 4 : status;
    }
}
