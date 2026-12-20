// guardian-sysext: submits OSSystemExtensionRequest activation or deactivation for Guardian's
// Endpoint Security extension and prints the outcome as one JSON object (P11.09).
//
//   guardian-sysext activate|deactivate BUNDLE_ID [TIMEOUT_SECONDS]
//
// It lives in Guardian.app/Contents/MacOS, so its main bundle is the app that contains the
// extension, which is what the SystemExtensions framework requires. The agent runs it and shows
// the result. Exit codes: 0 activated, deactivated or awaiting the user's approval, 1 failed,
// 2 usage, 3 timed out. A request awaiting approval stays pending in sysextd after this exits.
#import <Foundation/Foundation.h>
#import <SystemExtensions/SystemExtensions.h>

static void emit(NSDictionary *object, int code) {
  NSData *data = [NSJSONSerialization dataWithJSONObject:object options:0 error:nil];
  fwrite(data.bytes, 1, data.length, stdout);
  fputc('\n', stdout);
  fflush(stdout);
  exit(code);
}

@interface GuardianSysextDelegate : NSObject <OSSystemExtensionRequestDelegate>
@end

@implementation GuardianSysextDelegate
- (OSSystemExtensionReplacementAction)request:(OSSystemExtensionRequest *)request
                  actionForReplacingExtension:(OSSystemExtensionProperties *)existing
                                withExtension:(OSSystemExtensionProperties *)ext {
  // An update of the same extension: always take the version shipped in this app.
  return OSSystemExtensionReplacementActionReplace;
}

- (void)requestNeedsUserApproval:(OSSystemExtensionRequest *)request {
  emit(@{ @"status" : @"awaiting-approval" }, 0);
}

- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result {
  if (result == OSSystemExtensionRequestWillCompleteAfterReboot)
    emit(@{ @"status" : @"reboot-required" }, 0);
  emit(@{ @"status" : @"completed" }, 0);
}

- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
  emit(@{
    @"status" : @"failed",
    @"domain" : error.domain ?: @"",
    @"code" : @(error.code),
    @"message" : error.localizedDescription ?: @"",
  }, 1);
}
@end

int main(int argc, const char *argv[]) {
  @autoreleasepool {
    if (argc < 3 || (strcmp(argv[1], "activate") != 0 && strcmp(argv[1], "deactivate") != 0)) {
      fprintf(stderr, "usage: guardian-sysext activate|deactivate BUNDLE_ID [TIMEOUT_SECONDS]\n");
      return 2;
    }
    BOOL activate = strcmp(argv[1], "activate") == 0;
    NSString *identifier = [NSString stringWithUTF8String:argv[2]];
    double timeout = argc > 3 ? atof(argv[3]) : 30;
    dispatch_queue_t queue = dispatch_get_main_queue();
    OSSystemExtensionRequest *request = activate
      ? [OSSystemExtensionRequest activationRequestForExtension:identifier queue:queue]
      : [OSSystemExtensionRequest deactivationRequestForExtension:identifier queue:queue];
    GuardianSysextDelegate *delegate = [GuardianSysextDelegate new];
    request.delegate = delegate;
    [[OSSystemExtensionManager sharedManager] submitRequest:request];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(timeout * NSEC_PER_SEC)), queue, ^{
      emit(@{ @"status" : @"timeout" }, 3);
    });
    dispatch_main();
  }
}
