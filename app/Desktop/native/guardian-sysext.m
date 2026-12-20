// libguardian-sysext: submits OSSystemExtensionRequest activation or deactivation for Guardian's
// Endpoint Security extension and prints the outcome as one JSON object (P11.09).
//
// It is built as Guardian.app/Contents/Frameworks/libguardian-sysext.dylib and called through
// bun:ffi by `Guardian sysext activate|deactivate BUNDLE_ID [TIMEOUT_SECONDS]`, so the request
// comes from the app's main executable. That matters twice over: the SystemExtensions framework
// looks for the extension in the requesting process's main bundle, and AMFI only honours the
// restricted com.apple.developer.system-extension.install entitlement on a bundle's main
// executable, which is the only code an embedded provisioning profile can cover. A separate tool
// in Contents/MacOS is killed at launch with "No matching profile found".
//
// guardian_sysext_run never returns: it parks the main thread in dispatch_main and exits the
// process with 0 activated, deactivated or awaiting the user's approval, 1 failed, 2 usage,
// 3 timed out. A request awaiting approval stays pending in sysextd after the process exits.
// Building with -DGUARDIAN_SYSEXT_TOOL adds a main() for tests that run it unsigned.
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

__attribute__((visibility("default")))
int guardian_sysext_run(const char *action, const char *bundleId, double timeout) {
  @autoreleasepool {
    if (action == NULL || bundleId == NULL || (strcmp(action, "activate") != 0 && strcmp(action, "deactivate") != 0)) {
      fprintf(stderr, "usage: Guardian sysext activate|deactivate BUNDLE_ID [TIMEOUT_SECONDS]\n");
      exit(2);
    }
    BOOL activate = strcmp(action, "activate") == 0;
    NSString *identifier = [NSString stringWithUTF8String:bundleId];
    if (!(timeout > 0))
      timeout = 30;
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

#ifdef GUARDIAN_SYSEXT_TOOL
int main(int argc, const char *argv[]) {
  return guardian_sysext_run(argc > 1 ? argv[1] : NULL, argc > 2 ? argv[2] : NULL, argc > 3 ? atof(argv[3]) : 30);
}
#endif
