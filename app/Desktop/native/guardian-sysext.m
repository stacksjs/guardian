// libguardian-sysext: submits OSSystemExtensionRequest activation or deactivation for Guardian's
// Endpoint Security extension and reports the outcome as one JSON object (P11.09).
//
// It is built as Guardian.app/Contents/Frameworks/libguardian-sysext.dylib and called through
// bun:ffi by the agent, which is the app's main executable. That matters twice over: the
// SystemExtensions framework looks for the extension in the requesting process's main bundle, and
// AMFI only honours the restricted com.apple.developer.system-extension.install entitlement on a
// bundle's main executable, which is the only code an embedded provisioning profile can cover. A
// separate tool in Contents/MacOS is killed at launch with "No matching profile found".
//
// Neither function blocks: the request runs on a queue of its own and the agent, which goes on
// serving the window, polls for the outcome. A request awaiting approval stays pending in sysextd.
#import <Foundation/Foundation.h>
#import <SystemExtensions/SystemExtensions.h>

// The latest request and its outcome, touched only on `queue()`.
static OSSystemExtensionRequest *current = nil;
static id<OSSystemExtensionRequestDelegate> delegate = nil;
static NSData *outcome = nil;

static dispatch_queue_t queue(void) {
  static dispatch_queue_t shared;
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    shared = dispatch_queue_create("com.stacksjs.guardian.sysext", DISPATCH_QUEUE_SERIAL);
  });
  return shared;
}

// An earlier request can still answer after a new one was made; only the latest one counts.
static void report(OSSystemExtensionRequest *request, NSDictionary *object) {
  if (request == current)
    outcome = [NSJSONSerialization dataWithJSONObject:object options:0 error:nil];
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
  report(request, @{ @"status" : @"awaiting-approval" });
}

- (void)request:(OSSystemExtensionRequest *)request didFinishWithResult:(OSSystemExtensionRequestResult)result {
  report(request, @{ @"status" : result == OSSystemExtensionRequestWillCompleteAfterReboot ? @"reboot-required" : @"completed" });
}

- (void)request:(OSSystemExtensionRequest *)request didFailWithError:(NSError *)error {
  report(request, @{
    @"status" : @"failed",
    @"domain" : error.domain ?: @"",
    @"code" : @(error.code),
    @"message" : error.localizedDescription ?: @"",
  });
}
@end

// Submit a request to "activate" or "deactivate" the extension. Returns 0, or -1 for arguments it
// does not know.
__attribute__((visibility("default")))
int guardian_sysext_start(const char *action, const char *bundleId) {
  @autoreleasepool {
    if (action == NULL || bundleId == NULL)
      return -1;
    BOOL activate = strcmp(action, "activate") == 0;
    if (!activate && strcmp(action, "deactivate") != 0)
      return -1;
    NSString *identifier = [NSString stringWithUTF8String:bundleId];
    if (identifier.length == 0)
      return -1;
    dispatch_sync(queue(), ^{
      if (delegate == nil)
        delegate = [GuardianSysextDelegate new];
      outcome = nil;
      current = activate
        ? [OSSystemExtensionRequest activationRequestForExtension:identifier queue:queue()]
        : [OSSystemExtensionRequest deactivationRequestForExtension:identifier queue:queue()];
      current.delegate = delegate;
      [[OSSystemExtensionManager sharedManager] submitRequest:current];
    });
    return 0;
  }
}

// Copy the latest request's outcome into `buffer`. Returns its length, 0 while there is none yet,
// or -1 when it does not fit.
__attribute__((visibility("default")))
int guardian_sysext_outcome(char *buffer, int capacity) {
  __block int length = 0;
  dispatch_sync(queue(), ^{
    if (outcome == nil)
      return;
    if (buffer == NULL || outcome.length > (NSUInteger)capacity) {
      length = -1;
      return;
    }
    memcpy(buffer, outcome.bytes, outcome.length);
    length = (int)outcome.length;
  });
  return length;
}
