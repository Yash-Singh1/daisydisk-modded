#import <Cocoa/Cocoa.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import "Reports.h"

static BOOL DDTypeMatches(const char *actual, const char *expected) {
    if (strcmp(actual, expected) == 0) return YES;
    // Objective-C BOOL is encoded as 'c' on Intel and 'B' on Apple silicon.
    return (strcmp(actual, "c") == 0 && strcmp(expected, "B") == 0) ||
           (strcmp(actual, "B") == 0 && strcmp(expected, "c") == 0);
}

static BOOL DDSignatureMatches(NSMethodSignature *actual, const char *types) {
    NSMethodSignature *expected = [NSMethodSignature signatureWithObjCTypes:types];
    if (!actual || actual.numberOfArguments != expected.numberOfArguments ||
        !DDTypeMatches(actual.methodReturnType, expected.methodReturnType)) return NO;
    for (NSUInteger i = 0; i < expected.numberOfArguments; i++) {
        if (!DDTypeMatches([actual getArgumentTypeAtIndex:i], [expected getArgumentTypeAtIndex:i])) return NO;
    }
    return YES;
}

static Method DDMethod(NSString *className, SEL selector, const char *types) {
    Method method = class_getInstanceMethod(NSClassFromString(className), selector);
    if (!method) return NULL;
    const char *actual = method_getTypeEncoding(method);
    return DDSignatureMatches([NSMethodSignature signatureWithObjCTypes:actual], types) ? method : NULL;
}

// Keep private selectors and their type checks in the adapters.
static id DDObject(id object, NSString *name) {
    SEL selector = NSSelectorFromString(name);
    NSMethodSignature *signature = [object methodSignatureForSelector:selector];
    if (!signature || signature.numberOfArguments != 2 ||
        signature.methodReturnType[0] != '@') return nil;
    return ((id (*)(id, SEL))objc_msgSend)(object, selector);
}

static id DDCurrentReport(void) {
    NSWindow *window = NSApp.mainWindow;
    if (!window || window.attachedSheet) return nil;
    id controller = window.windowController;
    if (![controller isKindOfClass:NSClassFromString(@"MainWindowController")]) return nil;
    id report = DDObject(controller, @"currentPageViewController");
    if (![report isKindOfClass:NSClassFromString(@"ReportPageController")]) return nil;
    return report;
}

static NSString *DDPath(id item) {
    id path = DDObject(item, @"fullPath");
    return [path isKindOfClass:NSString.class] && [path hasPrefix:@"/"] ? path : nil;
}

static NSString *DDCurrentPath(void) {
    return DDImportedReportPath(NSApp.keyWindow) ?: DDPath(DDObject(DDCurrentReport(), @"currentDirectory"));
}

static id DDReportRoot(void) {
    return DDObject(DDObject(DDCurrentReport(), @"currentDirectory"), @"topmostDirectory");
}

static NSString *DDHoveredPath(void);

static void DDCopy(NSString *path) {
    if (![path isKindOfClass:NSString.class] || ![path hasPrefix:@"/"]) { NSBeep(); return; }
    NSPasteboard *pasteboard = NSPasteboard.generalPasteboard;
    [pasteboard clearContents];
    if (![pasteboard setString:path forType:NSPasteboardTypeString]) NSBeep();
}

@interface DDLocalCommands : NSObject <NSMenuItemValidation>
- (void)copyCurrentPath:(id)sender;
- (void)copyFilePath:(NSMenuItem *)sender;
- (void)copyHoveredPath:(id)sender;
- (void)exportScanReport:(id)sender;
- (void)importScanReport:(id)sender;
@end

@implementation DDLocalCommands
- (BOOL)validateMenuItem:(NSMenuItem *)item {
    @try {
        if (item.action == @selector(importScanReport:)) return YES;
        if (item.action == @selector(exportScanReport:)) return DDPath(DDReportRoot()) != nil;
        if (item.action == @selector(copyFilePath:)) return [item.representedObject isKindOfClass:NSString.class];
        if (item.action == @selector(copyHoveredPath:)) return DDHoveredPath() != nil;
        return DDCurrentPath() != nil;
    }
    @catch (NSException *exception) { return NO; }
}
- (void)copyCurrentPath:(id)sender {
    @try {
        DDCopy(DDCurrentPath());
    } @catch (NSException *exception) {
        NSLog(@"DaisyDisk Local: copy path failed: %@", exception.name);
        NSBeep();
    }
}
- (void)copyFilePath:(NSMenuItem *)sender {
    // The path was captured when the context menu opened, before hover changes.
    DDCopy(sender.representedObject);
}
- (void)copyHoveredPath:(id)sender {
    @try { DDCopy(DDHoveredPath()); }
    @catch (NSException *exception) {
        NSLog(@"DaisyDisk Local: hovered path unavailable: %@", exception.name);
        NSBeep();
    }
}
- (void)exportScanReport:(id)sender {
    @try {
        id root = DDReportRoot();
        NSString *path = DDPath(root);
        if (path) DDExportReport(NSApp.mainWindow, root, path);
    } @catch (NSException *exception) {
        NSLog(@"DaisyDisk Local: report root unavailable: %@", exception.name);
        NSBeep();
    }
}
- (void)importScanReport:(id)sender {
    DDImportReport(NSApp.keyWindow);
}
@end

static DDLocalCommands *commands;
static NSMenu *(*originalSummaryMenu)(id, SEL, NSEvent *);
static NSMenu *(*originalPieMenu)(id, SEL, NSEvent *);
static NSSize (*originalConstrainedSize)(id, SEL, NSSize, NSUInteger, BOOL);

@interface NSObject (DDPrivateHitTesting)
- (NSPoint)scrollViewPointFromViewPoint:(NSPoint)point;
- (NSPoint)viewPointToSpace:(NSPoint)point;
- (id)hitTestPoint:(NSPoint)point;
- (BOOL)hitTestTitle:(NSPoint)point;
- (id)itemViewAtPoint:(NSPoint)point isScrollbarVisible:(BOOL)visible outIndex:(NSUInteger *)index;
@end

static id DDIvar(id object, const char *name) {
    Ivar ivar = class_getInstanceVariable([object class], name);
    return ivar && ivar_getTypeEncoding(ivar)[0] == '@' ? object_getIvar(object, ivar) : nil;
}

static const char *DDPointToPoint = "{CGPoint=dd}@:{CGPoint=dd}";
static const char *DDPointToObject = "@@:{CGPoint=dd}";
static const char *DDPointToBool = "B@:{CGPoint=dd}";
static const char *DDWindowSize = "{CGSize=dd}@:{CGSize=dd}QB";
static const char *DDStandardFrameTypes = "{CGRect={CGPoint=dd}{CGSize=dd}}@:@{CGRect={CGPoint=dd}{CGSize=dd}}";
static SEL DDSizeSelector(void) {
    return NSSelectorFromString(@"calculateConstrainedNormalWindowSizeForSize:resizeAxis:minMaxOnly:");
}

static id DDSummaryItemAtPoint(NSView *view, NSPoint point) {
    if (!DDSignatureMatches([view methodSignatureForSelector:@selector(hitTestTitle:)], DDPointToBool)) return nil;
    if ([view hitTestTitle:point]) return DDObject(DDCurrentReport(), @"currentDirectory");
    id table = DDObject(view, @"itemTableView");
    id list = DDIvar(table, "_itemList");
    CALayer *layer = DDObject(table, @"layer");
    if (![layer isKindOfClass:CALayer.class] ||
        !DDSignatureMatches([table methodSignatureForSelector:@selector(viewPointToSpace:)], DDPointToPoint) ||
        !DDSignatureMatches([table methodSignatureForSelector:@selector(scrollViewPointFromViewPoint:)], DDPointToPoint) ||
        !DDSignatureMatches([list methodSignatureForSelector:@selector(itemViewAtPoint:isScrollbarVisible:outIndex:)],
                            "@@:{CGPoint=dd}B^Q")) return nil;
    NSPoint tablePoint = [layer convertPoint:point fromLayer:view.layer];
    NSPoint local = [table viewPointToSpace:[table scrollViewPointFromViewPoint:tablePoint]];
    id scrollbar = DDObject(DDIvar(table, "_scrollWidget"), @"vertScrollbar");
    BOOL scrollbarVisible = DDSignatureMatches([scrollbar methodSignatureForSelector:@selector(isVisible)],
                                               "B@:") && [scrollbar isVisible];
    NSUInteger index = NSNotFound;
    id row = [list itemViewAtPoint:local isScrollbarVisible:scrollbarVisible outIndex:&index];
    return DDObject(row, @"item");
}

static id DDPieItemAtPoint(NSView *view, NSPoint point) {
    if (!DDSignatureMatches([view methodSignatureForSelector:@selector(hitTestPoint:)], DDPointToObject)) return nil;
    return DDObject([view hitTestPoint:point], @"item");
}

static NSString *DDHoveredPath(void) {
    NSWindow *window = NSApp.keyWindow;
    if (!window || window != NSApp.mainWindow || !DDCurrentReport()) return nil;
    NSView *content = window.contentView;
    if (!content.superview) return nil;
    NSPoint windowPoint = [window convertPointFromScreen:NSEvent.mouseLocation];
    // hitTest expects coordinates in the receiver's superview. Ascending from
    // the actual hit also excludes controls and views that cover the chart.
    NSPoint hitPoint = [content.superview convertPoint:windowPoint fromView:nil];
    NSView *hit = [content hitTest:hitPoint];
    for (NSView *view = hit; view; view = view.superview) {
        NSPoint point = [view convertPoint:windowPoint fromView:nil];
        if ([view isKindOfClass:NSClassFromString(@"SummaryView")]) {
            return DDPath(DDSummaryItemAtPoint(view, point));
        }
        if ([view isKindOfClass:NSClassFromString(@"TreePieView")]) {
            return DDPath(DDPieItemAtPoint(view, point));
        }
    }
    return nil;
}

static void DDAddContextItem(NSMenu *menu, id item) {
    if (![menu isKindOfClass:NSMenu.class]) return;
    NSMenuItem *copy = nil;
    for (NSMenuItem *existing in menu.itemArray) {
        if ([existing.identifier isEqual:@"DDLocalCopyFilePath"]) { copy = existing; break; }
    }
    if (!copy) {
        copy = [[NSMenuItem alloc] initWithTitle:@"Copy File Path" action:@selector(copyFilePath:) keyEquivalent:@""];
        copy.identifier = @"DDLocalCopyFilePath";
        copy.target = commands;
        [menu addItem:copy];
    }
    copy.representedObject = [DDPath(item) copy];
    copy.enabled = copy.representedObject != nil;
}

static NSMenu *DDSummaryMenu(NSView *view, SEL selector, NSEvent *event) {
    NSMenu *menu = originalSummaryMenu(view, selector, event);
    @try {
        // Use the click coordinates, not the last hover or keyboard selection.
        NSPoint point = [view convertPoint:event.locationInWindow fromView:nil];
        DDAddContextItem(menu, DDSummaryItemAtPoint(view, point));
    } @catch (NSException *exception) {
        DDAddContextItem(menu, nil);
        NSLog(@"DaisyDisk Local: sidebar path unavailable: %@", exception.name);
    }
    return menu;
}

static NSMenu *DDPieMenu(NSView *view, SEL selector, NSEvent *event) {
    NSMenu *menu = originalPieMenu(view, selector, event);
    @try {
        NSPoint point = [view convertPoint:event.locationInWindow fromView:nil];
        DDAddContextItem(menu, DDPieItemAtPoint(view, point));
    } @catch (NSException *exception) {
        DDAddContextItem(menu, nil);
        NSLog(@"DaisyDisk Local: pie path unavailable: %@", exception.name);
    }
    return menu;
}

static NSSize DDConstrainedSize(id layout, SEL selector, NSSize proposed, NSUInteger axis, BOOL minMaxOnly) {
    // Keep the app's minimum size and screen bounds, but skip its preferred aspect ratio.
    return originalConstrainedSize(layout, selector, proposed, axis, YES);
}

static NSRect DDStandardFrame(id controller, SEL selector, NSWindow *window, NSRect proposed) {
    return window.screen ? window.screen.visibleFrame : proposed;
}

static IMP DDReplace(NSString *className, SEL selector, const char *expected, IMP replacement) {
    Method method = DDMethod(className, selector, expected);
    if (!method) return NULL;
    IMP original = method_getImplementation(method);
    class_replaceMethod(NSClassFromString(className), selector, replacement, method_getTypeEncoding(method));
    return original;
}

static NSDictionary<NSString *, NSNumber *> *DDCapabilities(void) {
    BOOL current = DDMethod(@"MainWindowController", NSSelectorFromString(@"currentPageViewController"), "@@:") &&
                   DDMethod(@"ReportPageController", NSSelectorFromString(@"currentDirectory"), "@@:");
    BOOL sidebar = DDMethod(@"SummaryView", @selector(hitTestTitle:), DDPointToBool) != NULL;
    BOOL pie = DDMethod(@"TreePieView", @selector(hitTestPoint:), DDPointToObject) != NULL;
    BOOL resize = DDMethod(@"MainWindowLayoutController", DDSizeSelector(), DDWindowSize) != NULL;
    BOOL export = current && DDReportCanExport() &&
                  DDMethod(@"DirectoryItem", NSSelectorFromString(@"topmostDirectory"), "@@:");
    return @{@"current_path": @(current), @"hover_path": @((BOOL)(current && (sidebar || pie))),
             @"sidebar_menu": @((BOOL)(sidebar && DDMethod(@"SummaryView", @selector(menuForEvent:), "@@:@"))),
             @"pie_menu": @((BOOL)(pie && DDMethod(@"TreePieView", @selector(menuForEvent:), "@@:@"))),
             @"window_sizing": @(resize), @"report_export": @(export)};
}

static void DDNoopUpdateCheckBare(id object, SEL selector) { }
static void DDNoopUpdateCheckSender(id object, SEL selector, id sender) { }

// The custom build drops the vendor appcast URL from Info.plist, so Sparkle
// cannot (and should not) update itself. A leftover automatic-check
// preference makes Sparkle's background timer call -[SUUpdater feedURL],
// which raises when no feed URL exists. Normalize the preference and make
// the update entry points inert.
static void DDDisableSparkleUpdates(void) {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    if ([defaults boolForKey:@"SUEnableAutomaticChecks"]) {
        [defaults setBool:NO forKey:@"SUEnableAutomaticChecks"];
    }
    if ([defaults boolForKey:@"SUAutomaticallyUpdate"]) {
        [defaults setBool:NO forKey:@"SUAutomaticallyUpdate"];
    }
    Class updater = objc_getClass("SUUpdater");
    if (!updater) return;
    Method background = class_getInstanceMethod(updater, NSSelectorFromString(@"checkForUpdatesInBackground"));
    if (background) method_setImplementation(background, (IMP)DDNoopUpdateCheckBare);
    Method manual = class_getInstanceMethod(updater, NSSelectorFromString(@"checkForUpdates:"));
    if (manual) method_setImplementation(manual, (IMP)DDNoopUpdateCheckSender);
    Method driven = class_getInstanceMethod(updater, NSSelectorFromString(@"checkForUpdatesWithDriver:"));
    if (driven) method_setImplementation(driven, (IMP)DDNoopUpdateCheckSender);
}


// Selecting a folder in the pie chart while a deletion is in its final
// seconds lets the navigation path release the old, very large scan tree
// (Item graph) on the main thread right as the deletion completion swaps
// the model. Freeing millions of Item objects recursively stalls the UI
// for minutes. While the source is counting down or deleting, queue the
// click and replay it once the deletion has finished.
static IMP DDOriginalExpandItem = NULL;
static NSInteger DDPendingExpandToken = 0;

static BOOL DDDeletionInProgress(id reportController) {
    id source = nil;
    @try {
        source = [reportController valueForKey:@"sourceController"];
    } @catch (__unused NSException *exception) {
        return NO;
    }
    if (!source) return NO;
    for (NSString *name in @[@"isDeleting", @"isCountingDown"]) {
        SEL selector = NSSelectorFromString(name);
        if (![source respondsToSelector:selector]) continue;
        if (((BOOL (*)(id, SEL))objc_msgSend)(source, selector)) return YES;
    }
    return NO;
}

static void DDRetryExpandItem(id controller, id item, id sender, NSInteger token, NSInteger attempts) {
    if (token != DDPendingExpandToken || !DDOriginalExpandItem) return;
    if (!DDDeletionInProgress(controller)) {
        ((void (*)(id, SEL, id, id))DDOriginalExpandItem)(
            controller, NSSelectorFromString(@"expandItemDependingOnType:sender:"), item, sender);
        return;
    }
    if (attempts <= 0) return;  // rather than trigger the teardown much later
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        DDRetryExpandItem(controller, item, sender, token, attempts - 1);
    });
}

static void DDExpandItemDeferred(id self, SEL selector, id item, id sender) {
    if (!DDOriginalExpandItem) return;
    if (!DDDeletionInProgress(self)) {
        ((void (*)(id, SEL, id, id))DDOriginalExpandItem)(self, selector, item, sender);
        return;
    }
    NSInteger token = ++DDPendingExpandToken;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.25 * NSEC_PER_SEC)),
                   dispatch_get_main_queue(), ^{
        DDRetryExpandItem(self, item, sender, token, 240);
    });
}

static void DDInstall(void) {
    if (commands) return;
    DDDisableSparkleUpdates();
    NSDictionary<NSString *, NSNumber *> *available = DDCapabilities();
    commands = [DDLocalCommands new];
    if (available[@"sidebar_menu"].boolValue) {
        originalSummaryMenu = (void *)DDReplace(@"SummaryView", @selector(menuForEvent:), "@@:@", (IMP)DDSummaryMenu);
    }
    if (available[@"pie_menu"].boolValue) {
        originalPieMenu = (void *)DDReplace(@"TreePieView", @selector(menuForEvent:), "@@:@", (IMP)DDPieMenu);
    }
    if (DDMethod(@"ReportPageController", NSSelectorFromString(@"expandItemDependingOnType:sender:"),
                 "v32@0:8@16@24")) {
        DDOriginalExpandItem = DDReplace(@"ReportPageController",
                                         NSSelectorFromString(@"expandItemDependingOnType:sender:"),
                                         "v32@0:8@16@24", (IMP)DDExpandItemDeferred);
    }
    if (available[@"window_sizing"].boolValue) {
        originalConstrainedSize = (void *)DDReplace(@"MainWindowLayoutController", DDSizeSelector(),
                                                    DDWindowSize, (IMP)DDConstrainedSize);
        Class controller = NSClassFromString(@"MainWindowController");
        SEL frame = @selector(windowWillUseStandardFrame:defaultFrame:);
        if (class_getInstanceMethod(controller, frame)) {
            DDReplace(@"MainWindowController", frame, DDStandardFrameTypes, (IMP)DDStandardFrame);
        } else if (controller) {
            class_addMethod(controller, frame, (IMP)DDStandardFrame, DDStandardFrameTypes);
        }
        for (NSWindow *window in NSApp.windows) {
            if ([window isKindOfClass:NSClassFromString(@"MainWindow")]) {
                window.maxSize = NSMakeSize(CGFLOAT_MAX, CGFLOAT_MAX);
                window.contentMaxSize = NSMakeSize(CGFLOAT_MAX, CGFLOAT_MAX);
            }
        }
    }
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"Local"];
    if (available[@"current_path"].boolValue) {
        NSMenuItem *copy = [[NSMenuItem alloc] initWithTitle:@"Copy Current Path"
                                               action:@selector(copyCurrentPath:)
                                        keyEquivalent:@"c"];
        copy.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;
        copy.target = commands;
        [menu addItem:copy];
    }
    if (available[@"hover_path"].boolValue) {
        NSMenuItem *hover = [[NSMenuItem alloc] initWithTitle:@"Copy Hovered File Path"
                                                action:@selector(copyHoveredPath:)
                                         keyEquivalent:@"c"];
        hover.keyEquivalentModifierMask = NSEventModifierFlagControl | NSEventModifierFlagShift;
        hover.target = commands;
        [menu addItem:hover];
    }
    if (menu.numberOfItems) [menu addItem:NSMenuItem.separatorItem];
    if (available[@"report_export"].boolValue) {
        [menu addItemWithTitle:@"Export Report…" action:@selector(exportScanReport:) keyEquivalent:@""].target = commands;
    }
    [menu addItemWithTitle:@"Import Report…" action:@selector(importScanReport:) keyEquivalent:@""].target = commands;
    NSMenuItem *root = [[NSMenuItem alloc] initWithTitle:@"Local" action:NULL keyEquivalent:@""];
    root.submenu = menu;
    [NSApp.mainMenu addItem:root];
    NSLog(@"DaisyDisk Local: %@", available);
}

__attribute__((constructor)) static void DDLoad(void) {
    @autoreleasepool {
        DDDisableSparkleUpdates();
        if ([NSProcessInfo.processInfo.arguments containsObject:@"--daisydisk-local-check"]) {
            NSDictionary *available = DDCapabilities();
            NSData *json = [NSJSONSerialization dataWithJSONObject:available options:0 error:NULL];
            if (!json) exit(EXIT_FAILURE);
            fwrite(json.bytes, 1, json.length, stdout);
            fputc('\n', stdout);
            exit([available[@"current_path"] boolValue] ? EXIT_SUCCESS : EXIT_FAILURE);
        }
        [[NSNotificationCenter defaultCenter]
            addObserverForName:NSApplicationDidFinishLaunchingNotification
            object:nil queue:NSOperationQueue.mainQueue
            usingBlock:^(NSNotification *notification) { DDInstall(); }];
    }
}
