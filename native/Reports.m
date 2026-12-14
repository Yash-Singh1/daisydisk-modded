#import "Reports.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <objc/runtime.h>

static NSString *const DDReportExtension = @"daisydisk-report";
static NSString *const DDReportFormat = @"local.daisydisk.report";
static const NSUInteger DDReportMaxBytes = 512 * 1024 * 1024;
static const NSUInteger DDReportMaxItems = 4000000;
static const NSUInteger DDReportMaxDepth = 1024;

typedef NS_ENUM(NSUInteger, DDEntryKind) {
    DDEntryFile, DDEntryDirectory, DDEntryVirtual,
};

// Scan adapter. The file format and viewer use only Foundation data types.
@protocol DDScanItem <NSObject>
- (BOOL)isDirectory;
- (BOOL)isSpecial;
- (BOOL)isDeleted;
- (NSString *)name;
- (NSString *)displayName;
- (unsigned long long)sizeInBytes;
- (NSArray<id<DDScanItem>> *)childItems;
@end

static BOOL DDReportGetter(Class cls, SEL selector, char type) {
    Method method = class_getInstanceMethod(cls, selector);
    if (!method || method_getNumberOfArguments(method) != 2) return NO;
    char result[8] = {};
    method_getReturnType(method, result, sizeof(result));
    return result[0] == type || (type == 'B' && result[0] == 'c');
}

static BOOL DDReportSupportsItem(Class cls) {
    return DDReportGetter(cls, @selector(name), '@') &&
           DDReportGetter(cls, @selector(displayName), '@') &&
           DDReportGetter(cls, @selector(childItems), '@') &&
           DDReportGetter(cls, @selector(sizeInBytes), 'Q') &&
           DDReportGetter(cls, @selector(isDirectory), 'B') &&
           DDReportGetter(cls, @selector(isSpecial), 'B') &&
           DDReportGetter(cls, @selector(isDeleted), 'B');
}

BOOL DDReportCanExport(void) {
    return DDReportSupportsItem(NSClassFromString(@"DirectoryItem")) &&
           DDReportSupportsItem(NSClassFromString(@"Item"));
}

static NSError *DDReportError(NSString *message) {
    return [NSError errorWithDomain:DDReportFormat code:1 userInfo:@{NSLocalizedDescriptionKey: message}];
}

static BOOL DDScanRow(id<DDScanItem> item, id parent, NSString *rootName, NSUInteger depth,
                      NSMutableArray<NSArray *> *rows, NSMutableSet *checkedClasses, NSError *__strong *error) {
    Class cls = object_getClass(item);
    if (![checkedClasses containsObject:cls]) {
        if (!DDReportSupportsItem(cls)) {
            *error = DDReportError(@"This version of DaisyDisk uses an unsupported scan item.");
            return NO;
        }
        [checkedClasses addObject:cls];
    }
    if (item.isDeleted && depth) return YES;
    if (rows.count >= DDReportMaxItems || depth > DDReportMaxDepth) {
        *error = DDReportError(@"This scan is too large to export. Scan a smaller folder and try again.");
        return NO;
    }

    BOOL virtualItem = item.isSpecial;
    NSString *name = depth ? (virtualItem ? item.displayName : item.name) : rootName;
    if (![name isKindOfClass:NSString.class] || !name.length) {
        *error = DDReportError(@"A scan item is missing its name.");
        return NO;
    }
    DDEntryKind kind = virtualItem ? DDEntryVirtual : item.isDirectory ? DDEntryDirectory : DDEntryFile;
    NSNumber *itemIndex = @(rows.count);
    [rows addObject:@[parent, name, @(item.sizeInBytes), @(kind)]];
    NSArray<id<DDScanItem>> *children = item.childItems;
    if (children && ![children isKindOfClass:NSArray.class]) {
        *error = DDReportError(@"This version of DaisyDisk uses an unsupported folder listing.");
        return NO;
    }
    for (id<DDScanItem> child in children) {
        @autoreleasepool {
            if (!DDScanRow(child, itemIndex, nil, depth + 1, rows, checkedClasses, error)) return NO;
        }
    }
    return YES;
}

static NSDictionary *DDReportSnapshot(id root, NSString *path, NSError *__strong *error) {
    NSMutableArray<NSArray *> *rows = [NSMutableArray array];
    NSString *name = path.lastPathComponent;
    if (!name.length) name = path;
    if (!DDScanRow(root, NSNull.null, name, 0, rows, [NSMutableSet set], error)) return nil;
    NSString *date = [[NSISO8601DateFormatter new] stringFromDate:NSDate.date];
    return @{@"format": DDReportFormat, @"version": @1, @"rootPath": path,
             @"host": NSProcessInfo.processInfo.hostName, @"exportedAt": date, @"items": rows};
}

static BOOL DDReportUnsigned(id value) {
    return [value isKindOfClass:NSNumber.class] &&
           CFGetTypeID((__bridge CFTypeRef)value) == CFNumberGetTypeID() &&
           !CFNumberIsFloatType((__bridge CFNumberRef)value) && [value compare:@0] != NSOrderedAscending;
}

@interface DDReport : NSObject
@property (nonatomic, readonly) NSDictionary *data;
@property (nonatomic, readonly) NSArray<NSArray *> *items;
@property (nonatomic, readonly) NSDictionary<NSNumber *, NSArray<NSNumber *> *> *children;
- (instancetype)initWithData:(id)data error:(NSError **)error;
- (NSString *)pathForItem:(NSNumber *)item;
@end

@implementation DDReport
- (instancetype)initWithData:(id)data error:(NSError **)error {
    self = [super init];
    if (!self) return nil;
    NSString *invalid = @"This file is not a valid DaisyDisk Custom report.";
    if (![data isKindOfClass:NSDictionary.class] || ![data[@"format"] isEqual:DDReportFormat]) {
        *error = DDReportError(invalid);
        return nil;
    }
    if (!DDReportUnsigned(data[@"version"]) || ![data[@"version"] isEqual:@1]) {
        *error = DDReportError(@"This report uses an unsupported format version.");
        return nil;
    }
    NSString *rootPath = data[@"rootPath"];
    NSArray<NSArray *> *rows = data[@"items"];
    if (![rootPath isKindOfClass:NSString.class] || ![rootPath hasPrefix:@"/"] ||
        ![data[@"host"] isKindOfClass:NSString.class] || ![data[@"exportedAt"] isKindOfClass:NSString.class] ||
        ![rows isKindOfClass:NSArray.class] || !rows.count || rows.count > DDReportMaxItems) {
        *error = DDReportError(invalid);
        return nil;
    }
    NSMutableDictionary<NSNumber *, NSMutableArray<NSNumber *> *> *children = [NSMutableDictionary dictionary];
    for (NSUInteger i = 0; i < rows.count; i++) {
        NSArray *row = rows[i];
        if (![row isKindOfClass:NSArray.class] || row.count != 4 ||
            ![row[1] isKindOfClass:NSString.class] || ![row[1] length] ||
            !DDReportUnsigned(row[2]) || !DDReportUnsigned(row[3]) ||
            [row[3] unsignedLongLongValue] > DDEntryVirtual) {
            *error = DDReportError(invalid);
            return nil;
        }
        if (!i) {
            if (row[0] != NSNull.null || ![row[3] isEqual:@(DDEntryDirectory)]) {
                *error = DDReportError(invalid);
                return nil;
            }
            continue;
        }
        NSNumber *parent = row[0];
        if (!DDReportUnsigned(parent) || parent.unsignedLongLongValue >= i ||
            [rows[parent.unsignedIntegerValue][3] isEqual:@(DDEntryFile)]) {
            *error = DDReportError(invalid);
            return nil;
        }
        if (![row[3] isEqual:@(DDEntryVirtual)] &&
            ([row[1] containsString:@"/"] || [row[1] isEqual:@"."] || [row[1] isEqual:@".."])) {
            *error = DDReportError(invalid);
            return nil;
        }
        NSMutableArray<NSNumber *> *siblings = children[parent];
        if (!siblings) children[parent] = siblings = [NSMutableArray array];
        [siblings addObject:@(i)];
    }
    _data = data;
    _items = rows;
    _children = children;
    return self;
}

- (NSString *)pathForItem:(NSNumber *)item {
    if (!item) return nil;
    NSMutableArray<NSString *> *components = [NSMutableArray array];
    NSUInteger index = item.unsignedIntegerValue;
    while (index) {
        NSArray *row = self.items[index];
        if ([row[3] isEqual:@(DDEntryVirtual)]) return nil;
        [components addObject:row[1]];
        index = [row[0] unsignedIntegerValue];
    }
    NSString *path = self.data[@"rootPath"];
    for (NSString *component in components.reverseObjectEnumerator) {
        path = [path stringByAppendingPathComponent:component];
    }
    return path;
}
@end

static DDReport *DDReadReport(NSURL *url, NSError **error) {
    NSDictionary *resources = [url resourceValuesForKeys:@[NSURLIsRegularFileKey, NSURLFileSizeKey] error:error];
    if (!resources) return nil;
    if (![resources[NSURLIsRegularFileKey] boolValue] ||
        [resources[NSURLFileSizeKey] unsignedLongLongValue] > DDReportMaxBytes) {
        *error = DDReportError(@"Choose a report file smaller than 512 MB.");
        return nil;
    }
    NSData *json = [NSData dataWithContentsOfURL:url options:0 error:error];
    if (!json) return nil;
    if (json.length > DDReportMaxBytes) {
        *error = DDReportError(@"Choose a report file smaller than 512 MB.");
        return nil;
    }
    id data = [NSJSONSerialization JSONObjectWithData:json options:0 error:error];
    return data ? [[DDReport alloc] initWithData:data error:error] : nil;
}

@interface DDReportWindow : NSWindowController <NSOutlineViewDataSource, NSOutlineViewDelegate, NSWindowDelegate>
@property (nonatomic) DDReport *report;
@property (nonatomic) NSOutlineView *outline;
@property (nonatomic) NSButton *pathButton;
- (instancetype)initWithReport:(DDReport *)report;
- (NSString *)selectedPath;
@end

static NSMutableSet<DDReportWindow *> *DDOpenReportWindows;

@implementation DDReportWindow
- (instancetype)initWithReport:(DDReport *)report {
    NSWindow *window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 820, 540)
                                                  styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskClosable |
                                                            NSWindowStyleMaskResizable | NSWindowStyleMaskMiniaturizable
                                                    backing:NSBackingStoreBuffered defer:NO];
    self = [super initWithWindow:window];
    if (!self) return nil;
    self.report = report;
    window.title = [NSString stringWithFormat:@"%@ Scan Report", report.items[0][1]];
    window.delegate = self;
    window.contentMinSize = NSMakeSize(450, 260);
    [window center];

    self.outline = [NSOutlineView new];
    NSTableColumn *names = [[NSTableColumn alloc] initWithIdentifier:@"name"];
    names.title = @"Name";
    names.width = 570;
    NSTableColumn *sizes = [[NSTableColumn alloc] initWithIdentifier:@"size"];
    sizes.title = @"Size";
    sizes.width = 140;
    [self.outline addTableColumn:names];
    [self.outline addTableColumn:sizes];
    self.outline.outlineTableColumn = names;
    self.outline.usesAlternatingRowBackgroundColors = YES;
    self.outline.dataSource = self;
    self.outline.delegate = self;
    self.outline.columnAutoresizingStyle = NSTableViewFirstColumnOnlyAutoresizingStyle;
    self.outline.autoresizesOutlineColumn = NO;

    NSScrollView *scroll = [NSScrollView new];
    scroll.documentView = self.outline;
    scroll.hasVerticalScroller = YES;
    scroll.hasHorizontalScroller = YES;
    scroll.borderType = NSBezelBorder;
    [scroll setContentHuggingPriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationVertical];

    NSString *rootPath = report.data[@"rootPath"];
    NSTextField *location = [NSTextField labelWithString:rootPath];
    location.font = [NSFont preferredFontForTextStyle:NSFontTextStyleHeadline options:@{}];
    [[location cell] setLineBreakMode:NSLineBreakByTruncatingMiddle];
    location.toolTip = rootPath;
    NSDate *exported = [[NSISO8601DateFormatter new] dateFromString:report.data[@"exportedAt"]];
    NSString *date = exported
        ? [NSDateFormatter localizedStringFromDate:exported dateStyle:NSDateFormatterMediumStyle timeStyle:NSDateFormatterShortStyle]
        : report.data[@"exportedAt"];
    NSString *summary = [NSString stringWithFormat:@"%@ · Exported %@", report.data[@"host"], date];
    NSTextField *details = [NSTextField labelWithString:summary];
    details.textColor = NSColor.secondaryLabelColor;
    self.pathButton = [NSButton buttonWithTitle:@"Copy Path" target:self action:@selector(copyPath:)];
    NSStackView *header = [NSStackView stackViewWithViews:@[location, self.pathButton]];
    header.spacing = 12;
    [self.pathButton setContentCompressionResistancePriority:NSLayoutPriorityRequired
                                               forOrientation:NSLayoutConstraintOrientationHorizontal];

    NSStackView *layout = [NSStackView stackViewWithViews:@[header, details, scroll]];
    layout.orientation = NSUserInterfaceLayoutOrientationVertical;
    layout.alignment = NSLayoutAttributeLeading;
    layout.spacing = 8;
    layout.edgeInsets = NSEdgeInsetsMake(14, 14, 14, 14);
    layout.translatesAutoresizingMaskIntoConstraints = NO;
    [window.contentView addSubview:layout];
    [NSLayoutConstraint activateConstraints:@[
        [layout.leadingAnchor constraintEqualToAnchor:window.contentView.leadingAnchor],
        [layout.trailingAnchor constraintEqualToAnchor:window.contentView.trailingAnchor],
        [layout.topAnchor constraintEqualToAnchor:window.contentView.topAnchor],
        [layout.bottomAnchor constraintEqualToAnchor:window.contentView.bottomAnchor],
        [header.widthAnchor constraintEqualToAnchor:layout.widthAnchor constant:-28],
        [scroll.widthAnchor constraintEqualToAnchor:header.widthAnchor],
    ]];
    [self.outline reloadData];
    [self.outline expandItem:@0];
    [self.outline selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
    [window makeFirstResponder:self.outline];
    return self;
}

- (NSInteger)outlineView:(NSOutlineView *)outlineView numberOfChildrenOfItem:(NSNumber *)item {
    return item ? self.report.children[item].count : 1;
}
- (id)outlineView:(NSOutlineView *)outlineView child:(NSInteger)index ofItem:(NSNumber *)item {
    return item ? self.report.children[item][index] : @0;
}
- (BOOL)outlineView:(NSOutlineView *)outlineView isItemExpandable:(NSNumber *)item {
    return self.report.children[item].count > 0;
}
- (NSView *)outlineView:(NSOutlineView *)outlineView viewForTableColumn:(NSTableColumn *)column item:(NSNumber *)item {
    BOOL isName = [column.identifier isEqual:@"name"];
    NSTextField *label = [outlineView makeViewWithIdentifier:column.identifier owner:self];
    if (!label) {
        label = [NSTextField labelWithString:@""];
        label.identifier = column.identifier;
        label.lineBreakMode = NSLineBreakByTruncatingTail;
        if (!isName) label.alignment = NSTextAlignmentRight;
    }
    NSArray *row = self.report.items[item.unsignedIntegerValue];
    if (isName) {
        label.stringValue = row[1];
    } else if ([row[2] unsignedLongLongValue] <= LLONG_MAX) {
        label.stringValue = [NSByteCountFormatter stringFromByteCount:[row[2] longLongValue]
                                                          countStyle:NSByteCountFormatterCountStyleFile];
    } else {
        NSString *bytes = [NSNumberFormatter localizedStringFromNumber:row[2] numberStyle:NSNumberFormatterDecimalStyle];
        label.stringValue = [bytes stringByAppendingString:@" bytes"];
    }
    return label;
}
- (void)outlineViewSelectionDidChange:(NSNotification *)notification {
    self.pathButton.enabled = self.selectedPath != nil;
}
- (NSString *)selectedPath {
    NSInteger selected = self.outline.selectedRow;
    return selected >= 0 ? [self.report pathForItem:[self.outline itemAtRow:selected]] : nil;
}
- (void)copyPath:(id)sender {
    NSString *path = self.selectedPath;
    if (!path) return;
    [NSPasteboard.generalPasteboard clearContents];
    [NSPasteboard.generalPasteboard setString:path forType:NSPasteboardTypeString];
}
- (void)windowWillClose:(NSNotification *)notification {
    [DDOpenReportWindows removeObject:self];
}
@end

NSString *DDImportedReportPath(NSWindow *window) {
    DDReportWindow *controller = (DDReportWindow *)window.windowController;
    return [controller isKindOfClass:DDReportWindow.class] ? controller.selectedPath : nil;
}

static void DDReportAlert(NSString *title, NSError *error, NSWindow *window) {
    NSAlert *alert = [NSAlert new];
    alert.messageText = title;
    alert.informativeText = error.localizedDescription;
    if (window.visible && !window.attachedSheet) {
        [alert beginSheetModalForWindow:window completionHandler:nil];
    } else {
        [alert runModal];
    }
}

static void DDReportPanel(NSSavePanel *panel, NSWindow *window, void (^completion)(NSModalResponse)) {
    if (@available(macOS 11.0, *)) {
        UTType *type = [UTType typeWithFilenameExtension:DDReportExtension];
        if (type) panel.allowedContentTypes = @[type];
    }
    if (window.visible && !window.attachedSheet) {
        [panel beginSheetModalForWindow:window completionHandler:completion];
    } else {
        [panel beginWithCompletionHandler:completion];
    }
}

void DDExportReport(NSWindow *window, id directory, NSString *path) {
    NSSavePanel *panel = [NSSavePanel savePanel];
    panel.title = @"Export Scan Report";
    panel.message = [NSString stringWithFormat:@"Save the scan for %@, including file and folder names and sizes.", path];
    NSString *name = [path.lastPathComponent stringByReplacingOccurrencesOfString:@"/" withString:@""];
    if (!name.length) name = @"Disk";
    panel.nameFieldStringValue = [name stringByAppendingPathExtension:DDReportExtension];
    DDReportPanel(panel, window, ^(NSModalResponse response) {
        if (response != NSModalResponseOK) return;
        NSURL *url = panel.URL;
        NSError *error = nil;
        NSDictionary *snapshot = nil;
        @try {
            // The scan model belongs to DaisyDisk's main thread.
            snapshot = DDReportSnapshot(directory, path, &error);
        } @catch (NSException *exception) {
            NSLog(@"DaisyDisk Local: scan snapshot failed: %@", exception.name);
            error = DDReportError(@"The scan changed during export or uses an unsupported layout.");
        }
        if (!snapshot) {
            DDReportAlert(@"Could Not Export Report", error, window);
            return;
        }
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            NSError *writeError = nil;
            NSData *json = [NSJSONSerialization dataWithJSONObject:snapshot options:0 error:&writeError];
            if (json.length > DDReportMaxBytes) {
                writeError = DDReportError(@"This scan is too large to export. Scan a smaller folder and try again.");
            } else if (json && [json writeToURL:url options:NSDataWritingAtomic error:&writeError]) {
                return;
            }
            dispatch_async(dispatch_get_main_queue(), ^{ DDReportAlert(@"Could Not Export Report", writeError, window); });
        });
    });
}

void DDImportReport(NSWindow *window) {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.title = @"Import Scan Report";
    DDReportPanel(panel, window, ^(NSModalResponse response) {
        if (response != NSModalResponseOK) return;
        NSURL *url = panel.URL;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            NSError *error = nil;
            DDReport *report = DDReadReport(url, &error);
            dispatch_async(dispatch_get_main_queue(), ^{
                if (!report) {
                    DDReportAlert(@"Could Not Import Report", error, window);
                    return;
                }
                DDReportWindow *controller = [[DDReportWindow alloc] initWithReport:report];
                if (!DDOpenReportWindows) DDOpenReportWindows = [NSMutableSet set];
                [DDOpenReportWindows addObject:controller];
                [controller showWindow:nil];
            });
        });
    });
}
