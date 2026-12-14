#import "../native/Reports.m"

@interface TestItem : NSObject <DDScanItem>
@property (nonatomic) BOOL isDirectory;
@property (nonatomic) BOOL isSpecial;
@property (nonatomic) BOOL isDeleted;
@property (nonatomic) NSString *name;
@property (nonatomic) NSString *displayName;
@property (nonatomic) unsigned long long sizeInBytes;
@property (nonatomic) NSArray<id<DDScanItem>> *childItems;
@end

@implementation TestItem
@end

static void check(BOOL condition, NSString *message) {
    if (condition) return;
    fprintf(stderr, "%s\n", message.UTF8String);
    exit(EXIT_FAILURE);
}

int main(int argc, char **argv) {
    @autoreleasepool {
        check(argc == 2, @"Pass a temporary report path.");
        TestItem *file = [TestItem new];
        file.name = @"Résumé 2026.dat";
        file.sizeInBytes = UINT64_C(1099511627781);

        TestItem *folder = [TestItem new];
        folder.name = @"Folder with spaces";
        folder.isDirectory = YES;
        folder.sizeInBytes = file.sizeInBytes;
        folder.childItems = @[file];

        TestItem *hidden = [TestItem new];
        hidden.isSpecial = YES;
        hidden.displayName = @"Hidden space";
        hidden.sizeInBytes = 4096;

        TestItem *deleted = [TestItem new];
        deleted.name = @"Already deleted";
        deleted.isDeleted = YES;

        TestItem *root = [TestItem new];
        root.isDirectory = YES;
        root.childItems = @[folder, hidden, deleted];
        root.sizeInBytes = folder.sizeInBytes + hidden.sizeInBytes;

        NSError *error = nil;
        NSDictionary *snapshot = DDReportSnapshot(root, @"/Volumes/Offline disk", &error);
        check(snapshot != nil, error.localizedDescription ?: @"Could not capture fixture.");
        NSData *json = [NSJSONSerialization dataWithJSONObject:snapshot options:0 error:&error];
        check(json != nil, error.localizedDescription ?: @"Could not encode fixture.");
        NSURL *url = [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[1]]];
        check([json writeToURL:url options:NSDataWritingAtomic error:&error],
              error.localizedDescription ?: @"Could not write fixture.");

        DDReport *imported = DDReadReport(url, &error);
        check(imported != nil, error.localizedDescription ?: @"Could not read fixture.");
        check(imported.items.count == 4, @"Import lost a row or kept a deleted item.");
        check([imported.children[@0] isEqual:@[@1, @3]], @"Root children are incorrect.");
        check([imported.children[@1] isEqual:@[@2]], @"Nested child is missing.");
        check([imported.items[2][2] isEqual:@(file.sizeInBytes)], @"Byte count changed on import.");
        check([[imported pathForItem:@2] isEqual:@"/Volumes/Offline disk/Folder with spaces/Résumé 2026.dat"],
              @"Source path changed on import.");
        check([imported pathForItem:@3] == nil, @"A virtual entry unexpectedly has a filesystem path.");

        NSMutableDictionary *malformed = [snapshot mutableCopy];
        malformed[@"items"] = @[imported.items[0], @[@1, @"cycle", @0, @1]];
        check([[DDReport alloc] initWithData:malformed error:&error] == nil && error != nil,
              @"Importer accepted a cyclic parent index.");
        malformed[@"items"] = @[imported.items[0], @[@0, @"../outside", @0, @0]];
        error = nil;
        check([[DDReport alloc] initWithData:malformed error:&error] == nil && error != nil,
              @"Importer accepted a path traversal component.");
        malformed[@"version"] = @2;
        error = nil;
        check([[DDReport alloc] initWithData:malformed error:&error] == nil && error != nil,
              @"Importer accepted an unsupported report version.");

        puts("Report round trip and import validation passed.");
    }
}
