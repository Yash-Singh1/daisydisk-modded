#import <Cocoa/Cocoa.h>

BOOL DDReportCanExport(void);
void DDExportReport(NSWindow *window, id directory, NSString *path);
void DDImportReport(NSWindow *window);
NSString *DDImportedReportPath(NSWindow *window);
