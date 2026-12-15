#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#include <substrate.h>
#include <mach-o/dyld.h>
#include <dlfcn.h>
#include <stdio.h>
#include <Security/Security.h>
#include <string.h>
#import <CommonCrypto/CommonDigest.h>
#import <objc/runtime.h>
#include <execinfo.h>
#include <errno.h>
#include <unistd.h>
#include <mach/mach.h>
#include <sys/xattr.h>

// ---- Configurable version ----------------------------------------------
// Read from /var/mobile/Library/Preferences/com.ifilipis.fckzck.plist
//   <key>version</key><string>2.26.38.74</string>
// Accepts "2.26.38.74" (4 parts) or "26.38.74" (3 parts, a leading 2 is added).
// The build hash is always the MD5 of the version string.
#define DEFAULT_VERSION @"2.26.38.74"
static NSString *gVersion = nil;
static NSString *gHash = nil;
static int gNum[4] = {2, 26, 38, 74};
// Experiment: drop an EMPTY <ref-cert> node from the pair-device request.
// Config key: <key>skipEmptyRefCert</key><true/> to turn it on.
static NSString *gHistoryMode = @"stock";
static NSNumber *gForceSyncState = nil;  // 1.20 diagnostic: observe the real UI state; do not force it.
// Experiment (1.11): the app logs itself out ~120 s after pairing because history sync never
// completes (reason "history_sync_timeout"). When ON, that single logout is swallowed and the
// bootstrap is told the initial history sync finished instead.
// Config keys: blockHistoryTimeoutLogout (bool, default ON),
//              historyTimeoutRemovalReason (integer, default 11 = value seen in log 2).
static BOOL gBlockHistoryTimeoutLogout = YES; // 1.26: safety net, swallow the history_sync_timeout logout (reason 11).
// Experiment (1.12): force WASignalAddress "deprecated" for individual (non-group) sessions.
// -1 = leave as is, 0 = force NO (default), 1 = force YES. Config key: signalDeprecatedOverride (integer).
static int gDeprecatedOverride = 0;
// Experiment (1.17): the app keeps the primary\'s Signal session under its LID address, but some
// messages from the same sender arrive addressed by phone number (PN) and look for a session
// that does not exist (-> missing one-time prekey, -1003). When a PN decrypt fails, retry it with
// the LID addresses that already decrypted something. A successful decrypt proves the identity, so
// the PN->LID pair is then remembered. Config key: lidFallback (bool, default ON).
static BOOL gLidFallback = YES;
// Experiment (1.13): if the bootstrap ("loading your chats") has not been told that the initial
// history sync finished N seconds after pairing, tell it ourselves. 0 = off.
// Config key: forceFinishBootstrapSeconds (integer).
static int gForceFinishSeconds = 25; // 1.26: fallback, finish the bootstrap this many s after it starts (0 = off).
// 1.19 test: make the companion service report initial history sync as finished.
static BOOL gForceInitialSyncFinished = NO;  // 1.20 diagnostic / compatibility override.
static BOOL gAutoFinishInitialBootstrap = YES; // 1.25: iOS 12 compatibility once INITIAL_BOOTSTRAP is actually received.
static BOOL gInitialCalled = NO;
static BOOL gSecCalled = NO;
static __weak id gHistSvc = nil;
static BOOL gForceScheduled = NO;
static long long gBlockLogoutReason = 11;
static id gBootObj = nil;               // 1.26: strong ref so it cannot vanish before we use it
static BOOL gBootstrapSeen = NO;
static BOOL gFinishRunning = NO;
static int gFinishTries = 0;
static BOOL gSkipEmptyRefCert = NO;  // default OFF = stock behaviour (skipping did not fix the 400)
// Experiment: OS version declared to the server in ClientPayload.UserAgent.
// Config keys (strings): osVersion, osBuildNumber. An EMPTY osVersion disables
// the override (the real iOS version is sent).
static NSString *gOsVersion = nil;
static NSString *gOsBuild = nil;
#define DEFAULT_OS_VERSION @"15.8.3"
#define DEFAULT_OS_BUILD   @"19H386"
static BOOL gLogAll = YES;       // 1.26.5: log EVERY WhatsApp log line (plist key logAll = false to go back to the filtered log)
static BOOL gSpoofLocalOS = NO;   // also fake the OS version seen by the app itself (UIDevice/NSProcessInfo)

// Parses gOsVersion ("15.8.3") into major/minor/patch.
static NSOperatingSystemVersion FZFakeOsStruct(void) {
    NSOperatingSystemVersion v = {15, 0, 0};
    NSArray *p = [gOsVersion componentsSeparatedByString:@"."];
    if (p.count > 0) v.majorVersion = [p[0] integerValue];
    if (p.count > 1) v.minorVersion = [p[1] integerValue];
    if (p.count > 2) v.patchVersion = [p[2] integerValue];
    return v;
}

// ---- File logging -------------------------------------------------------
// Writes to <app Documents>/fckzck.log (and NSLog). Lets you read the log with
// Filza, no computer needed. The file is reset on every launch and capped.
static void FZLog(NSString *line) {
    NSLog(@"%@", line);
    static dispatch_queue_t queue;
    static NSString *path;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("fckzck.log", DISPATCH_QUEUE_SERIAL);
        NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        path = [[dirs firstObject] stringByAppendingPathComponent:@"fckzck.log"];
        // keep the last launches as fckzck-<yyyyMMdd-HHmmss>.log (newest 6) instead of wiping the log
        NSString *dir = [dirs firstObject];
        NSFileManager *fm = [NSFileManager defaultManager];
        [fm removeItemAtPath:[dir stringByAppendingPathComponent:@"fckzck-prev.log"] error:nil];
        if ([fm fileExistsAtPath:path]) {
            NSDate *m = [[fm attributesOfItemAtPath:path error:nil] fileModificationDate];
            if (!m) m = [NSDate date];
            NSDateFormatter *df = [[NSDateFormatter alloc] init];
            df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
            df.dateFormat = @"yyyyMMdd-HHmmss";
            NSString *arch = [dir stringByAppendingPathComponent:[NSString stringWithFormat:@"fckzck-%@.log", [df stringFromDate:m]]];
            [fm moveItemAtPath:path toPath:arch error:nil];
        }
        NSMutableArray *olds = [NSMutableArray array];
        for (NSString *f in [fm contentsOfDirectoryAtPath:dir error:nil]) {
            if ([f hasPrefix:@"fckzck-2"] && [f hasSuffix:@".log"]) [olds addObject:f];
        }
        [olds sortUsingSelector:@selector(compare:)];
        while (olds.count > 6) {
            [fm removeItemAtPath:[dir stringByAppendingPathComponent:olds.firstObject] error:nil];
            [olds removeObjectAtIndex:0];
        }
        [@"" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
    });
    dispatch_async(queue, ^{
        if (!path) return;
        NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfItemAtPath:path error:nil];
        if ([attrs fileSize] > 1500000) {
            [@"" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
        NSString *text = [NSString stringWithFormat:@"[%@] %@\n", [NSDate date], line];
        NSFileHandle *h = [NSFileHandle fileHandleForWritingAtPath:path];
        [h seekToEndOfFile];
        [h writeData:[text dataUsingEncoding:NSUTF8StringEncoding]];
        [h closeFile];
    });
}
#define FZ(fmt, ...) FZLog([NSString stringWithFormat:fmt, ##__VA_ARGS__])
// -------------------------------------------------------------------------

// ---- 1.37: static-key failure diagnostics ---------------------------------
// The WCC data-store save failure is logged from a network thread.  A plain
// backtrace is not enough: the app code is stripped, so we also dump a small
// window of the executable bytes around every app/SharedModules frame.  The
// dump is written to <Documents>/fckzck-bt.txt and, if the sandbox allows it,
// to /var/mobile/Media/Downloads/fckzck-bt.txt.
static BOOL FZReadTaskMemory(uintptr_t addr, void *buf, size_t len) {
    vm_size_t out = 0;
    kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)addr,
                                         (vm_size_t)len, (vm_address_t)buf, &out);
    return (kr == KERN_SUCCESS && out == (vm_size_t)len);
}

static NSString *FZHexString(const uint8_t *bytes, size_t len) {
    static const char hex[] = "0123456789abcdef";
    NSMutableData *d = [NSMutableData dataWithLength:len * 2];
    uint8_t *p = (uint8_t *)d.mutableBytes;
    for (size_t i = 0; i < len; i++) {
        p[i * 2]     = hex[bytes[i] >> 4];
        p[i * 2 + 1] = hex[bytes[i] & 0xF];
    }
    return [[NSString alloc] initWithData:d encoding:NSASCIIStringEncoding];
}

static void FZAppendDirectory(NSMutableString *out, NSString *path, int maxEntries) {
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:path isDirectory:&isDir]) {
        [out appendFormat:@"MISSING %@\n", path];
        return;
    }
    NSDictionary *a = [fm attributesOfItemAtPath:path error:nil];
    [out appendFormat:@"DIR %@ type=%@ size=%@ perm=%@\n", path,
        a[NSFileType], a[NSFileSize], a[NSFilePosixPermissions]];
    if (!isDir) return;
    NSArray *items = [fm contentsOfDirectoryAtPath:path error:nil];
    items = [items sortedArrayUsingSelector:@selector(compare:)];
    int n = 0;
    for (NSString *name in items) {
        if (n++ >= maxEntries) { [out appendString:@"  ...\n"]; break; }
        NSString *p = [path stringByAppendingPathComponent:name];
        NSDictionary *aa = [fm attributesOfItemAtPath:p error:nil];
        [out appendFormat:@"  %@ %@ size=%@ perm=%@\n", aa[NSFileType], name,
            aa[NSFileSize], aa[NSFilePosixPermissions]];
    }
}

static void FZAppendWriteTest(NSMutableString *out, NSString *dir, NSString *name) {
    NSString *p = [dir stringByAppendingPathComponent:name];
    NSError *e = nil;
    BOOL ok = [@"fckzck test" writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:&e];
    [out appendFormat:@"WRITE %@ -> %d err=%@\n", p, ok, e ? e : @"(null)"];
}

static void FZDumpDirectories(NSMutableString *out) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSString *home = NSHomeDirectory();
    [out appendFormat:@"UID=%d GID=%d HOME=%@\n", getuid(), getgid(), home];
    NSArray *paths = @[
        home,
        [home stringByAppendingPathComponent:@"Documents"],
        [home stringByAppendingPathComponent:@"Library"],
        [home stringByAppendingPathComponent:@"Library/Application Support"],
        [home stringByAppendingPathComponent:@"Library/Application Support/net.whatsapp.WhatsApp"],
        [home stringByAppendingPathComponent:@"Library/Caches"],
        [home stringByAppendingPathComponent:@"Library/Preferences"],
        [home stringByAppendingPathComponent:@"tmp"],
    ];
    for (NSString *p in paths) FZAppendDirectory(out, p, 100);

    NSArray *groups = @[@"group.net.whatsapp.WhatsApp.shared",
                        @"group.net.whatsapp.WhatsApp.private",
                        @"group.net.whatsapp.WhatsAppSMB.shared",
                        @"group.net.whatsapp.family"];
    for (NSString *g in groups) {
        NSURL *u = [fm containerURLForSecurityApplicationGroupIdentifier:g];
        if (!u) { [out appendFormat:@"GROUP %@ -> (null)\n", g]; continue; }
        NSString *base = u.path;
        [out appendFormat:@"GROUP %@ -> %@\n", g, base];
        for (NSString *sub in @[@"", @"Library", @"Library/Application Support",
                                @"Library/Caches", @"Library/Preferences",
                                @"Logs", @"Message", @"Biz"]) {
            NSString *p = sub.length ? [base stringByAppendingPathComponent:sub] : base;
            FZAppendDirectory(out, p, 100);
        }
    }

    NSString *media = @"/var/mobile/Media/Downloads";
    FZAppendDirectory(out, media, 20);
    FZAppendWriteTest(out, [home stringByAppendingPathComponent:@"Documents"], @"fckzck-write-docs.txt");
    FZAppendWriteTest(out, [home stringByAppendingPathComponent:@"Library/Application Support"], @"fckzck-write-lib.txt");
    FZAppendWriteTest(out, media, @"fckzck-write-media.txt");
    NSURL *shared = [fm containerURLForSecurityApplicationGroupIdentifier:@"group.net.whatsapp.WhatsApp.shared"];
    if (shared) FZAppendWriteTest(out, [shared.path stringByAppendingPathComponent:@"Library/Application Support"], @"fckzck-write-group.txt");
}

// ---- 1.38: capture the actual NSError behind the save failure --------------
// The completion function gets the error in x1.  It is the only place that
// knows why the server static key could not be persisted, so we log every
// register plus the ObjC description of any object-looking argument.
static NSString *gSKCompletionSummary = nil;
static NSString *gSKMidSummary = nil;

// Reading an isa from a random register can fault, so check the pointer with
// vm_read and confirm the isa is a class that actually exists before sending
// any message to it.
static BOOL FZIsKnownObjCClass(void *c) {
    static Class *classes = NULL;
    static int count = 0;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        int n = objc_getClassList(NULL, 0);
        if (n <= 0) return;
        classes = (Class *)malloc(sizeof(Class) * (size_t)n);
        if (!classes) return;
        count = objc_getClassList(classes, n);
    });
    for (int i = 0; i < count; i++) {
        if ((__bridge void *)classes[i] == c) return YES;
    }
    return NO;
}

static NSString *FZDescribeObject(uint64_t p) {
    if (p < 0x100000000ULL || p > 0x2ffffffffULL) return nil;
    uint64_t isa = 0;
    if (!FZReadTaskMemory((uintptr_t)p, &isa, sizeof(isa))) return nil;
    if (!FZIsKnownObjCClass((void *)(uintptr_t)isa)) return nil;
    @try {
        id o = (__bridge id)(void *)(uintptr_t)p;
        Class c = object_getClass(o);
        if (!c) return nil;
        const char *cn = class_getName(c);
        if (!cn || !*cn) return nil;
        NSMutableString *s = [NSMutableString stringWithFormat:@"class=%s", cn];
        if ([o respondsToSelector:@selector(domain)]) [s appendFormat:@" domain=%@", [o domain]];
        if ([o respondsToSelector:@selector(code)]) [s appendFormat:@" code=%ld", (long)[o code]];
        if ([o respondsToSelector:@selector(userInfo)]) {
            NSString *ui = [[o userInfo] description];
            if (ui.length > 1200) ui = [[ui substringToIndex:1200] stringByAppendingString:@"..."];
            [s appendFormat:@" userInfo=%@", ui];
        }
        NSString *d = [o description];
        if (d.length > 1200) d = [[d substringToIndex:1200] stringByAppendingString:@"..."];
        [s appendFormat:@" desc=%@", d];
        return s;
    } @catch (NSException *e) {
        return [NSString stringWithFormat:@"(describe exception %@)", e];
    }
}

// 1.39: MSImageRef on Substitute is an opaque handle, not the load address
// (1.38 logged a "prologue mismatch" at a heap pointer because it added the
// offset to the handle).  Find the real base through dyld instead.
static uintptr_t FZSharedModulesBase(void) {
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "SharedModules")) return (uintptr_t)_dyld_get_image_header(i);
    }
    return 0;
}

// The completion is a Swift closure: it reads x20 (the Swift context register)
// and x21 before it writes them, so a normal C hook would corrupt the call.
// This naked stub saves every incoming register, calls the logger, restores the
// registers exactly and then jumps into the MSHookFunction trampoline.
extern "C" {
    uint64_t gFZSKRegs[16];
    void *gFZSKOrig = NULL;
    void FZSKLogFromSaved(uint64_t *r);
}

__attribute__((naked, noinline, used))
static void FZSKHookStub(void) {
    __asm__ volatile(
        "sub sp, sp, #0xa0\n"
        "stp x0, x1, [sp, #0x00]\n"
        "stp x2, x3, [sp, #0x10]\n"
        "stp x4, x5, [sp, #0x20]\n"
        "stp x6, x7, [sp, #0x30]\n"
        "stp x8, x9, [sp, #0x40]\n"
        "stp x20, x21, [sp, #0x50]\n"
        "stp x29, x30, [sp, #0x60]\n"
        "add x29, sp, #0x60\n"
        "mov x0, sp\n"
        "bl _FZSKLogFromSaved\n"
        "ldp x29, x30, [sp, #0x60]\n"
        "ldp x20, x21, [sp, #0x50]\n"
        "ldp x8, x9, [sp, #0x40]\n"
        "ldp x6, x7, [sp, #0x30]\n"
        "ldp x4, x5, [sp, #0x20]\n"
        "ldp x2, x3, [sp, #0x10]\n"
        "ldp x0, x1, [sp, #0x00]\n"
        "add sp, sp, #0xa0\n"
        "adrp x9, _gFZSKOrig@PAGE\n"
        "ldr x9, [x9, _gFZSKOrig@PAGEOFF]\n"
        "br x9\n"
    );
}

static BOOL FZIsPtrVal(uint64_t p) {
    return p >= 0x100000000ULL && p <= 0x2ffffffffULL;
}

// Describe p itself, dump its first qwords and describe the pointed-to
// qwords.  Swift Error existentials arrive boxed (the box's first word is
// the payload object), so depth-1 descriptions are where the real NSError
// hides when the direct describe comes back nil.
static void FZAppendPtrDump(NSMutableString *s, const char *name, uint64_t p) {
    if (!FZIsPtrVal(p)) {
        [s appendFormat:@"\n  %s=%p (not a pointer)", name, (void *)p];
        return;
    }
    NSString *d = FZDescribeObject(p);
    [s appendFormat:@"\n  %s=%p describe=%@", name, (void *)p, d ? d : @"(nil)"];
    uint64_t w[6] = {0};
    if (FZReadTaskMemory((uintptr_t)p, w, sizeof(w))) {
        [s appendFormat:@"\n    words: %016llx %016llx %016llx %016llx %016llx %016llx",
            (unsigned long long)w[0], (unsigned long long)w[1], (unsigned long long)w[2],
            (unsigned long long)w[3], (unsigned long long)w[4], (unsigned long long)w[5]];
        for (int i = 0; i < 6; i++) {
            if (!FZIsPtrVal(w[i])) continue;
            NSString *dd = FZDescribeObject(w[i]);
            if (dd) [s appendFormat:@"\n    [%s+%d]=%p desc=%@", name, i * 8, (void *)w[i], dd];
        }
    }
    char buf[160];
    memset(buf, 0, sizeof(buf));
    if (FZReadTaskMemory((uintptr_t)p, buf, sizeof(buf) - 1)) {
        size_t n = strlen(buf);
        if (n >= 4) {
            BOOL printable = YES;
            for (size_t i = 0; i < n; i++) {
                unsigned char ch = (unsigned char)buf[i];
                if (ch < 32 || ch > 126) { printable = NO; break; }
            }
            if (printable) [s appendFormat:@"\n    cstr: %.120s", buf];
        }
    }
}

// Incoming stack arguments live above the saved x29/x30 pair, i.e. at
// x29+0x10 onwards for this function's frame layout.
static void FZAppendStackArgs(NSMutableString *s, uint64_t x29) {
    if (!FZIsPtrVal(x29)) return;
    uint64_t w[6] = {0};
    if (!FZReadTaskMemory((uintptr_t)(x29 + 0x10), w, sizeof(w))) return;
    [s appendFormat:@"\n  stackargs: %016llx %016llx %016llx %016llx %016llx %016llx",
        (unsigned long long)w[0], (unsigned long long)w[1], (unsigned long long)w[2],
        (unsigned long long)w[3], (unsigned long long)w[4], (unsigned long long)w[5]];
    for (int i = 0; i < 6; i++) {
        if (!FZIsPtrVal(w[i])) continue;
        NSString *dd = FZDescribeObject(w[i]);
        if (dd) [s appendFormat:@"\n    stack[%d]=%p desc=%@", i, (void *)w[i], dd];
    }
}

// r[0..8] = x0..x8, r[9] = x9, r[10] = x20, r[11] = x21, r[12] = x29, r[13] = x30
void FZSKLogFromSaved(uint64_t *r) {
    static int hits = 0;
    if (hits > 5) return;
    BOOL first = (hits == 0);
    hits++;
    NSMutableString *s = [NSMutableString stringWithFormat:
        @"FckZck 1.44: SKCOMPLETE x0=%p x1=%p x2=%p x3=%p x4=%p x5=%p x6=%p x7=%p x8=%p x9=%p x20=%p x21=%p",
        (void *)r[0], (void *)r[1], (void *)r[2], (void *)r[3],
        (void *)r[4], (void *)r[5], (void *)r[6], (void *)r[7],
        (void *)r[8], (void *)r[9],
        (void *)r[10], (void *)r[11]];
    NSString *d0 = FZDescribeObject(r[0]);
    if (d0) [s appendFormat:@"\n  obj0 %@", d0];
    FZAppendPtrDump(s, "x1", r[1]);
    FZAppendPtrDump(s, "x2", r[2]);
    FZAppendPtrDump(s, "x6", r[6]);
    if (FZIsPtrVal(r[1])) {
        uint64_t bw4 = 0;
        if (FZReadTaskMemory((uintptr_t)(r[1] + 0x20), &bw4, sizeof(bw4))) {
            FZAppendPtrDump(s, "x1+0x20obj", bw4);
        }
    }
    FZAppendStackArgs(s, r[12]);
    if (first) gSKCompletionSummary = s;
    FZ(@"%@", s);
}

// 1.40: capture the error object after conversion.  At completion+0x28 the
// original code executes `mov x19, x0` where x0 is the NSError-like object
// returned by the conversion call E.  Patching that one instruction with a
// branch here lets us log x0 without disturbing any register: save all,
// log, restore all, execute the displaced mov, jump back.
extern "C" {
    void *gFZSKMidBack = NULL;
    void FZSKMidLog(uint64_t *r);
    void sys_icache_invalidate(void *start, size_t len);
}

__attribute__((naked, noinline, used))
static void FZSKMidStub(void) {
    __asm__ volatile(
        "sub sp, sp, #0xb0\n"
        "stp x0, x1, [sp, #0x00]\n"
        "stp x2, x3, [sp, #0x10]\n"
        "stp x4, x5, [sp, #0x20]\n"
        "stp x6, x7, [sp, #0x30]\n"
        "stp x8, x9, [sp, #0x40]\n"
        "stp x19, x20, [sp, #0x50]\n"
        "stp x21, x22, [sp, #0x60]\n"
        "stp x29, x30, [sp, #0x70]\n"
        "add x29, sp, #0x70\n"
        "mov x0, sp\n"
        "bl _FZSKMidLog\n"
        "ldp x29, x30, [sp, #0x70]\n"
        "ldp x21, x22, [sp, #0x60]\n"
        "ldp x19, x20, [sp, #0x50]\n"
        "ldp x8, x9, [sp, #0x40]\n"
        "ldp x6, x7, [sp, #0x30]\n"
        "ldp x4, x5, [sp, #0x20]\n"
        "ldp x2, x3, [sp, #0x10]\n"
        "ldp x0, x1, [sp, #0x00]\n"
        "mov x19, x0\n"
        "add sp, sp, #0xb0\n"
        "adrp x9, _gFZSKMidBack@PAGE\n"
        "ldr x9, [x9, _gFZSKMidBack@PAGEOFF]\n"
        "br x9\n"
    );
}

// r[0..9] = x0..x9, r[10] = x19, r[11] = x20, r[12] = x21, r[13] = x22
void FZSKMidLog(uint64_t *r) {
    static int hits = 0;
    if (hits > 3) return;
    BOOL first = (hits == 0);
    hits++;
    NSMutableString *s = [NSMutableString stringWithFormat:
        @"FckZck 1.44: SKMID x0=%p x1=%p x2=%p x8=%p x9=%p x19old=%p x20=%p x21=%p x22=%p",
        (void *)r[0], (void *)r[1], (void *)r[2], (void *)r[8], (void *)r[9], (void *)r[10],
        (void *)r[11], (void *)r[12], (void *)r[13]];
    FZAppendPtrDump(s, "errx0", r[0]);
    FZAppendPtrDump(s, "x1", r[1]);
    FZAppendPtrDump(s, "x2", r[2]);
    if (FZIsPtrVal(r[0])) {
        uint64_t f20 = 0, f28 = 0;
        if (FZReadTaskMemory((uintptr_t)(r[0] + 0x20), &f20, sizeof(f20))) {
            FZAppendPtrDump(s, "err+0x20", f20);
        }
        if (FZReadTaskMemory((uintptr_t)(r[0] + 0x28), &f28, sizeof(f28))) {
            FZAppendPtrDump(s, "err+0x28", f28);
        }
    }
    FZAppendStackArgs(s, r[14]);
    if (first) gSKMidSummary = s;
    FZ(@"%@", s);
}

// ---- 1.44: hook the actual save function so we can log/override result ----
// +0x167669c: int SaveServerStaticPublicKey(ctx). Returns nonzero on failure.
// The static key material is held in memory for the session; forcing success
// here is a last-chance attempt to let pairing proceed even if persistence
// fails on this iOS/keychain/storage combination.
static int (*FZOrigSKSaveFn)(void *ctx);
static int FZHookSKSaveFn(void *ctx) {
    int r = 0;
    if (FZOrigSKSaveFn) r = FZOrigSKSaveFn(ctx);
    FZ(@"FckZck 1.44: SKSaveFn ctx=%p ret=%d (0=ok)", ctx, r);
    if (r != 0) {
        FZ(@"FckZck 1.44: SKSaveFn forcing return 0 (was %d) to allow pairing to continue", r);
        return 0;
    }
    return r;
}

static BOOL FZInstallSKSaveHook(void) {
    static BOOL attempted = NO;
    static BOOL installed = NO;
    if (installed) return YES;
    if (attempted) return NO;
    attempted = YES;
    uintptr_t base = FZSharedModulesBase();
    if (!base) { FZ(@"FckZck 1.44: SKSave hook skipped (SharedModules base unresolved)"); return NO; }
    uintptr_t fn = base + 0x167669c;
    uint32_t prologue[2] = {0};
    if (!FZReadTaskMemory(fn, prologue, sizeof(prologue))) {
        FZ(@"FckZck 1.44: SKSave hook read failed at %p", (void *)fn);
        return NO;
    }
    FZ(@"FckZck 1.44: SKSave target=%p prologue=%08x %08x", (void *)fn, prologue[0], prologue[1]);
    MSHookFunction((void *)fn, (void *)&FZHookSKSaveFn, (void **)&FZOrigSKSaveFn);
    installed = (FZOrigSKSaveFn != NULL);
    FZ(@"FckZck 1.44: SKSave hook %s (orig=%p)", installed ? @"INSTALLED" : @"FAILED", (void *)FZOrigSKSaveFn);
    return installed;
}

static BOOL FZInstallStaticKeyCompletionHook(void) {
    static BOOL done = NO;
    if (done) return YES;
    uintptr_t base = FZSharedModulesBase();
    if (!base) { FZ(@"FckZck 1.44: SK completion hook: SharedModules not found"); return NO; }
    uintptr_t target = base + 0x167bb1c; // _WCCConnectionDefaultDataStoreSaveServerStaticPublicKeyCompletion
    const uint8_t expect[8] = {0xF6, 0x57, 0xBD, 0xA9, 0xF4, 0x4F, 0x01, 0xA9};
    uint8_t got[8] = {0};
    if (!FZReadTaskMemory(target, got, sizeof(got)) || memcmp(got, expect, sizeof(got)) != 0) {
        FZ(@"FckZck 1.44: SK completion prologue mismatch at %p (base=%p got %02x %02x %02x %02x %02x %02x %02x %02x)",
           (void *)target, (void *)base,
           got[0], got[1], got[2], got[3], got[4], got[5], got[6], got[7]);
        return NO;
    }
    MSHookFunction((void *)target, (void *)FZSKHookStub, (void **)&gFZSKOrig);
    done = YES;
    FZ(@"FckZck 1.44: hooked SK completion at %p (base=%p)", (void *)target, (void *)base);
    // 1.40: mid-function patch at completion+0x28 (`mov x19, x0`), capturing
    // the converted error object in x0 before it is stored into x19.
    {
        uintptr_t mid = target + 0x28;
        uint32_t ins = 0;
        const uint32_t expectMov = 0xAA0003F3u; // mov x19, x0
        uintptr_t stub = (uintptr_t)&FZSKMidStub;
        int64_t diff = (int64_t)stub - (int64_t)mid;
        if (!FZReadTaskMemory(mid, &ins, sizeof(ins)) || ins != expectMov) {
            FZ(@"FckZck 1.44: SKMID skipped, insn mismatch at %p got %08x", (void *)mid, ins);
        } else if (diff < -(1LL << 27) || diff >= (1LL << 27) || (diff & 3)) {
            FZ(@"FckZck 1.44: SKMID skipped, stub out of branch range diff=%lld", (long long)diff);
        } else {
            gFZSKMidBack = (void *)(mid + 4);
            uintptr_t page = mid & ~(uintptr_t)0xFFF;
            kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page, 0x1000, FALSE,
                                          VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE);
            if (kr == KERN_SUCCESS) {
                uint32_t patch = 0x14000000u | (uint32_t)((diff >> 2) & 0x3FFFFFF);
                *(volatile uint32_t *)mid = patch;
                vm_protect(mach_task_self(), (vm_address_t)page, 0x1000, FALSE,
                           VM_PROT_READ | VM_PROT_EXECUTE);
                sys_icache_invalidate((void *)mid, 4);
                FZ(@"FckZck 1.44: SKMID hooked mid at %p -> stub %p (back %p)", (void *)mid, (void *)stub, (void *)(mid + 4));
            } else {
                FZ(@"FckZck 1.44: SKMID vm_protect failed kr=%d at %p", (int)kr, (void *)mid);
            }
        }
    }
    return YES;
}

// Decode the strings referenced by the completion body (offsets from the
// SharedModules base observed in the 1.37 runtime dump).
static void FZDumpSharedModulesStrings(uintptr_t base) {
    if (!base) { FZ(@"FckZck 1.44: string dump skipped (no image)"); return; }
    struct { uintptr_t off; const char *name; } items[] = {
        {0x1d60d5b, "s1"},
        {0x1edc377, "s2"},
        {0x1edc3b9, "s3"},
        {0x1ed1812, "s4"},
    };
    for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); i++) {
        char buf[256];
        memset(buf, 0, sizeof(buf));
        if (!FZReadTaskMemory(base + items[i].off, buf, sizeof(buf) - 1)) {
            FZ(@"FckZck 1.44: string %s @+0x%lx read FAILED", items[i].name, (unsigned long)items[i].off);
            continue;
        }
        buf[sizeof(buf) - 1] = 0;
        size_t n = strlen(buf);
        FZ(@"FckZck 1.44: string %s @+0x%lx len=%zu: %s", items[i].name,
           (unsigned long)items[i].off, n, buf);
    }
}

static void FZStripBackupExclusion(NSString *path);

// ---- 1.42: resolve PLT-style stubs used inside the completion ------------
// The completion calls A..G through short stubs (adrp/ldr/br via GOT).
// Resolve each stub's real target, log which image it lives in, and dump
// the target's first 0x800 bytes for offline disassembly.  E is the call
// that produces the error box (word3 == 3 in every captured run).
static uintptr_t gFZLastGot = 0;

// Generic stub resolver: handles adrp+ldr, adrp+add and ldr-literal forms
// with any destination register.  Also records the GOT address it used.
static uintptr_t FZResolveStub(uintptr_t stubAddr) {
    gFZLastGot = 0;
    uint32_t ins[4] = {0};
    if (!FZReadTaskMemory(stubAddr, ins, sizeof(ins))) return 0;
    // adrp Rt, page ; ldr Rt, [Rt, #imm12*8] ; br Rt
    if ((ins[0] & 0x9F000000u) == 0x90000000u) {
        int rt = ins[0] & 0x1F;
        int64_t imm = (int64_t)((ins[0] >> 29) & 3);
        imm = (imm << 19) | (int64_t)((ins[0] >> 5) & 0x7FFFF);
        if (imm & (1LL << 20)) imm -= (1LL << 21);
        uintptr_t page = (stubAddr & ~(uintptr_t)0xFFF) + (uintptr_t)(imm << 12);
        if ((ins[1] & 0xFFC00000u) == 0xF9400000u && ((ins[1] >> 5) & 0x1F) == rt && (ins[1] & 0x1F) == rt) {
            uintptr_t got = page + (uintptr_t)((ins[1] >> 10) & 0xFFF) * 8;
            gFZLastGot = got;
            uint64_t target = 0;
            if (!FZReadTaskMemory(got, &target, sizeof(target))) return 0;
            return (uintptr_t)target;
        }
        if ((ins[1] & 0xFF800000u) == 0x91000000u && ((ins[1] >> 5) & 0x1F) == rt && (ins[1] & 0x1F) == rt) {
            return page + (uintptr_t)((ins[1] >> 10) & 0xFFF);
        }
    }
    // ldr Rt, [pc, #imm19*4] ; br Rt   (literal pool holds the target)
    if ((ins[0] & 0xFF000000u) == 0x58000000u) {
        int64_t imm19 = (int64_t)((ins[0] >> 5) & 0x7FFFF);
        if (imm19 & (1LL << 18)) imm19 -= (1LL << 19);
        uintptr_t pool = stubAddr + (uintptr_t)(imm19 * 4);
        gFZLastGot = pool;
        uint64_t target = 0;
        if (!FZReadTaskMemory(pool, &target, sizeof(target))) return 0;
        return (uintptr_t)target;
    }
    // adrp Rt, page ; add Rt2, Rt, #imm ; br Rt2  (branch via register, no load)
    if ((ins[0] & 0x9F000000u) == 0x90000000u) {
        int rt = ins[0] & 0x1F;
        int64_t imm = (int64_t)((ins[0] >> 29) & 3);
        imm = (imm << 19) | (int64_t)((ins[0] >> 5) & 0x7FFFF);
        if (imm & (1LL << 20)) imm -= (1LL << 21);
        uintptr_t page = (stubAddr & ~(uintptr_t)0xFFF) + (uintptr_t)(imm << 12);
        if ((ins[1] & 0xFF800000u) == 0x91000000u) {
            int rn = (ins[1] >> 5) & 0x1F;
            int rd = ins[1] & 0x1F;
            if (rn == rt) {
                uintptr_t imm12 = (uintptr_t)((ins[1] >> 10) & 0xFFF);
                if (((ins[1] >> 22) & 1) == 1) imm12 <<= 12;
                // this gives an address (GOT slot) if followed by ldr+br pattern we missed,
                // but also can be the final target for add+br. Check br uses rd.
                if ((ins[2] & 0xFFFFFC1Fu) == 0xD61F0000u && ((ins[2] >> 5) & 0x1F) == rd) {
                    // add+br (no load) => target is page+imm12
                    return page + imm12;
                }
            }
        }
    }
    return 0;
}

static void FZDumpStubTargets(void) {
    uintptr_t base = FZSharedModulesBase();
    if (!base) { FZ(@"FckZck 1.44: stub dump skipped (no base)"); return; }
    NSMutableString *out = [NSMutableString stringWithFormat:@"FckZck 1.44 stub targets base=%p\n", (void *)base];
    struct { uintptr_t off; const char *name; BOOL direct; } items[] = {
        {0x17bd504, "A", NO},
        {0x1677268, "B", YES},
        {0x17b25a8, "C", NO},
        {0x17a25c8, "D", NO},
        {0x17abde4, "E", NO},
        {0x17abd80, "F", NO},
        {0x17a3e30, "G", NO},
        {0x17c4ce4, "wrapperInvoke", NO},
        {0x165a078, "logMacro", YES},
        {0x17a6838, "logWriter", NO},
        {0x167669c, "saveFn", YES},
        {0x16767ac, "wrapperFn", YES},
        {0x167bb1c, "completion", YES},
    };
    for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); i++) {
        uintptr_t stub = base + items[i].off;
        uintptr_t tgt = items[i].direct ? stub : FZResolveStub(stub);
        const char *img = "?";
        const char *sym = "?";
        if (tgt) {
            Dl_info info; memset(&info, 0, sizeof(info));
            if (dladdr((void *)tgt, &info)) {
                if (info.dli_fname) img = info.dli_fname;
                if (info.dli_sname) sym = info.dli_sname;
            }
        }
        [out appendFormat:@"STUB %s stub=%p (+0x%lx) target=%p got=%p img=%s sym=%s\n",
            items[i].name, (void *)stub, (unsigned long)items[i].off, (void *)tgt, (void *)gFZLastGot, img, sym];
        {
            uint8_t rawb[64];
            if (FZReadTaskMemory(stub, rawb, sizeof(rawb))) {
                [out appendFormat:@"STUBBYTES %s %p %@\n", items[i].name, (void *)stub, FZHexString(rawb, sizeof(rawb))];
            }
        }
        FZ(@"FckZck 1.44: STUB %s target=%p img=%s sym=%s", items[i].name, (void *)tgt, img, sym);
        if (tgt >= base && tgt < base + 0x4000000) {
            uint8_t *buf = (uint8_t *)malloc(0x800);
            if (buf && FZReadTaskMemory(tgt, buf, 0x800)) {
                [out appendFormat:@"CODE %s target=%p len=0x800\n%@\n", items[i].name, (void *)tgt, FZHexString(buf, 0x800)];
            } else {
                [out appendFormat:@"CODE %s target=%p read FAILED\n", items[i].name, (void *)tgt];
            }
            free(buf);
        }
    }
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (docs) {
        NSString *p = [docs stringByAppendingPathComponent:@"fckzck-stubs.txt"];
        NSError *e = nil;
        BOOL ok = [out writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:&e];
        if (ok) FZStripBackupExclusion(p);
        FZ(@"FckZck 1.44: stub dump ok=%d path=%@ bytes=%lu err=%@", ok, p, (unsigned long)out.length, e ? e : @"(null)");
    }
}

static void FZAppendFileHex(NSMutableString *out, NSString *path, NSUInteger maxBytes) {
    NSData *d = [NSData dataWithContentsOfFile:path];
    if (!d) { [out appendFormat:@"HEX %@ -> (unreadable)\n", path]; return; }
    NSUInteger n = MIN(d.length, maxBytes);
    [out appendFormat:@"HEX %@ (%lu bytes) ", path, (unsigned long)d.length];
    const uint8_t *b = (const uint8_t *)d.bytes;
    for (NSUInteger i = 0; i < n; i++) [out appendFormat:@"%02x", b[i]];
    if (d.length > n) [out appendString:@"..."];
    [out appendString:@"\n"];
}

// 1.38 copies named pull-* vanished before the backup; strip the backup
// exclusion xattr that comes along with copied group-container files and use
// the fckzck-db- prefix that is known to survive.  Also keep a base64 copy of
// the small KV store so the sqlite content can be inspected even if the binary
// copy is skipped again.
static void FZStripBackupExclusion(NSString *path) {
    const char *p = [path fileSystemRepresentation];
    if (!p) return;
    removexattr(p, "com.apple.MobileBackup", XATTR_NOFOLLOW);
    removexattr(p, "com.apple.metadata:com_apple_backup_excludeItem", XATTR_NOFOLLOW);
    NSURL *u = [NSURL fileURLWithPath:path];
    [u setResourceValue:@NO forKey:NSURLIsExcludedFromBackupKey error:nil];
}

static void FZDumpDataStoreArtifacts(NSMutableString *out) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSURL *shared = [fm containerURLForSecurityApplicationGroupIdentifier:@"group.net.whatsapp.WhatsApp.shared"];
    if (!shared) { [out appendString:@"ARTIFACTS: no group.net.whatsapp.WhatsApp.shared container\n"]; return; }
    NSString *base = shared.path;
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    if (!docs) return;
    NSArray *names = @[@"LocalKeyValue.sqlite", @"LocalKeyValue.sqlite-wal", @"LocalKeyValue.sqlite-shm",
                       @"Axolotl.sqlite", @"Axolotl.sqlite-wal", @"Axolotl.sqlite-shm",
                       @"cck.dat", @"connection.dlock", @"consumer_version"];
    for (NSString *n in names) {
        NSString *src = [base stringByAppendingPathComponent:n];
        NSDictionary *a = [fm attributesOfItemAtPath:src error:nil];
        if (!a) { [out appendFormat:@"COPY %@ -> (missing)\n", n]; continue; }
        NSString *dst = [docs stringByAppendingPathComponent:[@"fckzck-db-" stringByAppendingString:n]];
        [fm removeItemAtPath:dst error:nil];
        NSError *e = nil;
        BOOL ok = [fm copyItemAtPath:src toPath:dst error:&e];
        if (ok) FZStripBackupExclusion(dst);
        [out appendFormat:@"COPY %@ -> %d size=%@ perm=%@ err=%@\n", n, ok,
            a[NSFileSize], a[NSFilePosixPermissions], e ? e : @"(null)"];
    }
    // base64 fallback for the KV store (small files, guaranteed text retrieval)
    NSArray *b64 = @[@"LocalKeyValue.sqlite", @"LocalKeyValue.sqlite-wal"];
    NSArray *b64dst = @[@"fckzck-lkv.b64", @"fckzck-lkvwal.b64"];
    for (NSUInteger i = 0; i < b64.count; i++) {
        NSData *d = [NSData dataWithContentsOfFile:[base stringByAppendingPathComponent:b64[i]]];
        if (!d) { [out appendFormat:@"B64 %@ -> (missing)\n", b64[i]]; continue; }
        NSString *s = [d base64EncodedStringWithOptions:0];
        NSString *p = [docs stringByAppendingPathComponent:b64dst[i]];
        NSError *e = nil;
        BOOL ok = [s writeToFile:p atomically:YES encoding:NSASCIIStringEncoding error:&e];
        if (ok) FZStripBackupExclusion(p);
        [out appendFormat:@"B64 %@ -> %d bytes=%lu -> %@\n", b64[i], ok, (unsigned long)d.length, b64dst[i]];
    }
    NSString *dlock = [base stringByAppendingPathComponent:@"connection.dlock"];
    NSData *dd = [NSData dataWithContentsOfFile:dlock];
    if (dd) {
        NSString *txt = [[NSString alloc] initWithData:dd encoding:NSUTF8StringEncoding];
        [out appendFormat:@"DLOCK text: %@\n", txt ? txt : @"(non-UTF8)"];
        FZAppendFileHex(out, dlock, 64);
    }
    FZAppendFileHex(out, [base stringByAppendingPathComponent:@"cck.dat"], 64);
    FZAppendFileHex(out, [base stringByAppendingPathComponent:@"LocalKeyValue.sqlite"], 64);
    FZAppendFileHex(out, [base stringByAppendingPathComponent:@"LocalKeyValue.sqlite-wal"], 64);
    // 1.40: group prefs + consumer_version contents (WA logs its version as
    // 99.99.99.99 in failing sessions; find where that sentinel is stored).
    {
        NSString *prefsSrc = [base stringByAppendingPathComponent:@"Library/Preferences/group.net.whatsapp.WhatsApp.shared.plist"];
        NSString *prefsDst = [docs stringByAppendingPathComponent:@"fckzck-grpprefs.plist"];
        [fm removeItemAtPath:prefsDst error:nil];
        NSError *pe = nil;
        BOOL pok = [fm copyItemAtPath:prefsSrc toPath:prefsDst error:&pe];
        if (pok) FZStripBackupExclusion(prefsDst);
        [out appendFormat:@"GRPREFS copy=%d err=%@\n", pok, pe ? pe : @"(null)"];
        NSDictionary *pd = [NSDictionary dictionaryWithContentsOfFile:prefsSrc];
        if ([pd isKindOfClass:[NSDictionary class]]) {
            NSMutableArray *keys = [[pd allKeys] mutableCopy];
            [keys sortUsingSelector:@selector(compare:)];
            [out appendString:@"GRPREFS keys:\n"];
            for (NSString *k in keys) {
                id v = pd[k];
                NSString *vs;
                if ([v isKindOfClass:[NSData class]]) {
                    vs = [NSString stringWithFormat:@"<data len=%lu>", (unsigned long)[(NSData *)v length]];
                } else {
                    vs = [v description];
                    if (vs.length > 100) vs = [[vs substringToIndex:100] stringByAppendingString:@"..."];
                }
                [out appendFormat:@"  %@ (%@) = %@\n", k, [v class], vs];
            }
        } else {
            [out appendString:@"GRPREFS not a dict / unreadable\n"];
        }
        for (NSString *grp in @[@"group.net.whatsapp.WhatsApp.shared", @"group.net.whatsapp.WhatsApp.private"]) {
            NSURL *gu = [fm containerURLForSecurityApplicationGroupIdentifier:grp];
            if (!gu) continue;
            NSString *cvp = [gu.path stringByAppendingPathComponent:@"consumer_version"];
            NSString *cvs = [NSString stringWithContentsOfFile:cvp encoding:NSUTF8StringEncoding error:nil];
            NSString *trimmed = cvs ? [cvs stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : nil;
            [out appendFormat:@"CONSUMER_VERSION %@ = %@\n", grp, trimmed ? trimmed : @"(unreadable)"];
        }
    }
}

// The app group's Library/Application Support folder is missing on this
// install.  Recreate the standard folders and log the result; if the data
// store was failing because the parent folder was gone, this alone fixes it.
static void FZEnsureDataStoreDirectories(void) {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *groups = @[@"group.net.whatsapp.WhatsApp.shared",
                        @"group.net.whatsapp.WhatsApp.private"];
    for (NSString *g in groups) {
        NSURL *u = [fm containerURLForSecurityApplicationGroupIdentifier:g];
        if (!u) { FZ(@"FckZck 1.44: ensure %@ -> no container", g); continue; }
        NSString *p = [u.path stringByAppendingPathComponent:@"Library/Application Support"];
        NSError *e = nil;
        BOOL ok = [fm createDirectoryAtPath:p withIntermediateDirectories:YES attributes:nil error:&e];
        BOOL isDir = NO;
        BOOL ex = [fm fileExistsAtPath:p isDirectory:&isDir];
        FZ(@"FckZck 1.44: ensure %@ -> %@ ok=%d exists=%d dir=%d err=%@",
           g, p, ok, ex, isDir, e ? e : @"(null)");
    }
}

// 1.41 experiment: both app-group containers hold consumer_version =
// "99.99.99.99" and WA's device-info log reports that as its version even
// though WABuildVersion returns the spoofed version.  A datastore version
// gate seeing a "future" 99.x version may refuse writes (both the static
// key save and the device-capabilities store fail).  Rewrite both files
// to the spoofed version before WA reads them; dump-time artifacts show
// whether WA writes 99.99.99.99 again during the session.
static void FZFixConsumerVersionFiles(void) {
    if (!gVersion) return;
    NSFileManager *fm = [NSFileManager defaultManager];
    for (NSString *grp in @[@"group.net.whatsapp.WhatsApp.shared", @"group.net.whatsapp.WhatsApp.private"]) {
        NSURL *gu = [fm containerURLForSecurityApplicationGroupIdentifier:grp];
        if (!gu) { FZ(@"FckZck 1.44: consumer_version %@ no container", grp); continue; }
        NSString *p = [gu.path stringByAppendingPathComponent:@"consumer_version"];
        NSString *cur = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
        NSString *trimmed = cur ? [cur stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] : nil;
        if ([trimmed isEqualToString:gVersion]) {
            FZ(@"FckZck 1.44: consumer_version %@ already %@", grp, gVersion);
            continue;
        }
        NSError *e = nil;
        BOOL ok = [gVersion writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:&e];
        NSString *after = [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil];
        FZ(@"FckZck 1.44: consumer_version %@ %@ -> %@ ok=%d after=%@ err=%@",
           grp, trimmed ? trimmed : @"(nil)", gVersion, ok, after ? after : @"(nil)", e ? e : @"(null)");
    }
}

// ---- 1.41: sqlite failure capture ----------------------------------------
// WA's Swift datastore surfaces only its own enum errors in WALog; the
// underlying sqlite failure never reaches the log.  Hook the C API entry
// points and log failures with SQL text (counter-capped).
typedef struct FZSqlite3 FZSqlite3;
typedef struct FZSqlite3Stmt FZSqlite3Stmt;
static int (*orig_fzsqlite3_open_v2)(const char *, FZSqlite3 **, int, const char *);
static int (*orig_fzsqlite3_prepare_v2)(FZSqlite3 *, const char *, int, FZSqlite3Stmt **, const char **);
static int (*orig_fzsqlite3_step)(FZSqlite3Stmt *);
static const char * (*fzsqlite3_errmsg)(FZSqlite3 *);
static FZSqlite3 * (*fzsqlite3_db_handle)(FZSqlite3Stmt *);

static int new_fzsqlite3_open_v2(const char *filename, FZSqlite3 **ppDb, int flags, const char *zVfs) {
    int rc = orig_fzsqlite3_open_v2(filename, ppDb, flags, zVfs);
    static int n = 0;
    if (rc != 0 && n < 20) {
        n++;
        const char *em = (ppDb && *ppDb && fzsqlite3_errmsg) ? fzsqlite3_errmsg(*ppDb) : "(null)";
        FZ(@"FckZck 1.44: sqlite3_open_v2 FAILED rc=%d path=%s errmsg=%s", rc, filename ? filename : "(null)", em ? em : "(null)");
    }
    return rc;
}

static int new_fzsqlite3_prepare_v2(FZSqlite3 *db, const char *zSql, int nByte, FZSqlite3Stmt **ppStmt, const char **pzTail) {
    int rc = orig_fzsqlite3_prepare_v2(db, zSql, nByte, ppStmt, pzTail);
    static int n = 0;
    if (rc != 0 && n < 30) {
        n++;
        const char *em = (db && fzsqlite3_errmsg) ? fzsqlite3_errmsg(db) : "(null)";
        FZ(@"FckZck 1.44: sqlite3_prepare FAILED rc=%d sql=%.200s errmsg=%s db=%p", rc, zSql ? zSql : "(null)", em ? em : "(null)", db);
    }
    return rc;
}

static int new_fzsqlite3_step(FZSqlite3Stmt *stmt) {
    int rc = orig_fzsqlite3_step(stmt);
    static int n = 0;
    if (rc != 0 && rc != 100 && rc != 101 && n < 30) {
        n++;
        FZSqlite3 *db = fzsqlite3_db_handle ? fzsqlite3_db_handle(stmt) : NULL;
        const char *em = (db && fzsqlite3_errmsg) ? fzsqlite3_errmsg(db) : "(null)";
        FZ(@"FckZck 1.44: sqlite3_step FAILED rc=%d errmsg=%s stmt=%p db=%p", rc, em ? em : "(null)", stmt, db);
    }
    return rc;
}

static BOOL FZInstallSqliteHooks(void) {
    static BOOL done = NO;
    if (done) return YES;
    void *pOpen = dlsym(RTLD_DEFAULT, "sqlite3_open_v2");
    void *pPrepare = dlsym(RTLD_DEFAULT, "sqlite3_prepare_v2");
    void *pStep = dlsym(RTLD_DEFAULT, "sqlite3_step");
    if (!pOpen || !pPrepare || !pStep) {
        FZ(@"FckZck 1.44: sqlite symbols missing open=%p prepare=%p step=%p", pOpen, pPrepare, pStep);
        return NO;
    }
    fzsqlite3_errmsg = (const char * (*)(FZSqlite3 *))dlsym(RTLD_DEFAULT, "sqlite3_errmsg");
    fzsqlite3_db_handle = (FZSqlite3 * (*)(FZSqlite3Stmt *))dlsym(RTLD_DEFAULT, "sqlite3_db_handle");
    MSHookFunction(pOpen, (void *)new_fzsqlite3_open_v2, (void **)&orig_fzsqlite3_open_v2);
    MSHookFunction(pPrepare, (void *)new_fzsqlite3_prepare_v2, (void **)&orig_fzsqlite3_prepare_v2);
    MSHookFunction(pStep, (void *)new_fzsqlite3_step, (void **)&orig_fzsqlite3_step);
    done = YES;
    FZ(@"FckZck 1.44: sqlite hooks installed");
    return YES;
}

// WADataStore.PersistentKeyValueStoreCache is the ObjC-visible KV cache.  A
// failed synchronize here is a prime suspect for the static-key save error.
static BOOL (*orig_kvSynchronize)(id, SEL, NSError **);
static BOOL new_kvSynchronize(id self, SEL _cmd, NSError **err) {
    BOOL r = orig_kvSynchronize(self, _cmd, err);
    if (!r || (err && *err)) {
        FZ(@"FckZck 1.44: KVStoreCache synchronize ok=%d err=%@", r, (err && *err) ? *err : @"(null)");
    }
    return r;
}

static void (*orig_kvSetData)(id, SEL, id, id);
static void new_kvSetData(id self, SEL _cmd, id data, id key) {
    @try {
        NSString *k = [key isKindOfClass:[NSString class]] ? key : [key description];
        if (k && ([k rangeOfString:@"static" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                  [k rangeOfString:@"server" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                  [k rangeOfString:@"connection" options:NSCaseInsensitiveSearch].location != NSNotFound)) {
            NSUInteger len = [data isKindOfClass:[NSData class]] ? [(NSData *)data length] : 0;
            FZ(@"FckZck 1.44: KVStoreCache setData key=%@ len=%lu class=%@", k, (unsigned long)len, [data class]);
        }
    } @catch (NSException *e) {}
    orig_kvSetData(self, _cmd, data, key);
}

static BOOL FZInstallKVStoreCacheHooks(void) {
    static BOOL done = NO;
    if (done) return YES;
    Class target = nil;
    int count = objc_getClassList(NULL, 0);
    if (count > 0) {
        Class *classes = (Class *)malloc(sizeof(Class) * (size_t)count);
        if (classes) {
            count = objc_getClassList(classes, count);
            for (int i = 0; i < count; i++) {
                const char *n = class_getName(classes[i]);
                if (n && strstr(n, "PersistentKeyValueStoreCache")) { target = classes[i]; break; }
            }
            free(classes);
        }
    }
    if (!target) { FZ(@"FckZck 1.44: PersistentKeyValueStoreCache not found yet"); return NO; }
    SEL s1 = sel_registerName("synchronizeWithError:");
    if (class_getInstanceMethod(target, s1)) {
        MSHookMessageEx(target, s1, (IMP)new_kvSynchronize, (IMP *)&orig_kvSynchronize);
        FZ(@"FckZck 1.44: hooked %s synchronizeWithError:", class_getName(target));
    }
    SEL s2 = sel_registerName("setData:forKey:");
    if (class_getInstanceMethod(target, s2)) {
        MSHookMessageEx(target, s2, (IMP)new_kvSetData, (IMP *)&orig_kvSetData);
        FZ(@"FckZck 1.44: hooked %s setData:forKey:", class_getName(target));
    }
    done = YES;
    return YES;
}

static void FZDumpStaticKeyFailure(NSString *logLine) {
    static BOOL done = NO;
    if (done) return;
    done = YES;
    void *bt[80];
    int n = backtrace(bt, 80);
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"FckZck 1.44 static-key failure dump\nDate: %@\nPID: %d\nFrames: %d\nLOG: %@\n\n",
        [NSDate date], getpid(), n, logLine ? logLine : @"(nil)"];
    if (gSKCompletionSummary) [out appendFormat:@"CAPTURED %@\n\n", gSKCompletionSummary];
    if (gSKMidSummary) [out appendFormat:@"CAPTURED-MID %@\n\n", gSKMidSummary];
    int dumped = 0;
    for (int i = 0; i < n; i++) {
        Dl_info info; memset(&info, 0, sizeof(info));
        if (!dladdr(bt[i], &info) || !info.dli_fname) {
            [out appendFormat:@"BT[%02d] %p <unknown>\n", i, bt[i]];
            continue;
        }
        uintptr_t base = (uintptr_t)info.dli_fbase;
        uintptr_t pc = (uintptr_t)bt[i];
        [out appendFormat:@"BT[%02d] %p %s +0x%llx sym=%s\n", i, bt[i], info.dli_fname,
            (unsigned long long)(pc - base), info.dli_sname ? info.dli_sname : "?"];
        BOOL interesting = (strstr(info.dli_fname, "WhatsApp.app") != NULL ||
                            strstr(info.dli_fname, "SharedModules") != NULL);
        if (interesting && dumped < 20) {
            size_t before = 0x2000, after = 0x1000;
            uintptr_t start = (pc > base + before) ? (pc - before) : base;
            size_t len = before + after;
            uint8_t *buf = (uint8_t *)malloc(len);
            if (buf && FZReadTaskMemory(start, buf, len)) {
                [out appendFormat:@"CODE[%02d] image_base=0x%llx start=0x%llx len=0x%zx\n",
                    i, (unsigned long long)base, (unsigned long long)start, len];
                [out appendString:FZHexString(buf, len)];
                [out appendString:@"\n"];
                dumped++;
            } else {
                [out appendFormat:@"CODE[%02d] read failed start=0x%llx len=0x%zx\n",
                    i, (unsigned long long)start, len];
            }
            free(buf);
        }
    }
    [out appendString:@"\n===== DIRECTORIES =====\n"];
    FZDumpDirectories(out);
    [out appendString:@"\n===== DATA STORE ARTIFACTS =====\n"];
    FZDumpDataStoreArtifacts(out);
    NSString *dir = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
    NSString *path = [dir stringByAppendingPathComponent:@"fckzck-bt.txt"];
    NSError *e = nil;
    BOOL ok = [out writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&e];
    BOOL okMedia = [out writeToFile:@"/var/mobile/Media/Downloads/fckzck-bt.txt"
                          atomically:YES encoding:NSUTF8StringEncoding error:nil];
    FZ(@"FckZck 1.44: static-key dump written=%d media=%d path=%@ bytes=%lu err=%@",
       ok, okMedia, path, (unsigned long)out.length, e ? e : @"(null)");
}
// -------------------------------------------------------------------------

static NSString *FZMD5(NSString *text) {
    const char *c = [text UTF8String];
    unsigned char d[CC_MD5_DIGEST_LENGTH];
    CC_MD5(c, (CC_LONG)strlen(c), d);
    NSMutableString *out = [NSMutableString string];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) [out appendFormat:@"%02x", d[i]];
    return out;
}

static void FZLoadConfig(void) {
    NSString *wanted = DEFAULT_VERSION;
    NSDictionary *cfg = [NSDictionary dictionaryWithContentsOfFile:@"/var/mobile/Library/Preferences/com.ifilipis.fckzck.plist"];
    NSString *v = cfg[@"version"];
    id skip = cfg[@"skipEmptyRefCert"];
    if ([skip respondsToSelector:@selector(boolValue)]) gSkipEmptyRefCert = [skip boolValue];
    // 1.26: the 120 s history_sync_timeout logout is blocked by default (plist key
    // blockHistoryTimeoutLogout can turn it off) and the bootstrap is completed by hand.
    gBlockHistoryTimeoutLogout = YES;
    id bl = cfg[@"blockHistoryTimeoutLogout"];
    if ([bl respondsToSelector:@selector(boolValue)]) gBlockHistoryTimeoutLogout = [bl boolValue];
    gBlockLogoutReason = 11;
    FZ(@"FckZck 1.26: blockHistoryTimeoutLogout=%d reason=%lld", gBlockHistoryTimeoutLogout, gBlockLogoutReason);
    id ff = cfg[@"forceFinishBootstrapSeconds"];
    if ([ff isKindOfClass:[NSNumber class]]) gForceFinishSeconds = [ff intValue];
    FZ(@"FckZck: forceFinishBootstrapSeconds=%d", gForceFinishSeconds);
    id so = cfg[@"signalDeprecatedOverride"];
    if ([so isKindOfClass:[NSNumber class]]) gDeprecatedOverride = [so intValue];
    FZ(@"FckZck: signalDeprecatedOverride=%d", gDeprecatedOverride);
    id lf = cfg[@"lidFallback"];
    if ([lf respondsToSelector:@selector(boolValue)]) gLidFallback = [lf boolValue];
    FZ(@"FckZck: lidFallback=%d", gLidFallback);
    // Keep stock failure handling; the compatibility path is only activated
    // when runWhenInitialSyncFinished is actually reached.
    gHistoryMode = @"stock";
    FZ(@"FckZck 1.25: historySyncFailureMode=%@ (fixed)", gHistoryMode);
    // 1.32: NEVER spoof isInitialSyncFinished. The key is ignored on purpose;
    // leaving it in the plist is harmless.
    if (cfg[@"forceInitialSyncFinished"]) {
        FZ(@"FckZck 1.32: forceInitialSyncFinished key present but IGNORED (no spoofing)");
    }
    gForceInitialSyncFinished = NO;
    FZ(@"FckZck 1.32: forceInitialSyncFinished=%d (must stay NO)", gForceInitialSyncFinished);
    id fs = cfg[@"forceSyncState"];
    if ([fs isKindOfClass:[NSNumber class]]) { gForceSyncState = fs; FZ(@"FckZck: forceSyncState=%@", fs); } else { FZ(@"FckZck: forceSyncState default=%@", gForceSyncState); }
    // 1.26.2: declare iOS 15 to the server (ClientPayload.UserAgent) and, optionally, to the app.
    // plist keys: osVersion (string, default OFF, e.g. "15.8.3"), osBuildNumber (e.g. "19H386"),
    //             spoofLocalOS (bool, default NO) = also fake UIDevice / NSProcessInfo inside the app.
    // 1.26.4: OFF by default. A fake iOS 15 on an iPhone 6 (max iOS 12) is an impossible device/OS
    // pair; with it active the connection was dropped right after the handshake. Opt in via plist.
    gOsVersion = nil;
    gOsBuild = nil;
    id ov = cfg[@"osVersion"];
    if ([ov isKindOfClass:[NSString class]]) gOsVersion = ([(NSString *)ov length] ? ov : nil);
    id ob = cfg[@"osBuildNumber"];
    if ([ob isKindOfClass:[NSString class]]) gOsBuild = ([(NSString *)ob length] ? ob : nil);
    id la = cfg[@"logAll"];
    if ([la respondsToSelector:@selector(boolValue)]) gLogAll = [la boolValue];
    id sl = cfg[@"spoofLocalOS"];
    if ([sl respondsToSelector:@selector(boolValue)]) gSpoofLocalOS = [sl boolValue];
    FZ(@"FckZck 1.26.2: osVersion=%@ osBuildNumber=%@ spoofLocalOS=%d", gOsVersion ? gOsVersion : @"(off)", gOsBuild ? gOsBuild : @"(off)", gSpoofLocalOS);
    if ([v isKindOfClass:[NSString class]] && v.length) wanted = v;
    else FZ(@"FckZck: no config found, using default version");

    NSMutableArray *parts = [[wanted componentsSeparatedByString:@"."] mutableCopy];
    if (parts.count == 3) [parts insertObject:@"2" atIndex:0];
    BOOL ok = (parts.count == 4);
    int nums[4] = {0, 0, 0, 0};
    for (NSUInteger i = 0; ok && i < 4; i++) {
        NSString *p = parts[i];
        NSScanner *sc = [NSScanner scannerWithString:p];
        int n = 0;
        if (![sc scanInt:&n] || ![sc isAtEnd] || n < 0) ok = NO; else nums[i] = n;
    }
    if (!ok) {
        FZ(@"FckZck: invalid version '%@', using default", wanted);
        wanted = DEFAULT_VERSION;
        parts = [[wanted componentsSeparatedByString:@"."] mutableCopy];
        for (int i = 0; i < 4; i++) nums[i] = [parts[i] intValue];
    }
    for (int i = 0; i < 4; i++) gNum[i] = nums[i];
    gVersion = [NSString stringWithFormat:@"%d.%d.%d.%d", nums[0], nums[1], nums[2], nums[3]];
    gHash = FZMD5(gVersion);
    FZ(@"FckZck: spoofing version %@ (hash %@)", gVersion, gHash);
}


// FckZck - keeps WhatsApp alive on old iOS versions.
// Original tweak by ifilipis. Continued with the platform-deprecation fix.


static NSDate * (*_orig_WAAppExpirationDate)();
static NSDate * (*_orig_WADeprecatedPlatformCutOffDate)();
static NSDate * (*_orig_WABuildDate)();
static NSString * (*_orig_WABuildVersion)(void *, void *);
static NSString * (*_orig_WABuildHash)();
static BOOL (*_orig_WAIsPlatformDeprecated)(void);
static BOOL (*_orig_WAShouldShowPlatformDeprecationNags)(void);

static NSDate *_new_WAAppExpirationDate() {
    FZ(@"_new_WAAppExpirationDate called");
    return [NSDate dateWithTimeIntervalSinceNow:31536000];
}

static NSDate *_new_WADeprecatedPlatformCutOffDate() {
    FZ(@"_new_WADeprecatedPlatformCutOffDate called");
    return [NSDate dateWithTimeIntervalSinceNow:31536000];
}

static NSDate *_new_WABuildDate() {
    FZ(@"_new_WABuildDate called");
    return [NSDate date];
}

static NSString *_new_WABuildVersion(void *arg1, void *arg2) {
    static int calls = 0;
    if (calls < 6) {
        calls++;
        FZ(@"_new_WABuildVersion -> %@", gVersion ? gVersion : @"(nil)");
    }
    return gVersion;
}

static NSString *_new_WABuildHash() {
    FZ(@"_new_WABuildHash called");
    return gHash;
}

// The platform-deprecation check: the app asks "is this OS too old?" and,
// if so, shows the "update WhatsApp" wall. We always answer NO.
static BOOL _new_WAIsPlatformDeprecated(void) {
    FZ(@"_new_WAIsPlatformDeprecated called -> NO");
    return NO;
}

static BOOL _new_WAShouldShowPlatformDeprecationNags(void) {
    FZ(@"_new_WAShouldShowPlatformDeprecationNags called -> NO");
    return NO;
}

// Looks a symbol up in SharedModules and hooks it. Symbols there are prefixed
// with an underscore and must be looked up in that image, not with a NULL image
// (that is why the old commented-out WAIsPlatformDeprecated hook never worked).
static void hookSymbol(MSImageRef image, const char *name, void *replacement, void **original) {
    void *symbol = MSFindSymbol(image, name);
    if (symbol) {
        MSHookFunction(symbol, replacement, original);
        FZ(@"FckZck: hooked %s", name);
    } else {
        FZ(@"FckZck: failed to find %s", name);
    }
}

// ---- Stanza / pairing inspection ------------------------------------------
// Logs the structure of "iq ns=md" stanzas and every iq error (tags, attribute
// names/values, and byte LENGTHS of binary payloads -- never the bytes). Digit
// runs of 6+ (phone numbers, ids) are masked as '#'.
@protocol FZElem <NSObject>
- (NSString *)name;
- (NSDictionary *)attributesStringDictionary;
- (NSArray *)children;
- (NSData *)dataValue;
@end

static NSString *FZMask(NSString *s) {
    if (!s) return @"";
    static NSRegularExpression *re;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        re = [NSRegularExpression regularExpressionWithPattern:@"[0-9]{6,}" options:0 error:nil];
    });
    return [re stringByReplacingMatchesInString:s options:0 range:NSMakeRange(0, s.length) withTemplate:@"#"];
}

static NSString *FZDesc(id o) {
    if (!o) return @"nil";
    if ([o isKindOfClass:[NSData class]]) return [NSString stringWithFormat:@"NSData(%lu bytes)", (unsigned long)[(NSData *)o length]];
    if ([o isKindOfClass:[NSString class]]) return [NSString stringWithFormat:@"NSString(%lu chars)", (unsigned long)[(NSString *)o length]];
    NSString *x = [NSString stringWithFormat:@"%@", o];
    if (x.length > 400) x = [x substringToIndex:400];
    return [NSString stringWithFormat:@"%@ %@", NSStringFromClass([o class]), FZMask(x)];
}

// -------------------------------------------------------------------------
// 1.32: full-history request (reconstruction from BUILD-1.32.md).
//
// 1.26.x forced the companion bootstrap to "finished" so iOS 12 would not
// log out after ~120 s (history_sync_timeout). Side effect: the primary
// phone believed history sync was already done, so it never sent RECENT/FULL
// chunks and both devices showed "Sync paused".
//
// 1.32 keeps the logout safety net but:
//   - never spoofs isInitialSyncFinished (see new_isInit / new_runWhen below)
//   - forces requireFullSync = YES in DeviceProps at pair time
//   - raises HistorySyncConfig limits
//
// KVC is used instead of hardcoded protobuf class/method names, because those
// are generated per WhatsApp build. Every attempt is logged to fckzck.log.
static NSMutableSet *gFZFullSyncHookedClasses;
static NSMutableSet *gFZSetLogged;
typedef struct { Class cls; IMP orig; } FZOrigEntry;
static FZOrigEntry gFZOrigEntries[128];
static int gFZOrigCount = 0;

static void FZSetKeyValue(id obj, NSString *key, id value) {
    if (!obj || !key) return;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gFZSetLogged = [NSMutableSet set]; });
    NSString *lk = [NSString stringWithFormat:@"%@:%@", NSStringFromClass([obj class]), key];
    BOOL ok = NO;
    @try {
        [obj setValue:value forKey:key];
        ok = YES;
    } @catch (NSException *e) {
        ok = NO;
    }
    if (![gFZSetLogged containsObject:lk]) {
        [gFZSetLogged addObject:lk];
        FZ(@"FckZck 1.32: %@ %@=%@ on %@", ok ? @"set" : @"no setter for", key, value, NSStringFromClass([obj class]));
    }
}

static void FZForceFullHistoryInProps(id props) {
    if (!props) return;
    FZ(@"FckZck 1.32: forcing full-history config on %@", NSStringFromClass([props class]));
    // DeviceProps / client-props
    FZSetKeyValue(props, @"requireFullSync", @YES);
    FZSetKeyValue(props, @"historyRequireFullSync", @YES);
    // HistorySyncConfig limits (365 days, 512 MB full, 1024 MB quota, 90 days recent)
    FZSetKeyValue(props, @"historyFullSyncDaysLimit", @365);
    FZSetKeyValue(props, @"historyFullSyncSizeMbLimit", @512);
    FZSetKeyValue(props, @"historyStorageQuotaMb", @1024);
    FZSetKeyValue(props, @"historyRecentSyncDaysLimit", @90);
    FZSetKeyValue(props, @"onDemandReady", @YES);
    FZSetKeyValue(props, @"isOnDemandReady", @YES);
}

static id FZFullSyncInit(id self, SEL _cmd) {
    Class cls = object_getClass(self);
    IMP orig = NULL;
    for (int i = 0; i < gFZOrigCount; i++) {
        if (gFZOrigEntries[i].cls == cls) { orig = gFZOrigEntries[i].orig; break; }
    }
    id result = orig ? ((id (*)(id, SEL))orig)(self, _cmd) : self;
    FZForceFullHistoryInProps(result);
    return result;
}

static void FZInstallFullSyncHooks(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gFZFullSyncHookedClasses = [NSMutableSet set];
    });
    unsigned int count = 0;
    Class *classes = objc_copyClassList(&count);
    if (!classes) { FZ(@"FckZck 1.32: objc_copyClassList returned NULL"); return; }
    for (unsigned int i = 0; i < count; i++) {
        const char *cn = class_getName(classes[i]);
        if (!cn) continue;
        BOOL match = (strstr(cn, "DeviceProps") != NULL) ||
                     (strstr(cn, "HistorySyncConfig") != NULL) ||
                     (strstr(cn, "HistorySync") != NULL && strstr(cn, "Config") != NULL);
        if (!match) continue;
        NSString *key = [NSString stringWithUTF8String:cn];
        if ([gFZFullSyncHookedClasses containsObject:key]) continue;
        Method m = class_getInstanceMethod(classes[i], sel_registerName("init"));
        if (!m) continue;
        const char *enc = method_getTypeEncoding(m);
        if (!enc || strcmp(enc, "@16@0:8") != 0) continue;
        // Capture the real implementation BEFORE hooking. Substrate may report a
        // NULL original for inherited methods; without this fallback our init
        // replacement would return an uninitialised object.
        IMP original = method_getImplementation(m);
        if (!original) continue;
        if (gFZOrigCount >= 128) { free(classes); return; }
        IMP reported = NULL;
        MSHookMessageEx(classes[i], sel_registerName("init"), (IMP)FZFullSyncInit, &reported);
        gFZOrigEntries[gFZOrigCount].cls = classes[i];
        gFZOrigEntries[gFZOrigCount].orig = original;
        gFZOrigCount++;
        [gFZFullSyncHookedClasses addObject:key];
        FZ(@"FckZck 1.32: hooked init on %s", cn);
    }
    free(classes);
    FZ(@"FckZck 1.32: full-history classes hooked=%lu", (unsigned long)gFZFullSyncHookedClasses.count);
}
// -------------------------------------------------------------------------

static void FZDumpElem(id<FZElem> e, int depth, NSMutableString *out) {
    if (!e || depth > 8) return;
    NSString *indent = [@"" stringByPaddingToLength:(NSUInteger)(depth * 2) withString:@" " startingAtIndex:0];
    NSMutableString *attrs = [NSMutableString string];
    NSDictionary *d = [e respondsToSelector:@selector(attributesStringDictionary)] ? [e attributesStringDictionary] : nil;
    for (id k in d) {
        NSString *v = [NSString stringWithFormat:@"%@", d[k]];
        if (v.length > 60) v = [[v substringToIndex:60] stringByAppendingString:@"..."];
        [attrs appendFormat:@" %@=\"%@\"", k, FZMask(v)];
    }
    NSData *data = [e respondsToSelector:@selector(dataValue)] ? [e dataValue] : nil;
    NSString *dstr = data.length ? [NSString stringWithFormat:@" [%lu bytes]", (unsigned long)data.length] : @"";
    [out appendFormat:@"%@<%@%@>%@\n", indent, [e name], attrs, dstr];
    NSArray *kids = [e respondsToSelector:@selector(children)] ? [e children] : nil;
    for (id c in kids) FZDumpElem((id<FZElem>)c, depth + 1, out);
}
// -------------------------------------------------------------------------

// ---- Class dump (discovery) -----------------------------------------------
// 20 s after launch, writes the names + method selectors + type encodings of
// every class related to pairing / companion / ADV / stanzas to
// <app Documents>/fckzck-classes.txt. Only in the main WhatsApp apps.
__attribute__((unused)) static void FZDumpClassesMatching(NSArray *pats, NSString *fname) {
    NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
    if (![bid isEqualToString:@"net.whatsapp.WhatsApp"] && ![bid isEqualToString:@"net.whatsapp.WhatsAppSMB"]) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20 * NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSMutableString *out = [NSMutableString string];
        unsigned int n = 0;
        Class *classes = objc_copyClassList(&n);
        for (unsigned int i = 0; i < n; i++) {
            const char *cn = class_getName(classes[i]);
            if (!cn) continue;
            NSString *name = [NSString stringWithUTF8String:cn];
            if (!name) continue;
            BOOL hit = NO;
            for (NSString *p in pats) {
                if ([name rangeOfString:p].location != NSNotFound) { hit = YES; break; }
            }
            if (!hit) continue;
            Class sup = class_getSuperclass(classes[i]);
            [out appendFormat:@"\n@%@ : %s\n", name, sup ? class_getName(sup) : "-"];
            unsigned int mc = 0;
            Method *ms = class_copyMethodList(classes[i], &mc);
            for (unsigned int j = 0; j < mc; j++) {
                const char *enc = method_getTypeEncoding(ms[j]);
                [out appendFormat:@"  - %s  %s\n", sel_getName(method_getName(ms[j])), enc ? enc : ""];
            }
            free(ms);
            if (out.length > 1500000) break;
        }
        free(classes);
        NSArray *dirs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSString *path = [[dirs firstObject] stringByAppendingPathComponent:fname];
        [out writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
        FZ(@"FckZck: class dump %@ written (%lu bytes)", fname, (unsigned long)out.length);
    });
}
// -------------------------------------------------------------------------

// ---- ClientPayload.UserAgent OS-version experiment -------------------------
static void (*orig_setOsVersion)(id, SEL, id);
static void new_setOsVersion(id self, SEL _cmd, id v) {
    FZ(@"FckZck: UserAgent.setOsVersion(%@) -> %@", v, gOsVersion ? gOsVersion : @"(unchanged)");
    orig_setOsVersion(self, _cmd, gOsVersion ? gOsVersion : v);
}

static void (*orig_setOsBuildNumber)(id, SEL, id);
static void new_setOsBuildNumber(id self, SEL _cmd, id v) {
    FZ(@"FckZck: UserAgent.setOsBuildNumber(%@) -> %@", v, gOsBuild ? gOsBuild : @"(unchanged)");
    orig_setOsBuildNumber(self, _cmd, gOsBuild ? gOsBuild : v);
}

static void (*orig_setDevice)(id, SEL, id);
static void new_setDevice(id self, SEL _cmd, id v) {
    FZ(@"FckZck: UserAgent.setDevice(%@)", v);
    orig_setDevice(self, _cmd, v);
}

static void (*orig_setManufacturer)(id, SEL, id);
static void new_setManufacturer(id self, SEL _cmd, id v) {
    FZ(@"FckZck: UserAgent.setManufacturer(%@)", v);
    orig_setManufacturer(self, _cmd, v);
}

static void FZHookSetter(Class c, const char *selName, IMP repl, IMP *orig) {
    SEL sel = sel_registerName(selName);
    Method m = class_getInstanceMethod(c, sel);
    if (!m) { FZ(@"FckZck: UserAgent has no %s", selName); return; }
    const char *enc = method_getTypeEncoding(m);
    if (!enc || strcmp(enc, "v24@0:8@16") != 0) {
        FZ(@"FckZck: UserAgent %s has unexpected type %s, not hooked", selName, enc ? enc : "?");
        return;
    }
    MSHookMessageEx(c, sel, repl, orig);
    FZ(@"FckZck: hooked UserAgent %s", selName);
}

static BOOL FZInstallUserAgentHooks(void) {
    Class c = objc_getClass("WAPBClientPayload_UserAgent");
    if (!c) return NO;
    unsigned int mc = 0;
    Method *ms = class_copyMethodList(c, &mc);
    NSMutableArray *names = [NSMutableArray array];
    for (unsigned int j = 0; j < mc; j++) {
        const char *n = sel_getName(method_getName(ms[j]));
        if (strncmp(n, "set", 3) == 0) {
            const char *enc = method_getTypeEncoding(ms[j]);
            [names addObject:[NSString stringWithFormat:@"%s(%s)", n, enc ? enc : ""]];
        }
    }
    free(ms);
    FZ(@"FckZck: UserAgent setters: %@", [names componentsJoinedByString:@" "]);
    FZHookSetter(c, "setOsVersion:", (IMP)new_setOsVersion, (IMP *)&orig_setOsVersion);
    FZHookSetter(c, "setOsBuildNumber:", (IMP)new_setOsBuildNumber, (IMP *)&orig_setOsBuildNumber);
    FZHookSetter(c, "setDevice:", (IMP)new_setDevice, (IMP *)&orig_setDevice);
    FZHookSetter(c, "setManufacturer:", (IMP)new_setManufacturer, (IMP *)&orig_setManufacturer);
    return YES;
}
// -------------------------------------------------------------------------

// ---- History-sync bootstrap (companion login) -------------------------------
// Log 5: pairing + app-state sync work, but history sync never starts and after
// ~120 s the app logs itself out ("history_sync_timeout"). These hooks (a) log
// what the history-sync service receives and (b) change what happens on failure.
// Config key historySyncFailureMode (string):
//   "continue" (default) - on failure behave as if the initial sync finished
//   "ignore"             - on failure do nothing (loading screen may stay)
//   "stock"              - original behaviour (logout)
static void FZFinishBootstrap(const char *why);
static void (*orig_hsInitial)(id, SEL);
static void new_hsInitial(id self, SEL _cmd) {
    FZ(@"FckZck: CompanionBootstrapLoading.handleInitialHistorySync called");
    gInitialCalled = YES;
    orig_hsInitial(self, _cmd);
}

static void (*orig_hsFailure)(id, SEL, id);
static void new_hsFailure(id self, SEL _cmd, id reason) {
    FZ(@"FckZck: CompanionBootstrapLoading.handleHistorySyncFailure(%@) mode=%@", FZDesc(reason), gHistoryMode);
    if ([gHistoryMode isEqualToString:@"stock"]) { orig_hsFailure(self, _cmd, reason); return; }
    if ([gHistoryMode isEqualToString:@"continue"] && orig_hsInitial) {
        FZ(@"FckZck: -> treating failure as finished (calling original handleInitialHistorySync)");
        orig_hsInitial(self, _cmd);
    } else {
        FZ(@"FckZck: -> failure ignored");
    }
}

static void (*orig_hsHandle)(id, SEL, id, id);
static void new_hsHandle(id self, SEL _cmd, id msg, id stanza) {
    gHistSvc = self;
    @try {
        NSMutableString *line = [NSMutableString stringWithFormat:@"FckZck: HistorySyncService.handleMessage class=%@", NSStringFromClass([msg class])];
        NSArray *paths = @[@"type",
                           @"historySyncNotification.syncType",
                           @"historySyncNotification.chunkOrder",
                           @"historySyncNotification.progress",
                           @"historySyncNotification.fileLength",
                           @"historySyncNotification.hasDirectPath",
                           @"historySyncNotification.hasInitialHistBootstrapInlinePayload",
                           @"appStateSyncKeyShare.keys.@count"];
        for (NSString *kp in paths) {
            id v = nil;
            @try { v = [msg valueForKeyPath:kp]; } @catch (NSException *e) { v = nil; }
            if ([v isKindOfClass:[NSNumber class]]) [line appendFormat:@" %@=%@", kp, v];
        }
        FZ(@"%@", line);
    } @catch (NSException *e) {}
    // 1.26: decide BEFORE the original runs (it consumes the notification, which is why the
    // 1.25 check after the call never matched). hasInitialHistBootstrapInlinePayload is a
    // plain NSNumber, the same key the log line above already prints successfully.
    BOOL isBootstrapInline = NO;
    @try {
        id st  = [msg valueForKeyPath:@"historySyncNotification.syncType"];
        id has = [msg valueForKeyPath:@"historySyncNotification.hasInitialHistBootstrapInlinePayload"];
        isBootstrapInline = [st respondsToSelector:@selector(integerValue)] && [st integerValue] == 0 &&
                            [has respondsToSelector:@selector(boolValue)] && [has boolValue];
    } @catch (NSException *e) { isBootstrapInline = NO; }
    orig_hsHandle(self, _cmd, msg, stanza);

    if (gAutoFinishInitialBootstrap && isBootstrapInline && !gBootstrapSeen) {
        gBootstrapSeen = YES;
        // 1.32: do NOT set gForceInitialSyncFinished here. We release the
        // bootstrap UI via FZFinishBootstrap, but the real sync state must stay
        // "not finished" so the primary keeps sending history chunks.
        FZ(@"FckZck 1.32: INITIAL_BOOTSTRAP received; releasing bootstrap UI without spoofing sync state");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            FZFinishBootstrap("INITIAL_BOOTSTRAP received");
        });
    }
}

static void (*orig_preKeyFail)(id, SEL, id);
static void new_preKeyFail(id self, SEL _cmd, id err) {
    FZ(@"FckZck: CompanionRegistrationLogger.handlePreKeysUploadFail(%@)", FZDesc(err));
    orig_preKeyFail(self, _cmd, err);
}


// UI controller state (the 120 s history-sync timeout decides based on this).
// Logs every change of the value. Optional override via plist key
// forceSyncState (integer) to experiment with the "finished" value.
static long long (*orig_syncState)(id, SEL);
static long long new_syncState(id self, SEL _cmd) {
    long long v = orig_syncState(self, _cmd);
    static long long last = -9999;
    if (v != last) { FZ(@"FckZck: HistorySync UI currentSyncState=%lld", v); last = v; }
    if (gForceSyncState) return [gForceSyncState longLongValue];
    return v;
}


static BOOL FZHookIfPresent(Class c, const char *selName, const char *wantEnc, IMP repl, IMP *orig);

// 1.20 diagnostic hooks discovered from the class dump.
// These deliberately OBSERVE the real History Sync state; they do not force completion.
static BOOL (*orig_deviceInitial)(id, SEL);
static BOOL new_deviceInitial(id self, SEL _cmd) {
    BOOL v = orig_deviceInitial(self, _cmd);
    static int last = -1;
    if (last != (int)v) { last = (int)v; FZ(@"FckZck: HistorySyncDevice.isInitialSyncFinished=%d", v); }
    return v;
}

static BOOL (*orig_deviceSyncing)(id, SEL);
static BOOL new_deviceSyncing(id self, SEL _cmd) {
    BOOL v = orig_deviceSyncing(self, _cmd);
    static int last = -1;
    if (last != (int)v) { last = (int)v; FZ(@"FckZck: HistorySyncDevice.isSyncing=%d", v); }
    return v;
}

static BOOL (*orig_deviceCompleted)(id, SEL);
static BOOL new_deviceCompleted(id self, SEL _cmd) {
    BOOL v = orig_deviceCompleted(self, _cmd);
    static int last = -1;
    if (last != (int)v) { last = (int)v; FZ(@"FckZck: HistorySyncDevice.isCompleted=%d", v); }
    return v;
}

static unsigned int (*orig_initialState)(id, SEL);
static unsigned int new_initialState(id self, SEL _cmd) {
    unsigned int v = orig_initialState(self, _cmd);
    static unsigned int last = UINT_MAX;
    if (last != v) { last = v; FZ(@"FckZck: PBBProtoInitialSyncStateUpdate.state=%u", v); }
    return v;
}

static double (*orig_initialProgress)(id, SEL);
static double new_initialProgress(id self, SEL _cmd) {
    double v = orig_initialProgress(self, _cmd);
    static double last = -1.0;
    if (last < 0.0 || fabs(last - v) >= 0.01) { last = v; FZ(@"FckZck: PBBProtoInitialSyncStateUpdate.progress=%.4f", v); }
    return v;
}

static void (*orig_devicesModified)(id, SEL, id);
static void new_devicesModified(id self, SEL _cmd, id notification) {
    FZ(@"FckZck: HistorySyncCompanionDevicesListener.companionDevicesModifiedWithNotification=%@", FZDesc(notification));
    orig_devicesModified(self, _cmd, notification);
}

static void (*orig_pairingTimedOut)(id, SEL, id);
static void new_pairingTimedOut(id self, SEL _cmd, id notification) {
    FZ(@"FckZck: HistorySyncCompanionDevicesListener.companionPairingTimedOutWithNotification=%@", FZDesc(notification));
    orig_pairingTimedOut(self, _cmd, notification);
}

static BOOL FZInstallDiagnosticHistoryHooks(void) {
    Class device = objc_getClass("WAHistorySync.HistorySyncDevice");
    if (!device) device = objc_getClass("_TtC13WAHistorySync17HistorySyncDevice");
    if (device) {
        FZHookIfPresent(device, "isInitialSyncFinished", "B16@0:8", (IMP)new_deviceInitial, (IMP *)&orig_deviceInitial);
        FZHookIfPresent(device, "isSyncing", "B16@0:8", (IMP)new_deviceSyncing, (IMP *)&orig_deviceSyncing);
        FZHookIfPresent(device, "isCompleted", "B16@0:8", (IMP)new_deviceCompleted, (IMP *)&orig_deviceCompleted);
    } else FZ(@"FckZck: HistorySyncDevice not found");

    Class state = objc_getClass("PBBProtoInitialSyncStateUpdate");
    if (state) {
        FZHookIfPresent(state, "state", "I16@0:8", (IMP)new_initialState, (IMP *)&orig_initialState);
        FZHookIfPresent(state, "progress", "d16@0:8", (IMP)new_initialProgress, (IMP *)&orig_initialProgress);
    } else FZ(@"FckZck: PBBProtoInitialSyncStateUpdate not found");

    Class listener = objc_getClass("WAHistorySync.HistorySyncCompanionDevicesListener");
    if (!listener) listener = objc_getClass("_TtC13WAHistorySync34HistorySyncCompanionDevicesListener");
    if (listener) {
        FZHookIfPresent(listener, "companionDevicesModifiedWithNotification:", "v24@0:8@16", (IMP)new_devicesModified, (IMP *)&orig_devicesModified);
        FZHookIfPresent(listener, "companionPairingTimedOutWithNotification:", "v24@0:8@16", (IMP)new_pairingTimedOut, (IMP *)&orig_pairingTimedOut);
    } else FZ(@"FckZck: HistorySyncCompanionDevicesListener not found");
    return YES;
}

static BOOL FZHookIfPresent(Class c, const char *selName, const char *wantEnc, IMP repl, IMP *orig) {
    SEL sel = sel_registerName(selName);
    Method m = class_getInstanceMethod(c, sel);
    if (!m) { FZ(@"FckZck: %s has no %s", class_getName(c), selName); return NO; }
    const char *enc = method_getTypeEncoding(m);
    if (!enc || strcmp(enc, wantEnc) != 0) {
        FZ(@"FckZck: %s %s unexpected type %s, not hooked", class_getName(c), selName, enc ? enc : "?");
        return NO;
    }
    MSHookMessageEx(c, sel, repl, orig);
    FZ(@"FckZck: hooked %s %s", class_getName(c), selName);
    return YES;
}

// Remember the live CompanionBootstrapLoading object (it is called during pairing,
// well before the 120 s timeout fires).
@protocol FZSvc <NSObject>
- (BOOL)isInitialSyncFinished;
@end

// WAHistorySyncCompanionService: ObjC surface seen in log 5 (everything else is Swift).
static BOOL (*orig_isInit)(id, SEL);
static BOOL new_isInit(id self, SEL _cmd) {
    BOOL r = orig_isInit(self, _cmd);
    static int last = -1;
    if (last != (int)r) { last = (int)r; FZ(@"FckZck: HistorySyncCompanionService.isInitialSyncFinished -> %d", r); }
    if (gForceInitialSyncFinished) {
        // 1.32 safety: should never happen (config key is ignored and no code
        // path sets it to YES anymore). Kept only as a last-resort guard.
        FZ(@"FckZck 1.32: WARNING gForceInitialSyncFinished=YES; refusing to spoof");
        return r;
    }
    return r;
}
static void (*orig_runWhen)(id, SEL, id);
static void new_runWhen(id self, SEL _cmd, id blk) {
    FZ(@"FckZck: HistorySyncCompanionService.runWhenInitialSyncFinished: called (block=%@)", blk ? @"yes" : @"nil");
    if (blk) {
        BOOL realFinished = NO;
        @try { realFinished = orig_isInit ? orig_isInit(self, sel_registerName("isInitialSyncFinished")) : NO; } @catch (NSException *e) {}
        if (!realFinished) {
            // 1.32: run the UI continuation directly to avoid the stuck loading
            // screen, but do NOT mark initial sync as finished. The primary must
            // still believe history sync is in progress.
            FZ(@"FckZck 1.32: runWhenInitialSyncFinished while state=0; executing UI continuation without spoofing sync state");
            @try {
                void (^continuation)(void) = (void (^)(void))blk;
                continuation();
                FZ(@"FckZck 1.25: initial-sync continuation executed");
            } @catch (NSException *e) {
                FZ(@"FckZck 1.25: continuation exception=%@; falling back to original", e);
                orig_runWhen(self, _cmd, blk);
            }
            return;
        }
    }
    orig_runWhen(self, _cmd, blk);
}
static void (*orig_didUpdAB)(id, SEL);
static void new_didUpdAB(id self, SEL _cmd) {
    FZ(@"FckZck: HistorySyncCompanionService.didUpdateABProperties");
    orig_didUpdAB(self, _cmd);
}
static void (*orig_resumeBg)(id, SEL);
static void new_resumeBg(id self, SEL _cmd) {
    FZ(@"FckZck: HistorySyncCompanionService.resumeFromBackground");
    orig_resumeBg(self, _cmd);
}

// CompanionBootstrapLoading waits for several steps. Log 6 showed criticalBlock, criticalUnblockLow
// and (forced) initialSync, but never handleSecurityNotificationSetting -- the primary normally
// delivers that through history sync, which never gets processed here.
static void (*orig_hsSec)(id, SEL);
static void new_hsSec(id self, SEL _cmd) {
    FZ(@"FckZck: CompanionBootstrapLoading.handleSecurityNotificationSetting called");
    gSecCalled = YES;
    orig_hsSec(self, _cmd);
}

// 1.26: complete the companion bootstrap by hand. The log shows that on iOS 12 the Swift
// history-sync code receives INITIAL_BOOTSTRAP but never calls handleInitialHistorySync or
// handleSecurityNotificationSetting on the bootstrap object, so after 120 s the app removes its
// own companion device (history_sync_timeout). We call those two steps ourselves.
static void FZFinishBootstrap(const char *why) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (gInitialCalled && gSecCalled) { FZ(@"FckZck 1.26: finish(%s): nothing to do, steps already reported", why); return; }
        id boot = gBootObj;
        if (!boot || !orig_hsInitial) {
            if (gFinishTries++ < 30) {
                FZ(@"FckZck 1.26: finish(%s): no bootstrap object yet, retry in 2 s (%d)", why, gFinishTries);
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(2 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    FZFinishBootstrap(why);
                });
            } else FZ(@"FckZck 1.26: finish(%s): gave up, no bootstrap object", why);
            return;
        }
        if (gFinishRunning) return;
        gFinishRunning = YES;
        FZ(@"FckZck 1.26: finish(%s): initialCalled=%d secCalled=%d", why, gInitialCalled, gSecCalled);
        @try {
            if (!gInitialCalled) {
                gInitialCalled = YES;
                FZ(@"FckZck 1.26: calling handleInitialHistorySync");
                orig_hsInitial(boot, sel_registerName("handleInitialHistorySync"));
            }
        } @catch (NSException *e) { FZ(@"FckZck 1.26: handleInitialHistorySync exception=%@", e); }
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            @try {
                if (!gSecCalled && orig_hsSec) {
                    gSecCalled = YES;
                    FZ(@"FckZck 1.26: calling handleSecurityNotificationSetting");
                    orig_hsSec(boot, sel_registerName("handleSecurityNotificationSetting"));
                }
            } @catch (NSException *e) { FZ(@"FckZck 1.26: handleSecurityNotificationSetting exception=%@", e); }
            gFinishRunning = NO;
        });
    });
}

static void (*orig_critBlock)(id, SEL, id);
static void new_critBlock(id self, SEL _cmd, id arg) {
    gBootObj = self;
    if (gForceFinishSeconds > 0 && !gForceScheduled) {
        gForceScheduled = YES;
        FZ(@"FckZck: bootstrap object captured, will finish it in %d s if still loading", gForceFinishSeconds);
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)gForceFinishSeconds * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            FZFinishBootstrap("fallback timer");
        });
    }
    orig_critBlock(self, _cmd, arg);
}

// WAAccountCleaner logout entry points. The timeout path in log 2 went through
// logoutAuthenticatedCompanionWithReason (".../normal/11").
static void (*orig_logoutAuth)(id, SEL, long long, BOOL, id);
static void new_logoutAuth(id self, SEL _cmd, long long reason, BOOL restart, id ctx) {
    FZ(@"FckZck: WAAccountCleaner.logoutAuthenticatedCompanion reason=%lld restart=%d", reason, restart);
    if (gBlockHistoryTimeoutLogout && reason == gBlockLogoutReason) {
        FZ(@"FckZck 1.26: -> history_sync_timeout logout blocked, finishing the bootstrap instead");
        FZFinishBootstrap("timeout logout blocked");
        return;
    }
    orig_logoutAuth(self, _cmd, reason, restart, ctx);
}

static void (*orig_logoutComp)(id, SEL, long long, id, id);
static void new_logoutComp(id self, SEL _cmd, long long reason, id ctx, id completion) {
    FZ(@"FckZck: WAAccountCleaner.logoutCompanionWithReason reason=%lld", reason);
    orig_logoutComp(self, _cmd, reason, ctx, completion);
}

static BOOL gCleanerHooked = NO;
static BOOL gHistoryHooksDone = NO;
static BOOL FZInstallHistoryHooks(void) {
    if (gHistoryHooksDone) return YES;
    if (!gCleanerHooked) {
        Class cleaner = objc_getClass("WAAccountCleaner");
        if (cleaner) {
            FZHookIfPresent(cleaner, "logoutAuthenticatedCompanionWithReason:shouldRestartIfPossible:userContext:", "v36@0:8q16B24@28", (IMP)new_logoutAuth, (IMP *)&orig_logoutAuth);
            FZHookIfPresent(cleaner, "logoutCompanionWithReason:userContext:completion:", "v40@0:8q16@24@?32", (IMP)new_logoutComp, (IMP *)&orig_logoutComp);
            gCleanerHooked = YES;
        } else FZ(@"FckZck: WAAccountCleaner not found yet");
    }
    Class boot = objc_getClass("WACompanionRegistration.CompanionBootstrapLoading");
    if (!boot) boot = objc_getClass("_TtC23WACompanionRegistration25CompanionBootstrapLoading");
    Class ui = objc_getClass("WAHistorySync.HistorySyncCompanionUserInterfaceController");
    if (!ui) ui = objc_getClass("_TtC13WAHistorySync43HistorySyncCompanionUserInterfaceController");
    if (ui) FZHookIfPresent(ui, "currentSyncState", "q16@0:8", (IMP)new_syncState, (IMP *)&orig_syncState);
    else FZ(@"FckZck: HistorySyncCompanionUserInterfaceController not found");
    Class svc = objc_getClass("WAHistorySyncCompanionService");
    Class lgr = objc_getClass("WACompanionRegistrationLogger");
    if (!boot && !svc && !lgr) return NO;
    if (boot) {
        FZHookIfPresent(boot, "handleInitialHistorySync", "v16@0:8", (IMP)new_hsInitial, (IMP *)&orig_hsInitial);
        FZHookIfPresent(boot, "handleHistorySyncFailure:", "v24@0:8@16", (IMP)new_hsFailure, (IMP *)&orig_hsFailure);
        FZHookIfPresent(boot, "handleSyncdCriticalBlockCollection:", "v24@0:8@16", (IMP)new_critBlock, (IMP *)&orig_critBlock);
        FZHookIfPresent(boot, "handleSecurityNotificationSetting", "v16@0:8", (IMP)new_hsSec, (IMP *)&orig_hsSec);
    } else FZ(@"FckZck: CompanionBootstrapLoading not found");
    if (svc) {
        FZHookIfPresent(svc, "handleMessage:stanza:", "v32@0:8@16@24", (IMP)new_hsHandle, (IMP *)&orig_hsHandle);
        FZHookIfPresent(svc, "isInitialSyncFinished", "B16@0:8", (IMP)new_isInit, (IMP *)&orig_isInit);
        FZHookIfPresent(svc, "runWhenInitialSyncFinished:", "v24@0:8@?16", (IMP)new_runWhen, (IMP *)&orig_runWhen);
        FZHookIfPresent(svc, "didUpdateABProperties", "v16@0:8", (IMP)new_didUpdAB, (IMP *)&orig_didUpdAB);
        FZHookIfPresent(svc, "resumeFromBackground", "v16@0:8", (IMP)new_resumeBg, (IMP *)&orig_resumeBg);
    }
    else FZ(@"FckZck: WAHistorySyncCompanionService not found");
    if (lgr) FZHookIfPresent(lgr, "handlePreKeysUploadFail:", "v24@0:8@16", (IMP)new_preKeyFail, (IMP *)&orig_preKeyFail);
    FZInstallDiagnosticHistoryHooks();
    gHistoryHooksDone = YES;
    return YES;
}
// -------------------------------------------------------------------------

// ---- Signal store diagnostics + deprecated-session experiment (1.12) -------
// Log 2: the first two pkmsg from the primary were decrypted with sessions stored as
// "deprecated=1"; the next four looked for "deprecated=0", found no session, then failed
// with load_pre_key/missing (-1003). These hooks log every session/prekey access with the
// address's deprecated flag, and (optionally) force that flag to NO for individual sessions.
@protocol FZAddr <NSObject>
- (BOOL)isDeprecated;
@end

static NSString *FZAddr(id a) {
    if (!a) return @"nil";
    BOOL dep = NO;
    @try { dep = [(id<FZAddr>)a isDeprecated]; } @catch (NSException *e) {}
    return [NSString stringWithFormat:@"%@ dep=%d", FZMask([NSString stringWithFormat:@"%@", a]), dep];
}

static id (*orig_addrInit1)(id, SEL, id, id, BOOL);
static id new_addrInit1(id self, SEL _cmd, id jid, id gid, BOOL dep) {
    BOOL use = (gid == nil && gDeprecatedOverride >= 0) ? (gDeprecatedOverride != 0) : dep;
    if (dep != use) FZ(@"FckZck: SignalAddress(jid=%@ group=%@) deprecated %d -> %d", FZMask([NSString stringWithFormat:@"%@", jid]), gid ? @"yes" : @"no", dep, use);
    return orig_addrInit1(self, _cmd, jid, gid, use);
}

static id (*orig_addrInit2)(id, SEL, id, id, BOOL, id);
static id new_addrInit2(id self, SEL _cmd, id jid, id gcjid, BOOL dep, id acct) {
    BOOL use = (gcjid == nil && gDeprecatedOverride >= 0) ? (gDeprecatedOverride != 0) : dep;
    if (dep != use) FZ(@"FckZck: SignalAddress(jid=%@ groupCipher=%@) deprecated %d -> %d", FZMask([NSString stringWithFormat:@"%@", jid]), gcjid ? @"yes" : @"no", dep, use);
    return orig_addrInit2(self, _cmd, jid, gcjid, use, acct);
}

static BOOL (*orig_storeSess)(id, SEL, id, id);
static BOOL new_storeSess(id self, SEL _cmd, id rec, id addr) {
    BOOL r = orig_storeSess(self, _cmd, rec, addr);
    FZ(@"FckZck: KeyStore.storeSessionRecord addr=%@ -> %d", FZAddr(addr), r);
    return r;
}

static id (*orig_getSess)(id, SEL, id);
static id new_getSess(id self, SEL _cmd, id addr) {
    id r = orig_getSess(self, _cmd, addr);
    FZ(@"FckZck: KeyStore.sessionRecordForAddress addr=%@ -> %@", FZAddr(addr), r ? @"found" : @"MISSING");
    return r;
}

static BOOL (*orig_hasSess)(id, SEL, id);
static BOOL new_hasSess(id self, SEL _cmd, id addr) {
    BOOL r = orig_hasSess(self, _cmd, addr);
    FZ(@"FckZck: KeyStore.containsSessionForAddress addr=%@ -> %d", FZAddr(addr), r);
    return r;
}

static id (*orig_getPre)(id, SEL, int);
static BOOL gProbing = NO;
static id new_getPre(id self, SEL _cmd, int pid) {
    id r = orig_getPre(self, _cmd, pid);
    FZ(@"FckZck: KeyStore.fetchPreKeyRecordForId %d -> %@", pid, r ? @"found" : @"MISSING");
    // 1.16 diagnostic: on a miss, probe a few other ids to see WHICH one-time prekeys
    // exist locally (the server was given ids 1..200 at registration). Read-only.
    if (!r && !gProbing) {
        gProbing = YES;
        @try {
            int ids[] = {1, 2, 50, 99, 100, 102, 150, 199, 200, 201, 300, 500};
            NSMutableString *p = [NSMutableString string];
            for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
                id x = orig_getPre(self, _cmd, ids[i]);
                [p appendFormat:@" %d=%@", ids[i], x ? @"Y" : @"n"];
            }
            FZ(@"FckZck: prekey probe after miss of %d:%@", pid, p);
        } @catch (NSException *e) {}
        gProbing = NO;
    }
    return r;
}

static BOOL (*orig_rmPre)(id, SEL, int);
static BOOL new_rmPre(id self, SEL _cmd, int pid) {
    BOOL r = orig_rmPre(self, _cmd, pid);
    FZ(@"FckZck: KeyStore.removePreKeyRecordWithId %d -> %d", pid, r);
    return r;
}

static BOOL (*orig_storePre)(id, SEL, id, int);
static BOOL new_storePre(id self, SEL _cmd, id rec, int pid) {
    BOOL r = orig_storePre(self, _cmd, rec, pid);
    FZ(@"FckZck: KeyStore.storePreKeyRecord id=%d -> %d", pid, r);
    return r;
}

static NSMutableArray *gLidAddrs;       // @lid addresses that decrypted something OK
static NSMutableDictionary *gPnToLid;   // PN address description -> LID address (proven by a decrypt)

static NSString *FZAddrKey(id a) { return [NSString stringWithFormat:@"%@", a]; }
static BOOL FZIsLid(id a) { return a && [FZAddrKey(a) rangeOfString:@"@lid"].location != NSNotFound; }
static BOOL FZIsPn(id a)  { return a && [FZAddrKey(a) rangeOfString:@"@s.whatsapp.net"].location != NSNotFound; }

static void FZRememberLid(id addr) {
    if (!FZIsLid(addr) || !gLidAddrs) return;
    NSString *k = FZAddrKey(addr);
    @synchronized (gLidAddrs) {
        for (id a in gLidAddrs) { if ([FZAddrKey(a) isEqualToString:k]) return; }
        if (gLidAddrs.count < 8) {
            [gLidAddrs addObject:addr];
            FZ(@"FckZck: remembered LID address %@", FZMask(k));
        }
    }
}

// Candidates to retry a failed PN decrypt with: the proven mapping first, then every known LID.
static NSArray *FZLidCandidates(id pnAddr) {
    if (!gLidFallback || !gLidAddrs || !FZIsPn(pnAddr)) return nil;
    NSMutableArray *order = [NSMutableArray array];
    @synchronized (gLidAddrs) {
        id mapped = gPnToLid[FZAddrKey(pnAddr)];
        if (mapped) [order addObject:mapped];
        for (id c in gLidAddrs) { if (c != mapped) [order addObject:c]; }
    }
    return order;
}

static void FZRememberPair(id pnAddr, id lidAddr) {
    @synchronized (gLidAddrs) { gPnToLid[FZAddrKey(pnAddr)] = lidAddr; }
}

static int (*orig_decPre)(id, SEL, id, id, void *, BOOL);
static int new_decPre(id self, SEL _cmd, id data, id addr, void *out, BOOL stateless) {
    int r = orig_decPre(self, _cmd, data, addr, out, stateless);
    FZ(@"FckZck: Coordinator.decryptPreKeyCiphertext len=%lu addr=%@ stateless=%d -> %d",
       (unsigned long)[(NSData *)data length], FZAddr(addr), stateless, r);
    if (r == 0) { FZRememberLid(addr); return r; }
    for (id c in FZLidCandidates(addr)) {
        int r2 = orig_decPre(self, _cmd, data, c, out, stateless);
        FZ(@"FckZck: LID fallback (pkmsg) %@ via %@ -> %d", FZMask(FZAddrKey(addr)), FZMask(FZAddrKey(c)), r2);
        if (r2 == 0) { FZRememberPair(addr, c); return 0; }
    }
    return r;
}

static int (*orig_decReg)(id, SEL, id, id, void *);
static int new_decReg(id self, SEL _cmd, id data, id addr, void *out) {
    int r = orig_decReg(self, _cmd, data, addr, out);
    FZ(@"FckZck: Coordinator.decryptRegularCiphertext len=%lu addr=%@ -> %d",
       (unsigned long)[(NSData *)data length], FZAddr(addr), r);
    if (r == 0) { FZRememberLid(addr); return r; }
    for (id c in FZLidCandidates(addr)) {
        int r2 = orig_decReg(self, _cmd, data, c, out);
        FZ(@"FckZck: LID fallback (msg) %@ via %@ -> %d", FZMask(FZAddrKey(addr)), FZMask(FZAddrKey(c)), r2);
        if (r2 == 0) { FZRememberPair(addr, c); return 0; }
    }
    return r;
}

static BOOL gSignalHooked = NO;
static BOOL FZInstallSignalHooks(void) {
    if (gSignalHooked) return YES;
    if (!gLidAddrs) { gLidAddrs = [NSMutableArray array]; gPnToLid = [NSMutableDictionary dictionary]; }
    Class ad = objc_getClass("WASignalAddress");
    Class ks = objc_getClass("WASignalKeyStore");
    Class co = objc_getClass("WASignalCoordinator");
    if (!ad && !ks && !co) return NO;
    if (ad) {
        FZHookIfPresent(ad, "initWithDeviceJID:groupID:deprecated:", "@36@0:8@16@24B32", (IMP)new_addrInit1, (IMP *)&orig_addrInit1);
        FZHookIfPresent(ad, "initWithDeviceJID:groupCipherJID:deprecated:accountProvider:", "@44@0:8@16@24B32@36", (IMP)new_addrInit2, (IMP *)&orig_addrInit2);
    } else FZ(@"FckZck: WASignalAddress not found");
    if (ks) {
        FZHookIfPresent(ks, "storeSessionRecord:forAddress:", "B32@0:8@16@24", (IMP)new_storeSess, (IMP *)&orig_storeSess);
        FZHookIfPresent(ks, "sessionRecordForAddress:", "@24@0:8@16", (IMP)new_getSess, (IMP *)&orig_getSess);
        FZHookIfPresent(ks, "containsSessionForAddress:", "B24@0:8@16", (IMP)new_hasSess, (IMP *)&orig_hasSess);
        FZHookIfPresent(ks, "fetchPreKeyRecordForId:", "@20@0:8i16", (IMP)new_getPre, (IMP *)&orig_getPre);
        FZHookIfPresent(ks, "removePreKeyRecordWithId:", "B20@0:8i16", (IMP)new_rmPre, (IMP *)&orig_rmPre);
        FZHookIfPresent(ks, "storePreKeyRecord:id:", "B28@0:8@16i24", (IMP)new_storePre, (IMP *)&orig_storePre);
    } else FZ(@"FckZck: WASignalKeyStore not found");
    if (co) {
        FZHookIfPresent(co, "decryptPreKeyCiphertextData:forSignalAddress:plaintextData:statelessly:", "i44@0:8@16@24o^@32B40", (IMP)new_decPre, (IMP *)&orig_decPre);
        FZHookIfPresent(co, "decryptRegularCiphertextData:forSignalAddress:plaintextData:", "i40@0:8@16@24o^@32", (IMP)new_decReg, (IMP *)&orig_decReg);
    } else FZ(@"FckZck: WASignalCoordinator not found");
    gSignalHooked = YES;
    return YES;
}
// -------------------------------------------------------------------------

// ---- Info.plist version spoof (CFBundleShortVersionString / CFBundleVersion) ----
// Some in-app checks (e.g. "tu telÃƒÂ©fono ya no es compatible" when sending) read the version from
// the bundle's Info.plist. Make them report the spoofed version too (e.g. 26.38.74).
// plist key spoofBundleVersion (bool, default YES) turns it off.
static BOOL gSpoofBundle = YES;
static NSString *gBundleVer = nil;

static NSString *FZSpoofValueForKey(NSString *key) {
    if (!gSpoofBundle || !gBundleVer || ![key isKindOfClass:[NSString class]]) return nil;
    if ([key isEqualToString:@"CFBundleShortVersionString"] || [key isEqualToString:@"CFBundleVersion"]) return gBundleVer;
    return nil;
}

static CFTypeRef (*orig_CFBundleGetValue)(CFBundleRef, CFStringRef);
static CFTypeRef new_CFBundleGetValue(CFBundleRef b, CFStringRef key) {
    CFTypeRef r = orig_CFBundleGetValue(b, key);
    if (gSpoofBundle && key && b == CFBundleGetMainBundle()) {
        NSString *v = FZSpoofValueForKey((__bridge NSString *)key);
        if (v) return (__bridge CFTypeRef)v;
    }
    return r;
}

// ---- Local OS version spoof (only when spoofLocalOS = true) ----------------
%hook UIDevice
- (NSString *)systemVersion {
    if (gSpoofLocalOS && gOsVersion.length) return gOsVersion;
    return %orig;
}
%end

%hook NSProcessInfo
- (NSOperatingSystemVersion)operatingSystemVersion {
    if (gSpoofLocalOS && gOsVersion.length) return FZFakeOsStruct();
    return %orig;
}
- (BOOL)isOperatingSystemAtLeastVersion:(NSOperatingSystemVersion)req {
    if (gSpoofLocalOS && gOsVersion.length) {
        NSOperatingSystemVersion c = FZFakeOsStruct();
        if (c.majorVersion != req.majorVersion) return c.majorVersion > req.majorVersion;
        if (c.minorVersion != req.minorVersion) return c.minorVersion > req.minorVersion;
        return c.patchVersion >= req.patchVersion;
    }
    return %orig;
}
%end
// -------------------------------------------------------------------------

// ---- 1.26.6: storage diagnostics (why does "Failed to save server static key" happen?) ----
%hook NSFileManager
- (NSURL *)containerURLForSecurityApplicationGroupIdentifier:(NSString *)groupIdentifier {
    NSURL *r = %orig;
    static NSMutableSet *seen;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ seen = [NSMutableSet set]; });
    @synchronized (seen) {
        NSString *k = [NSString stringWithFormat:@"%@|%d", groupIdentifier, r ? 1 : 0];
        if (![seen containsObject:k]) {
            [seen addObject:k];
            FZ(@"FckZck: appGroupContainer %@ -> %@", groupIdentifier, r ? r.path : @"NIL (no access to this app group!)");
        }
    }
    return r;
}
%end

%hook NSUserDefaults
- (id)initWithSuiteName:(NSString *)suitename {
    id r = %orig;
    static NSMutableSet *seen;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ seen = [NSMutableSet set]; });
    @synchronized (seen) {
        NSString *k = [NSString stringWithFormat:@"%@|%d", suitename, r ? 1 : 0];
        if (![seen containsObject:k]) {
            [seen addObject:k];
            FZ(@"FckZck: NSUserDefaults suite %@ -> %@", suitename, r ? @"ok" : @"NIL");
        }
    }
    return r;
}
%end

%hook NSData
- (BOOL)writeToFile:(NSString *)path options:(NSDataWritingOptions)mask error:(NSError **)errorPtr {
    BOOL r = %orig;
    BOOL suspicious = ([path rangeOfString:@"static" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                       [path rangeOfString:@"server" options:NSCaseInsensitiveSearch].location != NSNotFound ||
                       [path rangeOfString:@"wcc" options:NSCaseInsensitiveSearch].location != NSNotFound);
    if (!r || suspicious) FZ(@"FckZck 1.44: NSData write path=%@ ok=%d opts=0x%lx error=%@", path, r, (unsigned long)mask, errorPtr ? *errorPtr : nil);
    return r;
}
- (BOOL)writeToFile:(NSString *)path atomically:(BOOL)useAuxiliaryFile {
    BOOL r = %orig;
    if (!r) FZ(@"FckZck: NSData writeToFile:atomically FAILED path=%@", path);
    return r;
}
- (BOOL)writeToURL:(NSURL *)url options:(NSDataWritingOptions)mask error:(NSError **)errorPtr {
    BOOL r = %orig;
    if (!r) FZ(@"FckZck: NSData writeToURL FAILED url=%@ error=%@", url, errorPtr ? *errorPtr : nil);
    return r;
}
%end
// -------------------------------------------------------------------------

%hook NSBundle

- (id)objectForInfoDictionaryKey:(NSString *)key {
    id r = %orig;
    if (gSpoofBundle && self == [NSBundle mainBundle]) {
        NSString *v = FZSpoofValueForKey(key);
        if (v) return v;
    }
    return r;
}

- (NSDictionary *)infoDictionary {
    NSDictionary *r = %orig;
    if (gSpoofBundle && gBundleVer && r && self == [NSBundle mainBundle]) {
        static NSDictionary *cached = nil;
        static NSDictionary *source = nil;
        @synchronized ([NSBundle class]) {
            if (source != r) {
                NSMutableDictionary *m = [r mutableCopy];
                m[@"CFBundleShortVersionString"] = gBundleVer;
                m[@"CFBundleVersion"] = gBundleVer;
                cached = [m copy];
                source = r;
            }
            return cached;
        }
    }
    return r;
}

%end
// -------------------------------------------------------------------------

// ---- 1.26.5 / 1.36: keychain failure diagnostics -----------------------------------
// The log shows "Failed to save server static key" right before the server connection drops.
// These hooks LOG keychain calls (OSStatus + service/group/account/class/accessible, never values).
static BOOL FZKeychainQueryRelevant(CFDictionaryRef q) {
    if (!q) return NO;
    NSDictionary *d = (__bridge NSDictionary *)q;
    NSMutableString *hay = [NSMutableString string];
    for (id key in @[(__bridge id)kSecAttrService, (__bridge id)kSecAttrAccessGroup, (__bridge id)kSecAttrAccount,
                     (__bridge id)kSecAttrLabel, (__bridge id)kSecAttrGeneric, (__bridge id)kSecAttrDescription]) {
        id v = d[key];
        if (!v) continue;
        if ([v isKindOfClass:[NSString class]]) [hay appendFormat:@" %@", v];
        else if ([v isKindOfClass:[NSData class]]) {
            NSString *s = [[NSString alloc] initWithData:(NSData *)v encoding:NSUTF8StringEncoding];
            if (s) [hay appendFormat:@" %@", s];
        } else {
            [hay appendFormat:@" %@", v];
        }
    }
    NSString *lc = [hay lowercaseString];
    for (NSString *needle in @[@"static", @"server", @"noise", @"wcc", @"companion", @"identity", @"adv", @"registration", @"lthash", @"signal"]) {
        if ([lc containsString:needle]) return YES;
    }
    return NO;
}
static long gKcTotal = 0;
static long gKcAdd = 0, gKcUpdate = 0, gKcCopy = 0, gKcDelete = 0;
static void FZKeychainLog(const char *fn, CFDictionaryRef q, OSStatus st, BOOL relevant, long n) {
    NSDictionary *d = (__bridge NSDictionary *)q;
    id svc = d[(__bridge id)kSecAttrService];
    id grp = d[(__bridge id)kSecAttrAccessGroup];
    id acc = d[(__bridge id)kSecAttrAccount];
    id cls = d[(__bridge id)kSecClass];
    id accs = d[(__bridge id)kSecAttrAccessible];
    id sync = d[(__bridge id)kSecAttrSynchronizable];
    FZ(@"FckZck: Keychain #%ld %s%s status=%d class=%@ service=%@ group=%@ account=%@ accessible=%@ sync=%@",
       n, fn, relevant ? " [relevant]" : "", (int)st, cls, svc, grp, FZMask([NSString stringWithFormat:@"%@", acc]), accs, sync);
}
static OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef *);
static OSStatus new_SecItemAdd(CFDictionaryRef a, CFTypeRef *r) {
    OSStatus s = orig_SecItemAdd(a, r);
    long n = ++gKcTotal; gKcAdd++;
    BOOL relevant = FZKeychainQueryRelevant(a);
    // 1.36: log all failures + all relevant + first 400 overall (to prove hook is alive)
    if (s != errSecSuccess || relevant || n <= 400) FZKeychainLog("SecItemAdd", a, s, relevant, n);
    return s;
}
static OSStatus (*orig_SecItemUpdate)(CFDictionaryRef, CFDictionaryRef);
static OSStatus new_SecItemUpdate(CFDictionaryRef q, CFDictionaryRef u) {
    OSStatus s = orig_SecItemUpdate(q, u);
    long n = ++gKcTotal; gKcUpdate++;
    BOOL relevant = FZKeychainQueryRelevant(q) || FZKeychainQueryRelevant(u);
    if (s != errSecSuccess || relevant || n <= 400) FZKeychainLog("SecItemUpdate", q, s, relevant, n);
    return s;
}
static OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *);
static OSStatus new_SecItemCopyMatching(CFDictionaryRef q, CFTypeRef *r) {
    OSStatus s = orig_SecItemCopyMatching(q, r);
    long n = ++gKcTotal; gKcCopy++;
    BOOL relevant = FZKeychainQueryRelevant(q);
    // log failures (except not-found noise) + relevant successes + first 400 overall
    if ((s != errSecSuccess && s != errSecItemNotFound) || relevant || n <= 400) FZKeychainLog("SecItemCopyMatching", q, s, relevant, n);
    return s;
}
static OSStatus (*orig_SecItemDelete)(CFDictionaryRef);
static OSStatus new_SecItemDelete(CFDictionaryRef q) {
    OSStatus s = orig_SecItemDelete(q);
    long n = ++gKcTotal; gKcDelete++;
    BOOL relevant = FZKeychainQueryRelevant(q);
    if ((s != errSecSuccess && s != errSecItemNotFound) || relevant || n <= 400) FZKeychainLog("SecItemDelete", q, s, relevant, n);
    return s;
}
static void FZLogKeychainSummary(const char *tag) {
    FZ(@"FckZck 1.36: keychain summary (%s) total=%ld add=%ld update=%ld copy=%ld delete=%ld", tag, gKcTotal, gKcAdd, gKcUpdate, gKcCopy, gKcDelete);
}
static void FZInstallKeychainHooks(void) {
    MSHookFunction((void *)SecItemAdd, (void *)new_SecItemAdd, (void **)&orig_SecItemAdd);
    MSHookFunction((void *)SecItemUpdate, (void *)new_SecItemUpdate, (void **)&orig_SecItemUpdate);
    MSHookFunction((void *)SecItemCopyMatching, (void *)new_SecItemCopyMatching, (void **)&orig_SecItemCopyMatching);
    MSHookFunction((void *)SecItemDelete, (void *)new_SecItemDelete, (void **)&orig_SecItemDelete);
    FZ(@"FckZck 1.36: keychain logging installed (failures + relevant-success + first400; counters enabled)");
    // self-test: proves hook is active even if WhatsApp never calls SecItem in this path
    NSDictionary *probe = @{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                           (__bridge id)kSecAttrService: @"com.fckzck.selftest",
                           (__bridge id)kSecAttrAccount: @"probe"};
    CFTypeRef out = NULL;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)probe, &out);
    if (out) { CFRelease(out); out = NULL; }
    FZ(@"FckZck 1.36: keychain self-test SecItemCopyMatching status=%d (expected %d=errSecItemNotFound)", (int)st, (int)errSecItemNotFound);
    FZLogKeychainSummary("after-self-test");
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(20 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        FZLogKeychainSummary("t+20s");
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(90 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        FZLogKeychainSummary("t+90s");
    });
}
// -------------------------------------------------------------------------


// ---- 1.36: probe WCC/server-static-key symbols (diagnostic only) -------------
// The failure "Failed to save server static key" comes from WAMSYS C code
// (_WCCConnectionDefaultDataStoreSaveServerStaticPublicKeyCompletion).
// We only locate and log matching symbols here; we do NOT hook unknown signatures.
static void FZDumpWCCSelectors(void) {
    const char *probes[] = {"WCCConnectionDefault", "WCCAuthKeyStore", "WCCCompanionRegContext", "WCCHandshake", "WCCNoiseStream", "WCCConnectionDefaultResolvedParams", "WCCEdgeRoutingStore", NULL};
    for (int i = 0; probes[i]; i++) {
        Class c = objc_getClass(probes[i]);
        FZ(@"FckZck 1.36: objc_getClass(%s) = %p", probes[i], c);
    }
    const char *needles[] = {"WCCConnectionDefault", "WCCAuthKeyStore", "WCCCompanionReg", "WACompanionReg", "CompanionRegistration", "WCC", "ServerStatic", "StaticKey", "NoiseHandshake", NULL};
    unsigned int n = 0;
    Class *classes = objc_copyClassList(&n);
    int classCount = 0;
    for (unsigned int i = 0; i < n; i++) {
        const char *cname = class_getName(classes[i]);
        if (!cname) continue;
        BOOL match = NO;
        for (int k = 0; needles[k]; k++) { if (strstr(cname, needles[k])) { match = YES; break; } }
        if (!match) continue;
        Class c = classes[i];
        classCount++;
        const char *sup = class_getSuperclass(c) ? class_getName(class_getSuperclass(c)) : "-";
        FZ(@"FckZck 1.36: WCC class dump: %s : %s", cname, sup);
        unsigned int mc = 0;
        Method *methods = class_copyMethodList(c, &mc);
        int logged = 0;
        for (unsigned int m = 0; m < mc; m++) {
            SEL sel = method_getName(methods[m]);
            const char *sn = sel_getName(sel);
            const char *enc = method_getTypeEncoding(methods[m]);
            if (!sn) continue;
            BOOL interesting = strstr(sn, "erverStatic") || strstr(sn, "taticKey") || strstr(sn, "oise") || strstr(sn, "ompanionReg") || strstr(sn, "egistr") || strstr(sn, "andshake") || strstr(sn, "onnect") || strstr(sn, "tore") || strstr(sn, "WCC");
            if (interesting || mc <= 25) {
                FZ(@"FckZck 1.36:  sel -[%s %s] enc=%s", cname, sn, enc ? enc : "?");
                if (++logged > 120) { FZ(@"FckZck 1.36:  sel -[%s ... truncated]", cname); break; }
            }
        }
        if (methods) free(methods);
        unsigned int cmc = 0;
        Method *cmethods = class_copyMethodList(object_getClass((id)c), &cmc);
        for (unsigned int m = 0; m < cmc && m < 60; m++) {
            SEL sel = method_getName(cmethods[m]);
            const char *sn = sel_getName(sel);
            const char *enc = method_getTypeEncoding(cmethods[m]);
            if (!sn) continue;
            FZ(@"FckZck 1.36:  sel +[%s %s] enc=%s", cname, sn, enc ? enc : "?");
        }
        if (cmethods) free(cmethods);
    }
    free(classes);
    FZ(@"FckZck 1.36: WCC selector dump done (classes=%d, scanned=%u)", classCount, n);
}

static void FZProbeWCCSymbols(void) {
    const char *bases[] = {
        "WCCConnectionDefaultDataStoreSaveServerStaticPublicKeyCompletion",
        "WCCConnectionDefaultDataStoreSaveServerStaticPublicKey",
        NULL
    };
    // Varian nama: apa adanya (nama C), satu underscore, dua underscore.
    // dlsym() mengharapkan nama C (tanpa underscore depan di Mach-O); MSFindSymbol()
    // mengharapkan nama di symbol table (biasanya pakai underscore depan).
    const char *prefixes[] = { "", "_", "__" };

    const char *appDir = [[[NSBundle mainBundle] bundlePath] UTF8String];
    uint32_t n = _dyld_image_count();
    int found = 0;

    // 1) Log semua image di dalam bundle app agar ketahuan WCC/WAMSYS ada di mana.
    for (uint32_t i = 0; i < n; i++) {
        const char *path = _dyld_get_image_name(i);
        if (!path) continue;
        if (appDir && strstr(path, appDir)) {
            FZ(@"FckZck 1.36: app image: %s", path);
        }
    }
    // Juga log image yang relevan dengan connection stack.
    for (uint32_t i = 0; i < n; i++) {
        const char *path = _dyld_get_image_name(i);
        if (!path) continue;
        if (strstr(path, "WAMSYS") || strstr(path, "Connection") || strstr(path, "shared_modules") || strstr(path, "WhatsApp")) {
            FZ(@"FckZck 1.36: relevant image: %s", path);
        }
    }

    // 2) dlsym(RTLD_DEFAULT, ...) mencari di semua image yang sudah dimuat.
    for (int b = 0; bases[b]; b++) {
        for (int p = 0; p < 3; p++) {
            char name[256];
            snprintf(name, sizeof(name), "%s%s", prefixes[p], bases[b]);
            void *sym = dlsym(RTLD_DEFAULT, name);
            if (sym) { FZ(@"FckZck 1.36: dlsym found %s at %p", name, sym); found++; }
        }
    }

    // 3) MSFindSymbol per image relevan (in-app + WhatsApp/WAMSYS/SharedModules/Connection/shared_modules).
    for (uint32_t i = 0; i < n; i++) {
        const char *path = _dyld_get_image_name(i);
        if (!path) continue;
        BOOL inApp = (appDir && strstr(path, appDir));
        BOOL relevant = inApp || strstr(path, "WhatsApp") || strstr(path, "WAMSYS") || strstr(path, "SharedModules") || strstr(path, "Connection") || strstr(path, "shared_modules");
        if (!relevant) continue;
        MSImageRef img = MSGetImageByName(path);
        if (!img) {
            FZ(@"FckZck 1.36: MSGetImageByName NULL for %s", path);
            continue;
        }
        for (int b = 0; bases[b]; b++) {
            for (int p = 0; p < 3; p++) {
                char name[256];
                snprintf(name, sizeof(name), "%s%s", prefixes[p], bases[b]);
                void *sym = MSFindSymbol(img, name);
                if (sym) { FZ(@"FckZck 1.36: MSFindSymbol found %s at %p in %s", name, sym, path); found++; }
            }
        }
    }

    FZ(@"FckZck 1.36: WCC symbol probe done (found=%d)", found);
}
// -------------------------------------------------------------------------
// ---- 1.26.3: expiry / deprecation hooks when SharedModules.framework does not exist ----
// WhatsApp 2.25.x has no Frameworks/SharedModules.framework, so the symbol hooks (WAAppExpirationDate,
// WAIsPlatformDeprecated, WABuildVersion...) were never installed and the app showed the
// "build expired / not compatible with older iOS" screen. Here we look for those symbols in EVERY image
// inside WhatsApp.app, and additionally hook ObjC "is build expired / platform deprecated" getters.
static BOOL fz_retNO(id self, SEL _cmd) {
    FZ(@"FckZck: %@ %s -> NO", NSStringFromClass([self class]), sel_getName(_cmd));
    return NO;
}

static void FZHookSymbolsInAppImages(void) {
    typedef struct { const char *name; void *rep; void **orig; BOOL found; } FZSym;
    FZSym syms[] = {
        {"_WAAppExpirationDate", (void *)&_new_WAAppExpirationDate, (void **)&_orig_WAAppExpirationDate, NO},
        {"_WABuildDate", (void *)&_new_WABuildDate, (void **)&_orig_WABuildDate, NO},
        {"_WABuildVersion", (void *)&_new_WABuildVersion, (void **)&_orig_WABuildVersion, NO},
        {"_WABuildHash", (void *)&_new_WABuildHash, (void **)&_orig_WABuildHash, NO},
        {"_WADeprecatedPlatformCutOffDate", (void *)&_new_WADeprecatedPlatformCutOffDate, (void **)&_orig_WADeprecatedPlatformCutOffDate, NO},
        {"_WAIsPlatformDeprecated", (void *)&_new_WAIsPlatformDeprecated, (void **)&_orig_WAIsPlatformDeprecated, NO},
        {"_WAShouldShowPlatformDeprecationNags", (void *)&_new_WAShouldShowPlatformDeprecationNags, (void **)&_orig_WAShouldShowPlatformDeprecationNags, NO},
    };
    const size_t nsyms = sizeof(syms) / sizeof(syms[0]);
    const char *appDir = [[[NSBundle mainBundle] bundlePath] UTF8String];
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *path = _dyld_get_image_name(i);
        if (!path || !appDir || !strstr(path, appDir)) continue;
        MSImageRef img = MSGetImageByName(path);
        if (!img) continue;
        for (size_t k = 0; k < nsyms; k++) {
            if (syms[k].found) continue;
            void *sym = MSFindSymbol(img, syms[k].name);
            if (sym) {
                MSHookFunction(sym, syms[k].rep, syms[k].orig);
                syms[k].found = YES;
                FZ(@"FckZck 1.26.3: hooked %s in %s", syms[k].name, path);
            }
        }
    }
    for (size_t k = 0; k < nsyms; k++)
        if (!syms[k].found) FZ(@"FckZck 1.26.3: symbol %s not found in any WhatsApp image", syms[k].name);
}

static void FZHookExpiryMethods(void) {
    const char *appDir = [[[NSBundle mainBundle] bundlePath] UTF8String];
    uint32_t n = _dyld_image_count();
    int hooked = 0, seen = 0;
    for (uint32_t i = 0; i < n; i++) {
        const char *path = _dyld_get_image_name(i);
        if (!path || !appDir || !strstr(path, appDir)) continue;
        unsigned int cc = 0;
        const char **names = objc_copyClassNamesForImage(path, &cc);
        if (!names) continue;
        for (unsigned int j = 0; j < cc; j++) {
            Class c = objc_getClass(names[j]);
            if (!c) continue;
            unsigned int mc = 0;
            Method *ms = class_copyMethodList(c, &mc);
            for (unsigned int m = 0; m < mc; m++) {
                const char *sn = sel_getName(method_getName(ms[m]));
                const char *enc = method_getTypeEncoding(ms[m]);
                if (!sn || !enc) continue;
                BOOL interesting = strstr(sn, "xpire") || strstr(sn, "eprecat");
                if (!interesting) continue;
                BOOL isBoolGetter = (strcmp(enc, "B16@0:8") == 0);
                BOOL target = isBoolGetter && (strstr(sn, "BuildExpired") || strstr(sn, "ExpiredBuild") ||
                              strstr(sn, "PlatformDeprecat") || strstr(sn, "OSDeprecat"));
                if (target && !(strcmp(names[j], "WARootViewController") == 0 && strcmp(sn, "isBuildExpired") == 0)) {
                    MSHookMessageEx(c, method_getName(ms[m]), (IMP)fz_retNO, NULL);
                    hooked++;
                    FZ(@"FckZck 1.26.3: hooked %s %s (%s)", names[j], sn, enc);
                } else if (seen < 80) {
                    seen++;
                    FZ(@"FckZck 1.26.3: candidate (not hooked) %s %s (%s)", names[j], sn, enc);
                }
            }
            free(ms);
        }
        free(names);
    }
    FZ(@"FckZck 1.26.3: ObjC expiry/deprecation getters hooked: %d", hooked);
}
// -------------------------------------------------------------------------

%ctor {
    FZLoadConfig();
    FZ(@"FckZck 1.44: diagnostics build loaded (SK completion error capture + strings + store copy)");
    // 1.32: request full history from the primary. Protobuf classes may be
    // registered lazily, so retry a few times.
    FZInstallFullSyncHooks();
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        FZInstallFullSyncHooks();
    });
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        FZInstallFullSyncHooks();
    });
    FZInstallKeychainHooks();
    FZProbeWCCSymbols();
    FZDumpWCCSelectors();
    {
        NSDictionary *bcfg = [NSDictionary dictionaryWithContentsOfFile:@"/var/mobile/Library/Preferences/com.ifilipis.fckzck.plist"];
        id sp = bcfg[@"spoofBundleVersion"];
        if ([sp respondsToSelector:@selector(boolValue)]) gSpoofBundle = [sp boolValue];
        gBundleVer = [NSString stringWithFormat:@"%d.%d.%d", gNum[1], gNum[2], gNum[3]];
        NSDictionary *real = [[NSBundle mainBundle] infoDictionary];
        FZ(@"FckZck: bundle version spoof=%d -> %@ (real short=%@ build=%@)", gSpoofBundle, gBundleVer, real[@"CFBundleShortVersionString"], real[@"CFBundleVersion"]);
        MSHookFunction((void *)CFBundleGetValueForInfoDictionaryKey, (void *)new_CFBundleGetValue, (void **)&orig_CFBundleGetValue);
    }
    FZ(@"FckZck 1.44 compatibility build loaded in %@", [[NSBundle mainBundle] bundleIdentifier]);
    FZEnsureDataStoreDirectories();
    FZFixConsumerVersionFiles();
    if (!FZInstallUserAgentHooks()) {
        FZ(@"FckZck: WAPBClientPayload_UserAgent not found yet, retrying in 3s");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (!FZInstallUserAgentHooks()) FZ(@"FckZck: WAPBClientPayload_UserAgent still not found");
        });
    }
    // 1.18: one-off dump of the history-sync / bootstrap classes (names, selectors, type encodings)
    // -> <app Documents>/fckzck-history-classes.txt (written ~20 s after launch)
    FZDumpClassesMatching(@[@"HistorySync", @"InitialSync", @"InlinePayload", @"WAHistory", @"Bootstrap", @"CompanionSync"],
                          @"fckzck-history-classes.txt");
    // 1.26.6: connection / data-store layer (Documents/fckzck-conn-classes.txt, ~20 s after launch)
    FZDumpClassesMatching(@[@"DataStore", @"StaticKey", @"ServerStatic", @"Noise", @"Handshake", @"WCC", @"HappyEyeballs", @"ConnectionStore"],
                          @"fckzck-conn-classes.txt");
    if (!FZInstallSignalHooks()) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (!FZInstallSignalHooks()) FZ(@"FckZck: signal classes still not found");
        });
    }
    if (!FZInstallHistoryHooks()) {
        FZ(@"FckZck: history-sync classes not found yet, retrying in 3s and 10s");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (!FZInstallHistoryHooks()) {
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(7 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
                    if (!FZInstallHistoryHooks()) FZ(@"FckZck: history-sync classes still not found");
                });
            }
        });
    }
    NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
    NSString *frameworkPath = [bundlePath stringByAppendingPathComponent:@"Frameworks/SharedModules.framework/SharedModules"];
    MSImageRef image = MSGetImageByName([frameworkPath UTF8String]);

    if (!image) {
        FZ(@"FckZck: failed to load image at path: %@", frameworkPath);
        FZHookSymbolsInAppImages();
        FZHookExpiryMethods();
        return;
    }

    FZDumpSharedModulesStrings(FZSharedModulesBase());
    if (!FZInstallStaticKeyCompletionHook()) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (!FZInstallStaticKeyCompletionHook()) FZ(@"FckZck 1.44: SK completion hook still not installed");
        });
    }
    FZInstallSKSaveHook();
    FZDumpStubTargets();
    if (!FZInstallKVStoreCacheHooks()) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (!FZInstallKVStoreCacheHooks()) FZ(@"FckZck 1.44: KVStoreCache hooks still not installed");
        });
    }
    if (!FZInstallSqliteHooks()) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
            if (!FZInstallSqliteHooks()) FZ(@"FckZck 1.44: sqlite hooks still not installed");
        });
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(6 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSMutableString *snap = [NSMutableString string];
        FZDumpDataStoreArtifacts(snap);
        NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        NSString *p = [docs stringByAppendingPathComponent:@"fckzck-datastore.txt"];
        NSError *e = nil;
        BOOL ok = [snap writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:&e];
        FZ(@"FckZck 1.44: datastore snapshot ok=%d path=%@ bytes=%lu err=%@",
           ok, p, (unsigned long)snap.length, e ? e : @"(null)");
    });
    // 1.39: did the copied store files survive?  (1.38's pull-* copies did not
    // show up in the next backup, so check again a minute after the copy.)
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(60 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject];
        if (!docs) return;
        NSFileManager *fm = [NSFileManager defaultManager];
        NSMutableString *s = [NSMutableString stringWithFormat:@"survival check %@\n", [NSDate date]];
        for (NSString *n in [fm contentsOfDirectoryAtPath:docs error:nil]) {
            if (![n hasPrefix:@"fckzck-"]) continue;
            NSString *p = [docs stringByAppendingPathComponent:n];
            NSDictionary *a = [fm attributesOfItemAtPath:p error:nil];
            [s appendFormat:@"%@ exists=%d size=%@\n", n, a ? 1 : 0, a ? a[NSFileSize] : @"-"];
        }
        NSString *p = [docs stringByAppendingPathComponent:@"fckzck-survive.txt"];
        [s writeToFile:p atomically:YES encoding:NSUTF8StringEncoding error:nil];
    });

    hookSymbol(image, "_WAAppExpirationDate", (void *)&_new_WAAppExpirationDate, (void **)&_orig_WAAppExpirationDate);
    hookSymbol(image, "_WABuildDate", (void *)&_new_WABuildDate, (void **)&_orig_WABuildDate);
    hookSymbol(image, "_WABuildVersion", (void *)&_new_WABuildVersion, (void **)&_orig_WABuildVersion);
    hookSymbol(image, "_WABuildHash", (void *)&_new_WABuildHash, (void **)&_orig_WABuildHash);
    hookSymbol(image, "_WADeprecatedPlatformCutOffDate", (void *)&_new_WADeprecatedPlatformCutOffDate, (void **)&_orig_WADeprecatedPlatformCutOffDate);
    hookSymbol(image, "_WAIsPlatformDeprecated", (void *)&_new_WAIsPlatformDeprecated, (void **)&_orig_WAIsPlatformDeprecated);
    hookSymbol(image, "_WAShouldShowPlatformDeprecationNags", (void *)&_new_WAShouldShowPlatformDeprecationNags, (void **)&_orig_WAShouldShowPlatformDeprecationNags);
}

// 1.37: extra file-failure logging for the static-key data store.  The NSData
// writes are already logged by the 1.26.6 hook above; here we add the higher
// level NSFileManager operations that can fail before any NSData write.
%hook NSManagedObjectContext

- (BOOL)save:(NSError **)error {
	BOOL r = %orig;
	if (!r || (error && *error)) {
		static int fails = 0;
		if (fails < 10) {
			fails++;
			FZ(@"FckZck 1.44: CoreData save ok=%d ctx=%@ err=%@", r, self, (error && *error) ? *error : @"(null)");
			void *bt[20];
			int n = backtrace(bt, 20);
			NSMutableString *s = [NSMutableString string];
			for (int i = 0; i < n && i <= 12; i++) {
				Dl_info info; memset(&info, 0, sizeof(info));
				const char *nm = "?";
				if (dladdr(bt[i], &info) && info.dli_sname) nm = info.dli_sname;
				[s appendFormat:@" [%d]%s", i, nm];
			}
			FZ(@"FckZck 1.44: CoreData save bt:%@", s);
		}
	}
	return r;
}

%end

%hook NSFileManager

- (BOOL)createFileAtPath:(NSString *)path contents:(NSData *)data attributes:(NSDictionary *)attr {
	BOOL r = %orig;
	if (!r) FZ(@"FckZck 1.44: NSFileManager createFile FAILED path=%@ errno=%d", path, errno);
	return r;
}

- (BOOL)createDirectoryAtPath:(NSString *)path withIntermediateDirectories:(BOOL)create attributes:(NSDictionary *)attributes error:(NSError **)err {
	BOOL r = %orig;
	if (!r) FZ(@"FckZck 1.44: NSFileManager createDir FAILED path=%@ err=%@", path, (err && *err) ? *err : @"(null)");
	return r;
}

- (BOOL)moveItemAtPath:(NSString *)src toPath:(NSString *)dst error:(NSError **)err {
	BOOL r = %orig;
	if (!r) FZ(@"FckZck 1.44: NSFileManager move FAILED %@ -> %@ err=%@", src, dst, (err && *err) ? *err : @"(null)");
	return r;
}

- (BOOL)removeItemAtPath:(NSString *)path error:(NSError **)err {
	BOOL r = %orig;
	if (!r) FZ(@"FckZck 1.44: NSFileManager remove FAILED path=%@ err=%@", path, (err && *err) ? *err : @"(null)");
	return r;
}

%end

%hook WALogWriter

-(NSString*)formatLogText:(NSString*)ar1 withLevel:(int)ar2 {
	NSString *result = %orig;
	if (result && [result rangeOfString:@"Failed to save server static key"].location != NSNotFound) {
		FZDumpStaticKeyFailure(result);
	}
	if (gLogAll) {
		if (result && [result rangeOfString:@"string-in-wrong-bundle"].location == NSNotFound && [result rangeOfString:@"abprop/saved"].location == NSNotFound) FZ(@"WALog: %@", result);
		return result;
	}
	static NSArray *keys;
	static dispatch_once_t once;
	dispatch_once(&once, ^{
		keys = @[@"md/", @"pair", @"link", @"companion", @"gcm", @"xmpp//", @"stream//", @"LL_E", @"LL_W", @"login", @"auth", @"deprecat", @"expire", @"version", @"signal", @"prekey", @"history-sync", @"logout"];
	});
	for (NSString *k in keys) {
		if ([result rangeOfString:k options:NSCaseInsensitiveSearch].location != NSNotFound) {
			FZ(@"WALog: %@", result);
			break;
		}
	}
	return result;
}

%end

%hook WAPBClientPayload_UserAgent_AppVersion

-(void)setPrimary:(int)i {
	%orig(gNum[0]);
}

-(void)setSecondary:(int)i {
	%orig(gNum[1]);
}

-(void)setTertiary:(int)i {
	%orig(gNum[2]);
}

-(void)setQuaternary:(int)i {
	%orig(gNum[3]);
}

%end

%hook WARootViewController

-(bool)isBuildExpired {
    FZ(@"FckZck: WARootViewController isBuildExpired -> NO");
    return false;
}

%end

%hook WAMessage

-(bool)needsLocalNotification {
    return true;
}

%end

%hook XMPPIQStanza

-(NSString *)log {
    NSString *r = %orig;
    @try {
        if (r && ([r rangeOfString:@"ns=md"].location != NSNotFound || [r rangeOfString:@"iq/error"].location != NSNotFound)) {
            NSMutableString *out = [NSMutableString stringWithFormat:@"STANZA %@\n", FZMask(r)];
            FZDumpElem((id<FZElem>)self, 1, out);
            FZ(@"FckZck: %@", out);
        }
    } @catch (NSException *e) {}
    return r;
}

%end

%hook WADevicePairingSession

- (void)devicePairingSession:(id)session didRequestPairDeviceWithRef:(id)ref authKey:(id)authKey identityKey:(id)identityKey hmacSignedDeviceIdentity:(id)hmac keyIndexList:(id)keyIndexList refCert:(id)refCert clientProps:(id)clientProps completion:(id)completion {
    FZ(@"FckZck: PAIR request ref=%@ authKey=%@ identityKey=%@ hmacSignedDeviceIdentity=%@ keyIndexList=%@ refCert=%@ clientProps=%@",
       FZDesc(ref), FZDesc(authKey), FZDesc(identityKey), FZDesc(hmac), FZDesc(keyIndexList), FZDesc(refCert), FZDesc(clientProps));
    // 1.32: this is the exact moment DeviceProps/client-props are serialized
    // into the pair request. Force requireFullSync + raise history limits here.
    FZForceFullHistoryInProps(clientProps);
    %orig;
}

- (void)handlePairDeviceResponseWithDeviceJID:(id)jid companionProps:(id)companionProps retryTimestamp:(unsigned long long)ts serverError:(id)serverError {
    FZ(@"FckZck: PAIR response jid=%@ companionProps=%@ retryTimestamp=%llu serverError=%@",
       FZDesc(jid), FZDesc(companionProps), ts, FZDesc(serverError));
    %orig;
}

%end

%hook XMPPStanzaElement

-(void)addChildWithName:(id)name dataValue:(id)data {
    @try {
        if ([name isKindOfClass:[NSString class]] && ([name isEqualToString:@"ref-cert"] || [name isEqualToString:@"client-props"])) {
            NSUInteger len = [data isKindOfClass:[NSData class]] ? [(NSData *)data length] : 0;
            NSString *hex = (len > 0 && len <= 4) ? [NSString stringWithFormat:@" bytes=%@", [(NSData *)data description]] : @"";
            FZ(@"FckZck: addChildWithName %@ dataValue=%lu bytes%@", name, (unsigned long)len, hex);
            if (len == 0 && gSkipEmptyRefCert && [name isEqualToString:@"ref-cert"]) {
                FZ(@"FckZck: skipped empty ref-cert");
                return;
            }
        }
    } @catch (NSException *e) {}
    %orig;
}

-(void)addChild:(id)child {
    @try {
        if (child) {
            NSString *n = [(id<FZElem>)child name];
            if ([n isEqualToString:@"ref-cert"] || [n isEqualToString:@"client-props"]) {
                NSData *d = [(id<FZElem>)child dataValue];
                NSUInteger kids = [[(id<FZElem>)child children] count];
                NSString *hex = (d.length > 0 && d.length <= 4) ? [NSString stringWithFormat:@" bytes=%@", d] : @"";
                FZ(@"FckZck: addChild %@ dataValue=%lu bytes children=%lu%@", n, (unsigned long)d.length, (unsigned long)kids, hex);
                if (gSkipEmptyRefCert && [n isEqualToString:@"ref-cert"] && d.length == 0 && kids == 0) {
                    FZ(@"FckZck: skipped empty ref-cert");
                    return;
                }
            }
        }
    } @catch (NSException *e) {}
    %orig;
}

%end


