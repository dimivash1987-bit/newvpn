#import <AppKit/AppKit.h>
#import <ServiceManagement/ServiceManagement.h>
#import <stdio.h>

extern void trayOnConnect(void);
extern void trayOnDisconnect(void);
extern void trayOnSettings(void);
extern void trayOnInstall(void);
extern void trayOnLogin(void);
extern void trayOnQuit(void);

static NSStatusItem *trayItem;
static NSMenuItem *trayStatus;
static char trayLoginErr[512];

@interface NewvpnTrayTarget : NSObject
@end

@implementation NewvpnTrayTarget
- (void)connect:(id)sender { trayOnConnect(); }
- (void)disconnect:(id)sender { trayOnDisconnect(); }
- (void)settings:(id)sender { trayOnSettings(); }
- (void)install:(id)sender { trayOnInstall(); }
- (void)login:(id)sender { trayOnLogin(); }
- (void)quit:(id)sender { trayOnQuit(); }
@end

static NewvpnTrayTarget *trayTarget;

static NSMenuItem *trayMenuItem(NSString *title, SEL action) {
	NSMenuItem *it = [[NSMenuItem alloc] initWithTitle:title action:action keyEquivalent:@""];
	it.target = trayTarget;
	return it;
}

static void trayApplyIcon(int state) {
	NSString *name = @"circle";
	if (state == 1) {
		name = @"ellipsis.circle";
	} else if (state == 2) {
		name = @"checkmark.circle.fill";
	}
	NSImage *img = [NSImage imageWithSystemSymbolName:name accessibilityDescription:@"newvpn"];
	if (img != nil) {
		img.template = YES;
		trayItem.button.image = img;
		trayItem.button.title = @"";
	} else if (state == 2) {
		trayItem.button.title = @"newvpn ●";
	} else {
		trayItem.button.title = @"newvpn";
	}
}

void trayInstall(void) {
	dispatch_async(dispatch_get_main_queue(), ^{
		if (trayItem != nil) {
			return;
		}
		trayTarget = [[NewvpnTrayTarget alloc] init];
		trayItem = [[[NSStatusBar systemStatusBar] statusItemWithLength:NSSquareStatusItemLength] retain];
		trayApplyIcon(0);
		NSMenu *menu = [[NSMenu alloc] init];
		trayStatus = [[NSMenuItem alloc] initWithTitle:@"Не подключено" action:nil keyEquivalent:@""];
		trayStatus.enabled = NO;
		[menu addItem:trayStatus];
		[menu addItem:[NSMenuItem separatorItem]];
		[menu addItem:trayMenuItem(@"Подключить", @selector(connect:))];
		[menu addItem:trayMenuItem(@"Отключить", @selector(disconnect:))];
		[menu addItem:trayMenuItem(@"Настройки", @selector(settings:))];
		[menu addItem:[NSMenuItem separatorItem]];
		[menu addItem:trayMenuItem(@"Установить в «Программы»", @selector(install:))];
		[menu addItem:trayMenuItem(@"Запускать при входе", @selector(login:))];
		[menu addItem:[NSMenuItem separatorItem]];
		[menu addItem:trayMenuItem(@"Выйти", @selector(quit:))];
		trayItem.menu = menu;
	});
}

void trayUpdate(const char *status, int state) {
	NSString *text = status ? [NSString stringWithUTF8String:status] : @"";
	dispatch_async(dispatch_get_main_queue(), ^{
		if (trayStatus != nil) {
			trayStatus.title = text;
		}
		if (trayItem != nil) {
			trayApplyIcon(state);
			trayItem.button.toolTip = text;
		}
	});
}

void traySetAccessory(int accessory) {
	dispatch_async(dispatch_get_main_queue(), ^{
		if (accessory) {
			[NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
			return;
		}
		[NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
		[NSApp activateIgnoringOtherApps:YES];
	});
}

int traySetLogin(int enable) {
	trayLoginErr[0] = 0;
	if (@available(macOS 13.0, *)) {
		NSError *err = nil;
		SMAppService *svc = [SMAppService mainAppService];
		BOOL ok = enable ? [svc registerAndReturnError:&err] : [svc unregisterAndReturnError:&err];
		if (!ok) {
			NSString *msg = err.localizedDescription ?: @"не удалось изменить запуск при входе";
			snprintf(trayLoginErr, sizeof(trayLoginErr), "%s", msg.UTF8String);
			return 1;
		}
		return 0;
	}
	snprintf(trayLoginErr, sizeof(trayLoginErr), "%s", "нужна macOS 13 или новее");
	return 2;
}

const char *trayLoginError(void) {
	return trayLoginErr;
}
