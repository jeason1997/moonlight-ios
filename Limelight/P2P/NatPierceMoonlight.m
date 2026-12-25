#import "NatPierceMoonlight.h"
#import <App/App.h>
#import "../Network/DiscoveryManager.h"
#import <UIKit/UIKit.h>
#import <Security/Security.h>

static NSString *const ClientIdentity = @"NatPierce.clientIdentity";
static NSString *const Account = @"NatPierce.account";
static NSString *const Target = @"NatPierce.target";
static NSString *const Automatic = @"NatPierce.auto";
static NSString *const Remember = @"NatPierce.remember";

static NSDictionary *passwordQuery(NSString *account)
{
    return @{(__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
             (__bridge id)kSecAttrService: [NSBundle.mainBundle.bundleIdentifier stringByAppendingString:@".natpierce"],
             (__bridge id)kSecAttrAccount: account};
}

static NSString *readPassword(NSString *account)
{
    if (!account.length) return nil;
    NSMutableDictionary *query = [passwordQuery(account) mutableCopy];
    query[(__bridge id)kSecReturnData] = @YES;
    CFTypeRef data = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)query, &data) != errSecSuccess) return nil;
    return [[NSString alloc] initWithData:CFBridgingRelease(data) encoding:NSUTF8StringEncoding];
}

static BOOL storePassword(NSString *account, NSString *password)
{
    if (!account.length) return !password;
    NSDictionary *query = passwordQuery(account);
    if (!password) {
        OSStatus result = SecItemDelete((__bridge CFDictionaryRef)query);
        return result == errSecSuccess || result == errSecItemNotFound;
    }
    NSDictionary *values = @{(__bridge id)kSecValueData: [password dataUsingEncoding:NSUTF8StringEncoding],
                             (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly};
    OSStatus result = SecItemUpdate((__bridge CFDictionaryRef)query, (__bridge CFDictionaryRef)values);
    if (result == errSecItemNotFound) {
        NSMutableDictionary *item = [query mutableCopy];
        [item addEntriesFromDictionary:values];
        result = SecItemAdd((__bridge CFDictionaryRef)item, NULL);
    }
    return result == errSecSuccess;
}

// Serialize the Go client's operations. Replacing a session invalidates its
// retries even when a previous rendezvous is still returning.
static dispatch_queue_t queue;
static NSObject *session;
static NSString *status;
static BOOL ready;
// The UI state is confined to the main thread. An empty directory means
// login succeeded but no PC is currently online. nil means logged out.
typedef NSArray<NSDictionary<NSString *, NSString *> *> NPComputers;
static NPComputers *choices;
static NSString *currentTarget;
static NSString *sessionUser;
static NSString *sessionPassword;
static NSString *const Changed = @"NatPierce.statusChanged";

NSString *NatPierceMoonlightStatus(void)
{
    @synchronized (queue) { return status ?: @"未登录"; }
}

BOOL NatPierceMoonlightIsReady(void)
{
    @synchronized (queue) { return ready; }
}

static BOOL active(NSObject *token)
{
    @synchronized (queue) { return token == session; }
}

static void report(NSObject *token, NSString *message, BOOL connected)
{
    @synchronized (queue) {
        if (token != session) return;
        ready = connected;
        status = message;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        [NSNotificationCenter.defaultCenter postNotificationName:Changed object:nil];
    });
}

// Both discovery initialization and tunnel readiness can happen first.
// Keep registration on the supervisor queue so each connection is handled once.
static __weak DiscoveryManager *discovery;

static void syncHost(NSObject *token)
{
    DiscoveryManager *manager = discovery;
    if (!manager || !active(token) || !NatPierceMoonlightIsReady()) return;
    [manager discoverNatPierceHost:^(BOOL success) {
        report(token, success ? @"已连接 · 主机已就绪" : @"Sunshine 已连接，主机验证失败，请重新连接", YES);
    }];
}

void NatPierceSetDiscoveryManager(DiscoveryManager *manager)
{
    NatPierceMoonlightStart();
    dispatch_async(queue, ^{
        discovery = manager;
        NSObject *token;
        @synchronized (queue) { token = session; }
        syncHost(token);
    });
}

static NPComputers *onlineComputers(void)
{
    NSData *json = [AppOnlineComputers() dataUsingEncoding:NSUTF8StringEncoding];
    return [NSJSONSerialization JSONObjectWithData:json options:0 error:nil] ?: @[];
}

static void monitor(NSObject *token, NSString *user, NSString *password, NSString *code, int attempts)
{
    if (!active(token)) return;
    int delay = 1;
    if (AppIsLoggedIn() && AppRouteChanged()) {
        [NSThread sleepForTimeInterval:0.5];
        if (AppRouteChanged()) {
            report(token, @"网络已切换，正在重连…", NO);
            AppLogOut();
            attempts = 0;
        }
    }
    if (!NatPierceMoonlightIsReady() || !AppIsLoggedIn() || !AppConnectioned() ||
        ![AppRelayStats() hasPrefix:@"relay ready"]) {
        if (AppConnectioned()) AppCloseHole();
        else AppStopRelay();
        int64_t rc = 1;
        if (!AppIsLoggedIn()) {
            report(token, @"正在登录…", NO);
            // Android keeps the client ID across logins. This is the phone's
            // identity, independent of the selected PC and its access code.
            NSUserDefaults *prefs = NSUserDefaults.standardUserDefaults;
            NSDictionary *identity = [prefs dictionaryForKey:ClientIdentity];
            NSString *clientID = [identity[@"account"] isEqualToString:user] ? identity[@"id"] : @"";
            rc = AppLogin(user, password, clientID, @"moonlight-ios");
            if (rc == 1 && active(token)) {
                NSString *assigned = [AppGetMyPCID() componentsSeparatedByString:@"|"].firstObject;
                if (assigned.length) {
                    [prefs setObject:@{@"account": user, @"id": assigned} forKey:ClientIdentity];
                }
            }
            if (!active(token)) return;
            if (rc == -1 || rc == -6 || rc == -7) {
                report(token, rc == -1 ? @"账号或密码错误" : rc == -6 ? @"账号已过期" : @"请更新客户端", NO);
                return;
            }
        }
        if (rc == 1) {
            NPComputers *computers = onlineComputers();
            if (!code.length) code = computers.firstObject[@"ID"];
            dispatch_async(dispatch_get_main_queue(), ^{
                if (!active(token)) return;
                choices = computers;
                currentTarget = code;
                [NSNotificationCenter.defaultCenter postNotificationName:Changed object:nil];
            });
            if (!code.length) {
                report(token, @"已登录 · 等待电脑上线", NO);
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), queue, ^{
                    monitor(token, user, password, nil, 0);
                });
                return;
            }
        }
        if (rc == 1) {
            report(token, @"正在建立 P2P 连接…", NO);
            rc = AppPenetrate(code, @"", NO);
            if (!active(token)) return;
            if (rc >= 0) rc = AppStartRelay() ? 1 : -2;
            if (rc == 1 && !AppCheckSunshine()) {
                AppCloseHole();
                rc = -101;
            }
        }
        if (rc == 1) {
            report(token, @"已连接 Sunshine，正在检查主机…", YES);
            syncHost(token);
            attempts = 0;
        } else {
            attempts++;
            NSString *reason = @"连接失败";
            if (rc == -102) AppLogOut();
            if (rc == -101) reason = @"请检查 Sunshine 和电脑端助手";
            if (rc == -5) reason = @"等待电脑端释放会话";
            if (rc == -1) reason = @"打洞超时";
            delay = rc == -5 ? (attempts <= 3 ? 3 : 6) : rc == -1 ? 3 : MIN(5, attempts);
            report(token, [NSString stringWithFormat:@"%@ (%lld)，%d 秒后重试", reason, rc, delay], NO);
        }
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delay * NSEC_PER_SEC), queue, ^{
        monitor(token, user, password, code, attempts);
    });
}

// Switching computers keeps the authenticated control session.
static void startSession(NSString *user, NSString *password, NSString *code, BOOL switchHost)
{
    if (!switchHost) choices = nil;
    sessionUser = user;
    sessionPassword = password;
    currentTarget = code;
    NSObject *token = [NSObject new];
    @synchronized (queue) { session = token; }
    report(token, user ? (switchHost ? @"正在切换电脑…" : @"正在登录…") : @"正在退出…", NO);
    dispatch_async(queue, ^{
        if (!active(token)) return;
        if (switchHost) AppCloseHole();
        else AppLogOut();
        if (user) monitor(token, user, password, code, 0);
        else report(token, @"未登录", NO);
    });
}

void NatPierceMoonlightStart(void)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        queue = dispatch_queue_create("moonlight.natpierce", DISPATCH_QUEUE_SERIAL);
        NSUserDefaults *prefs = NSUserDefaults.standardUserDefaults;
        if (![prefs boolForKey:Automatic] || ![prefs boolForKey:Remember]) return;
        NSString *user = [prefs stringForKey:Account];
        NSString *password = readPassword(user);
        if (user.length && password.length) startSession(user, password, nil, NO);
        else report(nil, @"请重新输入账号信息", NO);
    });
}

@interface NPSettingsController : UIViewController <UITableViewDataSource, UITableViewDelegate>
@property(nonatomic, strong) UITableView *tableView;
@end

@implementation NPSettingsController {
    UITextField *_account, *_password;
    UILabel *_loginLabel;
    NSString *_lastTarget;
    NPComputers *_displayed;
    NSTimer *_timer;
    NSString *_selectedID;
    UIButton *_remember, *_automatic;
    UILabel *_message;
    NSArray<UITableViewCell *> *_rows;
}

- (UIButton *)optionWithTitle:(NSString *)title
{
    UIButton *button = [UIButton buttonWithType:UIButtonTypeCustom];
    button.titleLabel.font = [UIFont systemFontOfSize:16 weight:UIFontWeightMedium];
    [button setTitle:[@"  " stringByAppendingString:title] forState:UIControlStateNormal];
    [button setTitleColor:UIColor.labelColor forState:UIControlStateNormal];
    button.accessibilityLabel = title;
    UIImageSymbolConfiguration *size = [UIImageSymbolConfiguration configurationWithPointSize:21];
    UIImage *off = [UIImage systemImageNamed:@"circle" withConfiguration:size];
    UIImage *on = [UIImage systemImageNamed:@"checkmark.circle.fill" withConfiguration:size];
    [button setImage:[off imageWithTintColor:UIColor.secondaryLabelColor renderingMode:UIImageRenderingModeAlwaysOriginal]
            forState:UIControlStateNormal];
    [button setImage:[on imageWithRenderingMode:UIImageRenderingModeAlwaysTemplate] forState:UIControlStateSelected];
    button.tintColor = UIColor.systemBlueColor;
    [button addTarget:self action:@selector(toggle:) forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.title = @"NatPierce";
    self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;
    self.tableView = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStyleInsetGrouped];
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    self.tableView.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:self.tableView];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    NSLayoutConstraint *width = [self.tableView.widthAnchor constraintEqualToAnchor:safe.widthAnchor];
    width.priority = UILayoutPriorityDefaultHigh;
    [NSLayoutConstraint activateConstraints:@[
        width,
        [self.tableView.widthAnchor constraintLessThanOrEqualToConstant:480],
        [self.tableView.centerXAnchor constraintEqualToAnchor:safe.centerXAnchor],
        [self.tableView.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [self.tableView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor]
    ]];
    self.tableView.contentInsetAdjustmentBehavior = UIScrollViewContentInsetAdjustmentNever;
    self.tableView.showsVerticalScrollIndicator = NO;
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc]
        initWithTitle:@"完成" style:UIBarButtonItemStylePlain target:self action:@selector(done)];
    self.tableView.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    NSUserDefaults *prefs = NSUserDefaults.standardUserDefaults;
    self.tableView.rowHeight = 52;
    self.tableView.estimatedRowHeight = 52;
    self.tableView.separatorInset = UIEdgeInsetsMake(0, 16, 0, 16);
    self.tableView.cellLayoutMarginsFollowReadableWidth = NO;
    self.tableView.alwaysBounceVertical = YES;
    self.tableView.sectionFooterHeight = 6;

    _account = [UITextField new];
    _password = [UITextField new];
    NSArray *fields = @[_account, _password];
    NSArray *hints = @[@"输入账号", @"输入密码"];
    NSArray *labels = @[@"账号", @"密码", @"", @"登录"];
    NSMutableArray *rows = [NSMutableArray array];
    UIFont *font = [UIFont systemFontOfSize:17];
    for (NSInteger i = 0; i < labels.count; i++) {
        UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        UILabel *label = [UILabel new];
        label.font = font;
        label.text = labels[i];
        UIView *container = cell.contentView;
        label.translatesAutoresizingMaskIntoConstraints = NO;
        [container addSubview:label];
        [NSLayoutConstraint activateConstraints:@[
            [label.leadingAnchor constraintEqualToAnchor:container.leadingAnchor constant:16],
            [label.centerYAnchor constraintEqualToAnchor:container.centerYAnchor]
        ]];
        if (i < fields.count) {
            UITextField *field = fields[i];
            field.font = font;
            field.placeholder = hints[i];
            field.accessibilityLabel = labels[i];
            field.autocapitalizationType = UITextAutocapitalizationTypeNone;
            field.autocorrectionType = UITextAutocorrectionTypeNo;
            field.clearButtonMode = UITextFieldViewModeWhileEditing;
            field.translatesAutoresizingMaskIntoConstraints = NO;
            [container addSubview:field];
            [NSLayoutConstraint activateConstraints:@[
                [label.widthAnchor constraintEqualToConstant:84],
                [field.leadingAnchor constraintEqualToAnchor:label.trailingAnchor constant:8],
                [field.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-16],
                [field.topAnchor constraintEqualToAnchor:container.topAnchor],
                [field.bottomAnchor constraintEqualToAnchor:container.bottomAnchor]
            ]];
        } else if (i == 2) {
            [label removeFromSuperview];
            _remember = [self optionWithTitle:@"保存密码"];
            _automatic = [self optionWithTitle:@"自动登录"];
            UIStackView *options = [[UIStackView alloc] initWithArrangedSubviews:@[_remember, _automatic]];
            options.distribution = UIStackViewDistributionFillEqually;
            _remember.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeft;
            _automatic.contentHorizontalAlignment = UIControlContentHorizontalAlignmentRight;
            options.translatesAutoresizingMaskIntoConstraints = NO;
            [container addSubview:options];
            [NSLayoutConstraint activateConstraints:@[
                [options.leadingAnchor constraintEqualToAnchor:container.leadingAnchor constant:16],
                [options.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-16],
                [options.topAnchor constraintEqualToAnchor:container.topAnchor],
                [options.bottomAnchor constraintEqualToAnchor:container.bottomAnchor]
            ]];
            cell.isAccessibilityElement = NO;
        } else {
            [label.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-16].active = YES;
            label.textAlignment = NSTextAlignmentCenter;
            _loginLabel = label;
            label.textColor = UIColor.systemBlueColor;
            label.font = [UIFont systemFontOfSize:17 weight:UIFontWeightMedium];
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
            cell.accessibilityTraits = UIAccessibilityTraitButton;
        }
        [rows addObject:cell];
    }
    _rows = rows;
    _account.text = [prefs stringForKey:Account];
    _account.returnKeyType = UIReturnKeyNext;
    _password.returnKeyType = UIReturnKeyGo;
    [_account addTarget:_password action:@selector(becomeFirstResponder) forControlEvents:UIControlEventEditingDidEndOnExit];
    [_password addTarget:self action:@selector(login) forControlEvents:UIControlEventEditingDidEndOnExit];
    _password.secureTextEntry = YES;
    _remember.selected = [prefs boolForKey:Remember];
    _automatic.selected = _remember.selected && [prefs boolForKey:Automatic];
    if (_remember.selected) _password.text = readPassword(_account.text);
    [_account addTarget:self action:@selector(accountChanged) forControlEvents:UIControlEventEditingChanged];
    _message = [[UILabel alloc] initWithFrame:CGRectMake(0, 0, self.tableView.bounds.size.width, 36)];
    _message.numberOfLines = 2;
    _message.textAlignment = NSTextAlignmentCenter;
    _message.font = [UIFont systemFontOfSize:15 weight:UIFontWeightMedium];
    _message.textColor = UIColor.secondaryLabelColor;
    self.tableView.tableHeaderView = _message;
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(refresh:) name:Changed object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(keyboardChanged:)
                                              name:UIKeyboardWillChangeFrameNotification object:nil];
    [self refresh:nil];
}

- (void)refresh:(NSNotification *)notification
{
    BOOL loggedIn = choices != nil;
    BOOL justLoggedIn = loggedIn && !_displayed;
    _message.text = NatPierceMoonlightStatus();
    // Keep connection feedback visible after scrolling down to the directory.
    self.navigationItem.title = loggedIn ? _message.text : @"NatPierce";
    _loginLabel.text = loggedIn ? @"退出登录" : @"登录";
    _loginLabel.textColor = loggedIn ? UIColor.systemRedColor : UIColor.whiteColor;
    _rows[3].backgroundColor = loggedIn ? UIColor.secondarySystemGroupedBackgroundColor : UIColor.systemBlueColor;
    _account.enabled = _password.enabled = !loggedIn;
    _remember.enabled = _automatic.enabled = !loggedIn;
    if (!loggedIn || ![_lastTarget isEqualToString:currentTarget]) {
        _lastTarget = currentTarget;
        _selectedID = currentTarget ?: choices.firstObject[@"ID"];
    }
    _displayed = choices;
    [self.tableView reloadData];
    if (justLoggedIn && self.view.window) {
        [self.tableView layoutIfNeeded];
        [self.tableView scrollToRowAtIndexPath:[NSIndexPath indexPathForRow:0 inSection:3]
                              atScrollPosition:UITableViewScrollPositionBottom animated:YES];
    }
}

- (void)viewDidAppear:(BOOL)animated
{
    [super viewDidAppear:animated];
    __weak NPSettingsController *weakSelf = self;
    _timer = [NSTimer scheduledTimerWithTimeInterval:2 repeats:YES block:^(NSTimer *timer) {
        if (!choices || !AppIsLoggedIn()) return;
        NPComputers *snapshot = onlineComputers();
        if (![snapshot isEqualToArray:choices]) {
            choices = snapshot;
            [weakSelf refresh:nil];
        }
    }];
}

- (void)viewDidDisappear:(BOOL)animated
{
    [_timer invalidate];
    _timer = nil;
    [super viewDidDisappear:animated];
}

- (void)done
{
    [self dismissViewControllerAnimated:YES completion:nil];
}

- (void)accountChanged
{
    _password.text = nil;
}

- (void)toggle:(UIButton *)sender
{
    sender.selected = !sender.selected;
    NSUserDefaults *prefs = NSUserDefaults.standardUserDefaults;
    if (sender == _automatic && sender.selected) _remember.selected = YES;
    if (!_remember.selected) {
        if (!storePassword([prefs stringForKey:Account], nil)) {
            _remember.selected = YES;
            _message.text = @"无法删除钥匙串中的密码";
            return;
        }
        [prefs setBool:NO forKey:Remember];
        _automatic.selected = NO;
    }
    if (!_automatic.selected) [prefs setBool:NO forKey:Automatic];
}

- (void)viewDidLayoutSubviews
{
    [super viewDidLayoutSubviews];
    if (!_account.isFirstResponder && !_password.isFirstResponder) {
        self.tableView.contentInset = UIEdgeInsetsMake(0, 0, self.view.safeAreaInsets.bottom, 0);
    }
}

- (void)keyboardChanged:(NSNotification *)note
{
    if (!self.view.window) return;
    CGRect frame = [note.userInfo[UIKeyboardFrameEndUserInfoKey] CGRectValue];
    CGRect keyboard = [self.view convertRect:frame fromCoordinateSpace:self.view.window.screen.coordinateSpace];
    CGFloat overlap = CGRectGetHeight(CGRectIntersection(keyboard, self.tableView.frame));
    self.tableView.contentInset = UIEdgeInsetsMake(0, 0, MAX(overlap, self.view.safeAreaInsets.bottom), 0);
    if (overlap > 0 && (_password.isFirstResponder || _account.isFirstResponder)) {
        NSIndexPath *path = [NSIndexPath indexPathForRow:_password.isFirstResponder ? 1 : 0 inSection:0];
        [self.tableView scrollToRowAtIndexPath:path atScrollPosition:UITableViewScrollPositionMiddle animated:YES];
    }
}

- (CGFloat)tableView:(UITableView *)tableView heightForHeaderInSection:(NSInteger)section
{
    return section == 2 ? 40 : (section == 0 ? 4 : 10);
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tableView
{
    return _displayed ? 4 : 2;
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section
{
    if (!section) return 3;
    return section == 2 ? _displayed.count + 1 : 1;
}

- (NSString *)tableView:(UITableView *)tableView titleForHeaderInSection:(NSInteger)section
{
    if (section != 2) return nil;
    return _displayed.count ? @"在线电脑" : @"暂无在线电脑";
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)path
{
    if (!path.section) return _rows[path.row];
    if (path.section == 1) return _rows[3];
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];
    if (path.section == 3) {
        cell.textLabel.text = @"连接";
        cell.textLabel.textAlignment = NSTextAlignmentCenter;
        cell.backgroundColor = _selectedID.length ? UIColor.systemBlueColor : UIColor.secondarySystemGroupedBackgroundColor;
        cell.textLabel.textColor = _selectedID.length ? UIColor.whiteColor : UIColor.secondaryLabelColor;
        cell.textLabel.font = [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold];
        cell.userInteractionEnabled = _selectedID.length > 0;
        cell.accessibilityTraits = UIAccessibilityTraitButton;
    } else if (path.row == _displayed.count) {
        cell.textLabel.text = @"手动输入识别码";
        cell.textLabel.textColor = UIColor.systemBlueColor;
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    } else {
        NSDictionary *peer = _displayed[path.row];
        NSString *name = peer[@"Name"];
        cell.textLabel.text = name.length ? name : peer[@"ID"];
        if ([_selectedID isEqualToString:peer[@"ID"]]) {
            cell.accessoryType = UITableViewCellAccessoryCheckmark;
        }
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)path
{
    [tableView deselectRowAtIndexPath:path animated:YES];
    [self.view endEditing:YES];
    if (!path.section) return;
    if (path.section == 1) {
        if (!_displayed) {
            [self login];
        } else {
            _automatic.selected = NO;
            [NSUserDefaults.standardUserDefaults setBool:NO forKey:Automatic];
            if (!_remember.selected) _password.text = nil;
            startSession(nil, nil, nil, NO);
        }
    } else if (path.section == 3) {
        if (_selectedID.length) startSession(sessionUser, sessionPassword, _selectedID, YES);
    } else if (path.row == _displayed.count) {
        [self enterCode];
    } else {
        _selectedID = _displayed[path.row][@"ID"];
        [tableView reloadData];
    }
}

- (void)enterCode
{
    UIAlertController *dialog = [UIAlertController alertControllerWithTitle:@"手动连接"
        message:@"输入电脑端的 8 位识别码" preferredStyle:UIAlertControllerStyleAlert];
    [dialog addTextFieldWithConfigurationHandler:^(UITextField *field) {
        field.keyboardType = UIKeyboardTypeNumberPad;
        field.text = [NSUserDefaults.standardUserDefaults stringForKey:Target];
    }];
    UITextField *field = dialog.textFields.firstObject;
    [dialog addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    [dialog addAction:[UIAlertAction actionWithTitle:@"连接" style:UIAlertActionStyleDefault handler:^(UIAlertAction *action) {
        NSString *code = field.text;
        if (code.length != 8 || [code rangeOfCharacterFromSet:
                [NSCharacterSet characterSetWithCharactersInString:@"0123456789"].invertedSet].location != NSNotFound) {
            self.navigationItem.title = @"识别码应为 8 位数字";
            return;
        }
        [NSUserDefaults.standardUserDefaults setObject:code forKey:Target];
        startSession(sessionUser, sessionPassword, code, YES);
    }]];
    [self presentViewController:dialog animated:YES completion:nil];
}

- (void)login
{
    [self.view endEditing:YES];
    NSUserDefaults *prefs = NSUserDefaults.standardUserDefaults;
    NSString *user = [_account.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!user.length || [user containsString:@"|"] || !_password.text.length) {
        _message.text = @"请填写账号和密码";
        return;
    }
    NSString *old = [prefs stringForKey:Account];
    if ((!_remember.selected || ![old isEqualToString:user]) && !storePassword(old, nil)) {
        _message.text = @"无法清除旧密码，请重试";
        return;
    }
    if (_remember.selected && !storePassword(user, _password.text)) {
        _message.text = @"无法保存密码，请检查钥匙串或关闭保存密码";
        return;
    }
    [prefs setObject:user forKey:Account];
    if (![old isEqualToString:user]) [prefs removeObjectForKey:Target];
    [prefs setBool:_remember.selected forKey:Remember];
    [prefs setBool:_automatic.selected forKey:Automatic];
    startSession(user, _password.text, nil, NO);
}

@end

void NatPiercePresentSettings(UIViewController *presenter)
{
    NPSettingsController *settings = [NPSettingsController new];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:settings];
    [presenter presentViewController:nav animated:YES completion:nil];
}
