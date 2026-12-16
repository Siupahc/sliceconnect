//go:build windows

package auth

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/wailsapp/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"

	"github.com/Siupahc/sliceconnect/internal/vpn"
)

// ErrCancelled is returned when the user closes the login popup before auth completes.
var ErrCancelled = errors.New("authentication cancelled by user")

// ExitCancelled is the --auth subprocess exit code used for user cancellation.
// Kept distinct from Go's exit code 2 (panics and flag.Parse errors).
const ExitCancelled = 10

// Result holds the captured session cookie and the gateway URL it belongs to.
type Result struct {
	Cookie    string `json:"cookie"`
	ServerURL string `json:"server_url"`
}

var (
	user32                            = windows.NewLazySystemDLL("user32.dll")
	procSetProcessDpiAwarenessContext = user32.NewProc("SetProcessDpiAwarenessContext")
	procRegisterClassExW              = user32.NewProc("RegisterClassExW")
	procCreateWindowExW               = user32.NewProc("CreateWindowExW")
	procDestroyWindow                 = user32.NewProc("DestroyWindow")
	procShowWindow                    = user32.NewProc("ShowWindow")
	procUpdateWindow                  = user32.NewProc("UpdateWindow")
	procSetForegroundWindow           = user32.NewProc("SetForegroundWindow")
	procGetMessageW                   = user32.NewProc("GetMessageW")
	procTranslateMessage              = user32.NewProc("TranslateMessage")
	procDispatchMessageW              = user32.NewProc("DispatchMessageW")
	procDefWindowProcW                = user32.NewProc("DefWindowProcW")
	procPostQuitMessage               = user32.NewProc("PostQuitMessage")
	procSetTimer                      = user32.NewProc("SetTimer")
	procKillTimer                     = user32.NewProc("KillTimer")
	procGetSystemMetrics              = user32.NewProc("GetSystemMetrics")
	procLoadCursorW                   = user32.NewProc("LoadCursorW")
)

const (
	eNoInterface = 0x80004002

	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
	dpiAwarenessContextPerMonitorAwareV2 = ^uintptr(3)

	wsOverlappedWindow = 0x00CF0000
	swShow             = 5
	smCxScreen         = 0
	smCyScreen         = 1
	idcArrow           = 32512

	wmDestroy  = 0x0002
	wmMove     = 0x0003
	wmSize     = 0x0005
	wmSetFocus = 0x0007
	wmTimer    = 0x0113

	cookiePollTimerID = 1
	cookiePollMs      = 500
	defaultWidth      = 960
	defaultHeight     = 720
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         windows.Handle
	hCursor       windows.Handle
	hbrBackground windows.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       windows.Handle
}

type point struct{ x, y int32 }

type winMsg struct {
	hwnd     syscall.Handle
	message  uint32
	wParam   uintptr
	lParam   uintptr
	time     uint32
	pt       point
	lPrivate uint32
}

type authSession struct {
	hwnd        uintptr
	chromium    *edge.Chromium
	cookieMgr   *edge.ICoreWebView2CookieManager
	serverURL   string
	serverHost  string
	cookieName  string
	readyCookie string

	pollHandler *getCookiesHandler

	embedding bool
	inFlight  bool
	done      bool
	result    Result
}

var activeSession *authSession

// Minimal COM vtable bindings for ICoreWebView2CookieManager.GetCookies and
// ICoreWebView2GetCookiesCompletedHandler. Needed because go-webview2 v1.0.23's
// pkg/edge.GetCookies omits the async handler argument, and importing pkg/webview2
// panics at init() on Go 1.27 (callback arg wider than uintptr).
type cookieManagerVtbl struct {
	_          [5]uintptr // QueryInterface, AddRef, Release, CreateCookie, CopyCookie
	getCookies uintptr
}

type getCookiesHandlerVtbl struct {
	queryInterface uintptr
	addRef         uintptr
	release        uintptr
	invoke         uintptr
}

type getCookiesHandler struct {
	vtbl *getCookiesHandlerVtbl
	fn   func(errorCode uintptr, list *edge.ICoreWebView2CookieList)
}

var getCookiesVtbl = getCookiesHandlerVtbl{
	queryInterface: syscall.NewCallback(func(_, _ uintptr, ppv *uintptr) uintptr {
		if ppv != nil {
			*ppv = 0
		}
		return eNoInterface
	}),
	addRef:  syscall.NewCallback(func(_ uintptr) uintptr { return 1 }),
	release: syscall.NewCallback(func(_ uintptr) uintptr { return 1 }),
	invoke: syscall.NewCallback(func(this *getCookiesHandler, errorCode uintptr, list *edge.ICoreWebView2CookieList) uintptr {
		this.fn(errorCode, list)
		return 0
	}),
}

func getCookiesAsync(cm *edge.ICoreWebView2CookieManager, uri string, h *getCookiesHandler) error {
	uriPtr, err := windows.UTF16PtrFromString(uri)
	if err != nil {
		return err
	}
	vtbl := *(**cookieManagerVtbl)(unsafe.Pointer(cm))
	hr, _, _ := syscall.SyscallN(
		vtbl.getCookies,
		uintptr(unsafe.Pointer(cm)),
		uintptr(unsafe.Pointer(uriPtr)),
		uintptr(unsafe.Pointer(h)),
	)
	if hr != 0 {
		return windows.Errno(hr)
	}
	return nil
}

// Authenticate opens an ephemeral WebView2 window on serverURL and waits until a non-empty
// cookie named cookieName appears for the VPN gateway (or a redirected HTTPS gateway).
// If readyCookie is non-empty, both cookies must be present first.
func Authenticate(serverURL, cookieName, readyCookie, dataDir string) (Result, error) {
	serverURL = strings.TrimSpace(serverURL)
	cookieName = strings.TrimSpace(cookieName)
	readyCookie = strings.TrimSpace(readyCookie)
	dataDir = strings.TrimSpace(dataDir)
	if err := vpn.ValidateServerURL(serverURL); err != nil {
		return Result{}, err
	}
	if cookieName == "" {
		return Result{}, errors.New("cookie name is required")
	}
	if dataDir == "" {
		return Result{}, errors.New("WebView2 profile directory is required")
	}

	parsedURL, err := url.Parse(serverURL)
	if err != nil {
		return Result{}, err
	}

	// Silence go-webview2's standard log output (e.g. "Environment created successfully")
	// so stderr carries only real errors back to the parent process.
	log.SetOutput(io.Discard)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Match WebView2 raw-pixel bounds mode on HiDPI / scaled monitors.
	procSetProcessDpiAwarenessContext.Call(dpiAwarenessContextPerMonitorAwareV2)

	if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err != nil && !errors.Is(err, windows.Errno(windows.S_FALSE)) {
		return Result{}, fmt.Errorf("CoInitializeEx: %w", err)
	}
	defer windows.CoUninitialize()

	hwnd, err := createAuthWindow("SliceConnect - Sign In")
	if err != nil {
		return Result{}, err
	}

	chromium := edge.NewChromium()
	chromium.DataPath = dataDir
	// Exit immediately on WebView2 initialization errors so Embed's message loop cannot hang.
	chromium.SetErrorCallback(func(err error) {
		fmt.Fprintf(os.Stderr, "webview2: %v\n", err)
		os.Exit(1)
	})

	sess := &authSession{
		hwnd:        hwnd,
		chromium:    chromium,
		serverURL:   serverURL,
		serverHost:  strings.ToLower(parsedURL.Hostname()),
		cookieName:  cookieName,
		readyCookie: readyCookie,
	}
	activeSession = sess
	defer func() { activeSession = nil }()

	procShowWindow.Call(hwnd, swShow)
	procUpdateWindow.Call(hwnd)
	procSetForegroundWindow.Call(hwnd)

	sess.embedding = true
	chromium.Embed(hwnd)
	sess.embedding = false
	// Disable chrome.webview.postMessage so non-string web messages cannot crash go-webview2.
	if settings, err := chromium.GetSettings(); err == nil && settings != nil {
		_ = settings.PutIsWebMessageEnabled(false)
		settings.Release()
	}
	chromium.Resize()
	chromium.Focus()

	cm, err := chromium.GetCookieManager()
	if err != nil {
		procDestroyWindow.Call(hwnd)
		return Result{}, fmt.Errorf("WebView2 cookie manager unavailable: %w", err)
	}
	defer cm.Release()

	sess.cookieMgr = cm
	sess.pollHandler = &getCookiesHandler{
		vtbl: &getCookiesVtbl,
		fn:   sess.onPollCookies,
	}

	chromium.NavigationCompletedCallback = func(_ *edge.ICoreWebView2, _ *edge.ICoreWebView2NavigationCompletedEventArgs) {
		sess.checkCookies()
	}

	chromium.Navigate(serverURL)
	procSetTimer.Call(hwnd, cookiePollTimerID, cookiePollMs, 0)

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}

	if ctrl := chromium.GetController(); ctrl != nil {
		ctrl.Release()
	}

	if sess.result.Cookie == "" {
		return Result{}, ErrCancelled
	}
	return sess.result, nil
}

func (s *authSession) checkCookies() {
	if s.done || s.inFlight || s.cookieMgr == nil {
		return
	}
	s.inFlight = true
	if err := getCookiesAsync(s.cookieMgr, "", s.pollHandler); err != nil {
		s.inFlight = false
	}
}

func (s *authSession) currentSourceURL() string {
	if s.chromium == nil {
		return ""
	}
	ctrl := s.chromium.GetController()
	if ctrl == nil {
		return ""
	}
	wv, err := ctrl.GetCoreWebView2()
	if err != nil || wv == nil {
		return ""
	}
	defer wv.Release()
	src, err := wv.GetSource()
	if err != nil {
		return ""
	}
	return src
}

type gatewayMatch struct {
	val       string
	cookie    *edge.ICoreWebView2Cookie
	readySeen bool
}

func (s *authSession) onPollCookies(errorCode uintptr, list *edge.ICoreWebView2CookieList) {
	s.inFlight = false
	if s.done || errorCode != 0 || list == nil {
		return
	}

	// list is a COM [in] callback parameter owned by WebView2; do not Release it.
	count, err := list.GetCount()
	if err != nil {
		return
	}

	currentSrc := s.currentSourceURL()
	matches := make(map[string]*gatewayMatch)

	for i := uint32(0); i < count; i++ {
		c, err := list.GetItem(i)
		if err != nil || c == nil {
			continue
		}
		name, nErr := c.GetName()
		val, vErr := c.GetValue()
		dom, dErr := c.GetDomain()

		if nErr == nil && vErr == nil && dErr == nil && val != "" {
			if targetURL, ok := resolveCookieServerURL(s.serverURL, s.serverHost, dom, currentSrc); ok {
				m := matches[targetURL]
				if m == nil {
					m = &gatewayMatch{readySeen: s.readyCookie == ""}
					matches[targetURL] = m
				}
				if name == s.cookieName && m.cookie == nil {
					m.val = val
					m.cookie = c
					continue
				}
				if s.readyCookie != "" && name == s.readyCookie {
					m.readySeen = true
				}
			}
		}
		c.Release()
	}

	var winnerURL string
	var winner *gatewayMatch
	for targetURL, m := range matches {
		if m.cookie != nil && m.readySeen && winner == nil {
			winnerURL = targetURL
			winner = m
			continue
		}
		if m.cookie != nil {
			m.cookie.Release()
		}
	}

	if winner != nil {
		// Clear the captured session token from WebView2's cookie store before exiting.
		_ = s.cookieMgr.DeleteCookie(winner.cookie)
		winner.cookie.Release()
		s.result = Result{Cookie: winner.val, ServerURL: winnerURL}
		s.done = true
		procDestroyWindow.Call(s.hwnd)
	}
}

// resolveCookieServerURL verifies that cookieDomain matches either the active HTTPS gateway
// (supporting GSLB redirects, including wildcard parent cookies) or the configured server host.
func resolveCookieServerURL(origServerURL, origHost, cookieDomain, currentSource string) (string, bool) {
	if u, err := url.Parse(strings.TrimSpace(currentSource)); err == nil && u.Scheme == "https" && u.Hostname() != "" {
		if cookieDomainMatches(cookieDomain, u.Hostname()) {
			if strings.EqualFold(u.Hostname(), origHost) {
				return origServerURL, true
			}
			return "https://" + u.Host, true
		}
	}
	if cookieDomainMatches(cookieDomain, origHost) {
		return origServerURL, true
	}
	return "", false
}

func cookieDomainMatches(cookieDomain, host string) bool {
	dom := strings.ToLower(strings.TrimSpace(cookieDomain))
	host = strings.ToLower(strings.TrimSpace(host))
	if dom == "" || host == "" {
		return false
	}
	if strings.HasPrefix(dom, ".") {
		trimmed := strings.TrimPrefix(dom, ".")
		return host == trimmed || strings.HasSuffix(host, dom)
	}
	return host == dom
}

func authWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	s := activeSession
	switch msg {
	case wmMove:
		if s != nil && s.chromium != nil && s.chromium.GetController() != nil {
			_ = s.chromium.NotifyParentWindowPositionChanged()
		}
		return 0
	case wmSize:
		if s != nil && s.chromium != nil && s.chromium.GetController() != nil {
			s.chromium.Resize()
		}
		return 0
	case wmSetFocus:
		if s != nil && s.chromium != nil && s.chromium.GetController() != nil {
			s.chromium.Focus()
		}
		return 0
	case wmTimer:
		if wParam == cookiePollTimerID && s != nil {
			s.checkCookies()
		}
		return 0
	case wmDestroy:
		procKillTimer.Call(hwnd, cookiePollTimerID)
		if s != nil {
			// go-webview2's Embed() dereferences a nil webview if the window closes before
			// initialization completes; exit cleanly with ExitCancelled instead of panicking.
			if s.embedding {
				os.Exit(ExitCancelled)
			}
			if s.chromium != nil {
				s.chromium.ShuttingDown()
			}
		}
		procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wParam, lParam)
	return ret
}

func createAuthWindow(title string) (uintptr, error) {
	var hInstance windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &hInstance); err != nil {
		return 0, fmt.Errorf("GetModuleHandleEx: %w", err)
	}

	className, err := windows.UTF16PtrFromString("SliceConnectAuthWindow")
	if err != nil {
		return 0, err
	}
	titlePtr, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return 0, err
	}
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(authWndProc),
		hInstance:     hInstance,
		hCursor:       windows.Handle(cursor),
		lpszClassName: className,
	}
	if atom, _, callErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
		return 0, fmt.Errorf("RegisterClassExW: %w", callErr)
	}

	screenW, _, _ := procGetSystemMetrics.Call(smCxScreen)
	screenH, _, _ := procGetSystemMetrics.Call(smCyScreen)
	x := max((int(screenW)-defaultWidth)/2, 0)
	y := max((int(screenH)-defaultHeight)/2, 0)

	hwnd, _, callErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(titlePtr)),
		wsOverlappedWindow,
		uintptr(x),
		uintptr(y),
		defaultWidth,
		defaultHeight,
		0,
		0,
		uintptr(hInstance),
		0,
	)
	if hwnd == 0 {
		return 0, fmt.Errorf("CreateWindowExW: %w", callErr)
	}
	return hwnd, nil
}
