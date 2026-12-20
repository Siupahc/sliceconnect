//go:build windows

package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/driver/desktop"
	"fyne.io/fyne/v2/widget"

	"github.com/Siupahc/sliceconnect/internal/auth"
	"github.com/Siupahc/sliceconnect/internal/config"
	"github.com/Siupahc/sliceconnect/internal/logfile"
	"github.com/Siupahc/sliceconnect/internal/rdp"
	"github.com/Siupahc/sliceconnect/internal/vpn"
)

const (
	maxLogLines       = 400
	logFilesKept      = 14
	uiTimeLayout      = "15:04:05"
	webviewTempPrefix = "sliceconnect-webview-"
)

// Run starts the Fyne window and system tray loop.
func Run(version string) error {
	purgeStaleWebviewDirs()
	nrptCleanupErr := vpn.CleanupNRPT()

	title := "SliceConnect"
	if version != "" {
		title = "SliceConnect " + version
	}

	a := app.NewWithID("io.github.siupahc.sliceconnect")
	w := a.NewWindow(title)

	cfgPath, err := config.Path()
	if err != nil {
		return err
	}

	var (
		startupWarning string
		readOnlyConfig bool
	)
	logFile, logErr := logfile.Open(filepath.Join(filepath.Dir(cfgPath), "logs"), logFilesKept)
	if logErr != nil {
		startupWarning = fmt.Sprintf("File logging disabled: %v", logErr)
	}
	defer func() { _ = logFile.Close() }()
	logFile.Write(time.Now(), fmt.Sprintf("===== SliceConnect %s started =====", version))

	profiles, err := config.Load(cfgPath)
	if err != nil {
		var warn string
		if errors.Is(err, config.ErrCorrupted) {
			if bak, bakErr := config.BackupCorrupted(cfgPath); bakErr == nil {
				warn = fmt.Sprintf("Corrupted profiles backed up to %s", bak)
			} else {
				warn = fmt.Sprintf("Corrupted profiles (backup failed: %v)", bakErr)
				readOnlyConfig = true
			}
		} else {
			warn = fmt.Sprintf("Failed to load profiles: %v", err)
			readOnlyConfig = true
		}
		startupWarning = joinWarnings(startupWarning, warn)
		profiles = nil
	}
	if len(profiles) == 0 {
		profiles = []config.Profile{config.DefaultProfile()}
	}

	c := &controller{
		app:            a,
		win:            w,
		cfgPath:        cfgPath,
		version:        version,
		logFile:        logFile,
		readOnlyConfig: readOnlyConfig,
		profiles:       profiles,
	}

	w.SetIcon(resIconApp)
	c.buildUI()
	c.setupTray()
	c.loadProfileToForm(0)
	if nrptCleanupErr != nil {
		startupWarning = joinWarnings(startupWarning, fmt.Sprintf("Failed to clean previous NRPT rules: %v", nrptCleanupErr))
	}
	if startupWarning != "" {
		c.statusLabel.SetText(startupWarning)
		c.appendLog(startupWarning)
	}

	w.SetCloseIntercept(func() { w.Hide() })
	w.Resize(fyne.NewSize(540, 580))
	w.CenterOnScreen()
	w.ShowAndRun()
	logFile.Write(time.Now(), "===== SliceConnect exiting =====")
	return nil
}

func joinWarnings(existing, warn string) string {
	if existing == "" {
		return warn
	}
	return existing + "; " + warn
}

type controller struct {
	app            fyne.App
	win            fyne.Window
	cfgPath        string
	version        string
	logFile        *logfile.Writer
	readOnlyConfig bool
	readOnlyWarned bool

	profiles []config.Profile
	selected int
	loading  bool

	profileSelect *widget.Select
	newBtn        *widget.Button
	delBtn        *widget.Button

	nameEntry    *widget.Entry
	urlEntry     *widget.Entry
	protoSelect  *widget.Select
	targetsEntry *widget.Entry
	targetsHint  *widget.Label
	rdpCheck     *widget.Check
	rdpHostEntry *widget.Entry
	rdpFileEntry *widget.Entry
	rdpBrowseBtn *widget.Button
	rdpAutoDisc  *widget.Check
	tlsOnlyCheck *widget.Check
	rdpBox       *fyne.Container

	connectBtn  *widget.Button
	statusLabel *widget.Label
	logLabel    *widget.Label
	logScroll   *container.Scroll
	logBuffer   []string

	deskApp        desktop.App
	trayMenu       *fyne.Menu
	trayConnect    *fyne.MenuItem
	trayDisconnect *fyne.MenuItem

	tracker  connTracker
	quitOnce sync.Once
}

func (c *controller) buildUI() {
	c.profileSelect = widget.NewSelect(nil, func(_ string) {
		if c.loading {
			return
		}
		nextIdx := c.profileSelect.SelectedIndex()
		if nextIdx < 0 || nextIdx >= len(c.profiles) || nextIdx == c.selected {
			return
		}
		c.saveCurrentProfile()
		c.loadProfileToForm(nextIdx)
	})
	c.newBtn = widget.NewButton("New", c.onNewProfile)
	c.delBtn = widget.NewButton("Delete", c.onDeleteProfile)

	profileBar := container.NewBorder(nil, nil, nil, container.NewHBox(c.newBtn, c.delBtn), c.profileSelect)

	c.nameEntry = widget.NewEntry()
	c.nameEntry.SetPlaceHolder("e.g. Work")

	c.urlEntry = widget.NewEntry()
	c.urlEntry.SetPlaceHolder("vpn.example.com")

	c.protoSelect = widget.NewSelect(vpn.ProtocolLabels(), nil)

	c.targetsEntry = widget.NewEntry()
	c.targetsEntry.SetPlaceHolder("WORKSTATION-01, *.example.com, 10.42.0.0/16")
	c.targetsHint = widget.NewLabel("")
	c.targetsHint.Wrapping = fyne.TextWrapWord
	c.targetsHint.Importance = widget.LowImportance
	c.targetsEntry.OnChanged = func(s string) {
		c.updateTargetsHint(s)
	}
	targetsBox := container.NewVBox(c.targetsEntry, c.targetsHint)

	c.tlsOnlyCheck = widget.NewCheck("TLS only (disable UDP/ESP)", nil)

	c.rdpHostEntry = widget.NewEntry()
	c.rdpHostEntry.SetPlaceHolder("RDP host (optional, defaults to first target)")

	c.rdpFileEntry = widget.NewEntry()
	c.rdpFileEntry.SetPlaceHolder("Optional .rdp file")
	c.rdpBrowseBtn = widget.NewButton("...", c.onBrowseRDP)
	c.rdpAutoDisc = widget.NewCheck("Disconnect VPN when RDP closes", nil)

	rdpFileRow := container.NewBorder(nil, nil, nil, c.rdpBrowseBtn, c.rdpFileEntry)
	c.rdpBox = container.NewVBox(c.rdpHostEntry, rdpFileRow, c.rdpAutoDisc)
	c.rdpBox.Hide()

	c.rdpCheck = widget.NewCheck("Launch RDP after connecting", func(checked bool) {
		if checked {
			c.rdpBox.Show()
		} else {
			c.rdpBox.Hide()
		}
	})

	form := widget.NewForm(
		widget.NewFormItem("Profile", c.nameEntry),
		widget.NewFormItem("VPN Server", c.urlEntry),
		widget.NewFormItem("Protocol", c.protoSelect),
		widget.NewFormItem("Targets", targetsBox),
		widget.NewFormItem("Transport", c.tlsOnlyCheck),
		widget.NewFormItem("Post-connect", c.rdpCheck),
	)

	c.connectBtn = widget.NewButton("Connect", c.onToggleConnect)
	c.connectBtn.Importance = widget.HighImportance

	c.statusLabel = widget.NewLabel("Disconnected")
	c.statusLabel.Wrapping = fyne.TextWrapWord

	c.logLabel = widget.NewLabel("")
	c.logLabel.Wrapping = fyne.TextWrapWord
	c.logLabel.Selectable = true
	c.logLabel.TextStyle = fyne.TextStyle{Monospace: true}
	c.logScroll = container.NewVScroll(c.logLabel)
	c.logScroll.SetMinSize(fyne.NewSize(0, 140))

	var copyBtn *widget.Button
	copyBtn = widget.NewButton("Copy Logs", func() {
		c.app.Clipboard().SetContent(strings.Join(c.logBuffer, "\n"))
		copyBtn.SetText("Copied")
		go func() {
			time.Sleep(1500 * time.Millisecond)
			fyne.Do(func() { copyBtn.SetText("Copy Logs") })
		}()
	})

	logsVisible := true
	var logsToggle *widget.Button
	logsToggle = widget.NewButton("Hide Logs", func() {
		logsVisible = !logsVisible
		if logsVisible {
			logsToggle.SetText("Hide Logs")
			c.logScroll.Show()
		} else {
			logsToggle.SetText("Show Logs")
			c.logScroll.Hide()
		}
	})
	logDirBtn := widget.NewButton("Log Folder", func() {
		if dir := c.logFile.Dir(); dir != "" {
			_ = exec.Command("explorer.exe", dir).Start()
		}
	})
	if c.logFile == nil {
		logDirBtn.Disable()
	}
	statusRow := container.NewBorder(nil, nil, nil, container.NewHBox(copyBtn, logDirBtn, logsToggle), c.statusLabel)

	topSection := container.NewVBox(
		profileBar,
		widget.NewSeparator(),
		form,
		c.rdpBox,
		widget.NewSeparator(),
		c.connectBtn,
		statusRow,
	)

	c.win.SetContent(container.NewPadded(container.NewBorder(topSection, nil, nil, nil, c.logScroll)))
	c.refreshProfileSelect()
}

func (c *controller) setupTray() {
	desk, ok := c.app.(desktop.App)
	if !ok {
		return
	}
	c.deskApp = desk

	c.trayConnect = fyne.NewMenuItem("Connect", func() {
		if c.tracker.currentState() == stateDisconnected {
			c.startConnection()
		}
	})
	c.trayDisconnect = fyne.NewMenuItem("Disconnect", func() {
		c.stopConnection(0)
	})
	c.trayDisconnect.Disabled = true

	c.trayMenu = fyne.NewMenu("SliceConnect",
		c.trayConnect,
		c.trayDisconnect,
		fyne.NewMenuItemSeparator(),
		fyne.NewMenuItem("Open", func() {
			c.win.Show()
			c.win.RequestFocus()
		}),
		fyne.NewMenuItem("Quit", func() {
			c.quitOnce.Do(func() {
				c.saveCurrentProfile()
				go func() {
					c.stopConnectionSync(0, 10*time.Second)
					fyne.Do(func() { c.app.Quit() })
				}()
			})
		}),
	)

	desk.SetSystemTrayIcon(resTrayOff)
	desk.SetSystemTrayMenu(c.trayMenu)
	desk.SetSystemTrayWindow(c.win)
}

func (c *controller) refreshProfileSelect() {
	c.loading = true
	labels := make([]string, len(c.profiles))
	seen := make(map[string]int, len(c.profiles))
	for i, p := range c.profiles {
		name := p.Name
		if name == "" {
			name = "Untitled"
		}
		seen[name]++
		if seen[name] > 1 {
			labels[i] = fmt.Sprintf("%s (%d)", name, seen[name])
		} else {
			labels[i] = name
		}
	}
	c.profileSelect.Options = labels
	if c.selected >= 0 && c.selected < len(labels) {
		c.profileSelect.SetSelectedIndex(c.selected)
	}
	setEnabled(c.delBtn, len(c.profiles) > 1)
	c.loading = false
}

func (c *controller) nextProfileName() string {
	used := make(map[string]struct{}, len(c.profiles))
	for _, p := range c.profiles {
		used[p.Name] = struct{}{}
	}
	for n := 1; ; n++ {
		name := fmt.Sprintf("Profile %d", n)
		if _, exists := used[name]; !exists {
			return name
		}
	}
}

func (c *controller) loadProfileToForm(idx int) {
	if idx < 0 || idx >= len(c.profiles) {
		return
	}
	c.loading = true
	c.selected = idx
	p := c.profiles[idx]

	c.nameEntry.SetText(p.Name)
	c.urlEntry.SetText(p.ServerURL)
	c.protoSelect.SetSelectedIndex(vpn.ProtocolIndex(p.Protocol))
	c.targetsEntry.SetText(config.FormatTargets(p.Targets))
	c.updateTargetsHint(c.targetsEntry.Text)
	c.rdpCheck.SetChecked(p.LaunchRDP)
	c.rdpHostEntry.SetText(p.RDPHost)
	c.rdpFileEntry.SetText(p.RDPFile)
	c.rdpAutoDisc.SetChecked(p.DisconnectRDP)
	c.tlsOnlyCheck.SetChecked(p.TLSOnly)

	c.refreshProfileSelect()
	c.loading = false
}

func (c *controller) readFormProfile() config.Profile {
	return config.Profile{
		Name:          strings.TrimSpace(c.nameEntry.Text),
		ServerURL:     vpn.NormalizeServerURL(c.urlEntry.Text),
		Protocol:      vpn.ProtocolAt(c.protoSelect.SelectedIndex()).ID,
		Targets:       config.ParseTargets(c.targetsEntry.Text),
		LaunchRDP:     c.rdpCheck.Checked,
		RDPHost:       strings.TrimSpace(c.rdpHostEntry.Text),
		RDPFile:       strings.TrimSpace(c.rdpFileEntry.Text),
		DisconnectRDP: c.rdpAutoDisc.Checked,
		TLSOnly:       c.tlsOnlyCheck.Checked,
	}
}

func (c *controller) persistProfiles() {
	if c.readOnlyConfig {
		if !c.readOnlyWarned {
			c.readOnlyWarned = true
			c.appendLog("Warning: profiles are read-only; changes will not be saved to disk.")
		}
		return
	}
	if err := config.Save(c.cfgPath, c.profiles); err != nil {
		c.appendLog("Warning: failed to save profiles: " + err.Error())
	}
}

func (c *controller) saveCurrentProfile() config.Profile {
	p := c.readFormProfile()
	c.profiles[c.selected] = p
	c.persistProfiles()
	c.refreshProfileSelect()
	return p
}

func (c *controller) onNewProfile() {
	c.profiles[c.selected] = c.readFormProfile()
	p := config.DefaultProfile()
	p.Name = c.nextProfileName()
	c.profiles = append(c.profiles, p)
	c.persistProfiles()
	c.loadProfileToForm(len(c.profiles) - 1)
}

func (c *controller) onDeleteProfile() {
	if len(c.profiles) <= 1 {
		return
	}
	name := c.profiles[c.selected].Name
	dialog.ShowConfirm("Delete Profile", fmt.Sprintf("Delete %q?", name), func(ok bool) {
		if !ok || len(c.profiles) <= 1 {
			return
		}
		c.profiles = append(c.profiles[:c.selected], c.profiles[c.selected+1:]...)
		if c.selected >= len(c.profiles) {
			c.selected = len(c.profiles) - 1
		}
		c.persistProfiles()
		c.loadProfileToForm(c.selected)
	}, c.win)
}

func (c *controller) onBrowseRDP() {
	setEnabled(c.profileSelect, false)
	setEnabled(c.newBtn, false)
	setEnabled(c.delBtn, false)
	setEnabled(c.rdpBrowseBtn, false)

	go func() {
		path, ok := pickRDPFileNative()
		fyne.Do(func() {
			editing := c.tracker.currentState() == stateDisconnected
			setEnabled(c.profileSelect, editing)
			setEnabled(c.newBtn, editing)
			setEnabled(c.delBtn, editing && len(c.profiles) > 1)
			setEnabled(c.rdpBrowseBtn, editing)
			if ok && c.selected >= 0 && c.selected < len(c.profiles) {
				c.profiles[c.selected].RDPFile = path
				c.rdpFileEntry.SetText(path)
			}
		})
	}()
}

func (c *controller) onToggleConnect() {
	switch c.tracker.currentState() {
	case stateDisconnected:
		c.startConnection()
	case stateDisconnecting:
		return
	default:
		c.stopConnection(0)
	}
}

func (c *controller) startConnection() {
	profile := c.saveCurrentProfile()
	if c.urlEntry.Text != profile.ServerURL {
		c.urlEntry.SetText(profile.ServerURL) // show the https:// added by NormalizeServerURL
	}
	if err := profile.Validate(); err != nil {
		c.setStatus("Error: " + err.Error())
		return
	}
	proto, err := vpn.LookupProtocol(profile.Protocol)
	if err != nil {
		c.setStatus("Error: " + err.Error())
		return
	}

	gen, ctx, ok := c.tracker.begin()
	if !ok {
		return
	}

	c.clearLogs()
	c.logFile.Write(time.Now(), fmt.Sprintf("----- Connect: profile %q, protocol %s, server %s -----", profile.Name, profile.Protocol, profile.ServerURL))
	c.setUIState(stateAuthenticating, "Signing in...")
	c.appendLog(fmt.Sprintf("Signing in to %s (cookie %s)...", profile.ServerURL, proto.CookieName))

	go c.runConnectFlow(ctx, gen, profile, proto)
}

func (c *controller) runConnectFlow(ctx context.Context, gen uint64, profile config.Profile, proto vpn.Protocol) {
	authRes, err := runAuthSubprocess(ctx, profile.ServerURL, proto.CookieName, proto.ReadyCookie)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			c.finishDisconnected(gen, "Disconnected")
		} else {
			c.finishDisconnected(gen, "Auth error: "+err.Error())
		}
		return
	}

	if ctx.Err() != nil || !c.tracker.setState(gen, stateConnecting) {
		c.finishDisconnected(gen, "Disconnected")
		return
	}

	tunnelURL := authRes.ServerURL
	if tunnelURL == "" {
		tunnelURL = profile.ServerURL
	}
	if tunnelURL != profile.ServerURL {
		c.appendLog("Gateway redirected to " + tunnelURL)
	}

	c.setUIState(stateConnecting, "Connecting tunnel...")
	c.appendLog("Session cookie captured. Connecting tunnel...")

	targets := append([]string(nil), profile.Targets...)
	if profile.LaunchRDP && profile.RDPHost != "" {
		found := false
		for _, t := range targets {
			if strings.EqualFold(t, profile.RDPHost) {
				found = true
				break
			}
		}
		if !found {
			targets = append(targets, profile.RDPHost)
		}
	}

	var (
		errMu   sync.Mutex
		lastErr string
	)
	sess, err := vpn.StartTunnel(ctx, vpn.StartRequest{
		ServerURL: tunnelURL,
		Protocol:  profile.Protocol,
		Cookie:    authRes.Cookie,
		Targets:   targets,
		TLSOnly:   profile.TLSOnly,
	}, func(ev vpn.TunnelEvent) {
		switch ev.Type {
		case vpn.EventLog:
			if c.tracker.isCurrent(gen) {
				c.appendLog(ev.Message)
			}
		case vpn.EventConnected:
			if !c.tracker.setState(gen, stateConnected) {
				return
			}
			status := "Connected"
			if ev.VPNIP != "" {
				status = "Connected: " + ev.VPNIP
			}
			c.setUIState(stateConnected, status)
			c.appendLog(status)

			if profile.LaunchRDP {
				c.launchPostRDP(gen, profile, ev.Resolved)
			}
		case vpn.EventError:
			errMu.Lock()
			lastErr = ev.Message
			errMu.Unlock()
			if c.tracker.isCurrent(gen) {
				c.appendLog("Error: " + ev.Message)
				c.setStatus("Error: " + ev.Message)
			}
		case vpn.EventDisconnected:
			errMu.Lock()
			msg := lastErr
			errMu.Unlock()
			c.finishDisconnectedEvent(gen, msg)
		}
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			c.finishDisconnected(gen, "Disconnected")
		} else {
			c.finishDisconnected(gen, "Tunnel error: "+err.Error())
		}
		return
	}

	if ctx.Err() != nil || !c.tracker.attachSession(gen, sess) {
		if !sess.Stop() {
			c.appendLog("Warning: tunnel shutdown timed out after 5s")
		}
		c.finishDisconnected(gen, "Disconnected")
	}
}

func (c *controller) launchPostRDP(gen uint64, profile config.Profile, resolved map[string]string) {
	targetIP, err := pickRDPTarget(profile.RDPHost, profile.Targets, resolved)
	if err != nil {
		c.appendLog("RDP skipped: " + err.Error())
		return
	}
	if targetIP == "" && profile.RDPFile == "" {
		c.appendLog("RDP skipped: no resolved target IP or .rdp file configured.")
		return
	}

	displayTarget := targetIP
	if displayTarget == "" {
		displayTarget = profile.RDPFile
	}
	c.appendLog(fmt.Sprintf("Launching mstsc.exe (%s)...", displayTarget))
	cmd, err := rdp.Launch(targetIP, profile.RDPFile)
	if err != nil {
		c.appendLog("RDP error: " + err.Error())
		return
	}

	if profile.DisconnectRDP {
		go func() {
			_ = cmd.Wait()
			if c.tracker.isCurrent(gen) {
				c.appendLog("RDP session closed, disconnecting VPN...")
				c.stopConnection(gen)
			}
		}()
	} else {
		_ = cmd.Process.Release()
	}
}

func (c *controller) stopConnection(onlyGen uint64) {
	go c.stopConnectionSync(onlyGen, 0)
}

func (c *controller) stopConnectionSync(onlyGen uint64, timeout time.Duration) {
	gen, cancel, sess, done, initiated := c.tracker.requestStop(onlyGen)
	if !initiated {
		waitDone(done, timeout)
		return
	}
	c.setUIState(stateDisconnecting, "Disconnecting...")
	if cancel != nil {
		cancel()
	}
	if sess != nil {
		if !sess.Stop() {
			c.appendLog("Warning: tunnel shutdown timed out after 5s")
		}
		c.finishDisconnected(gen, "Disconnected")
		return
	}
	waitDone(done, timeout)
}

func waitDone(done <-chan struct{}, timeout time.Duration) {
	if done == nil {
		return
	}
	if timeout <= 0 {
		<-done
		return
	}
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

func (c *controller) finishDisconnected(gen uint64, status string) {
	ok, _, _ := c.tracker.finish(gen)
	if !ok {
		return
	}
	c.setUIState(stateDisconnected, status)
}

func (c *controller) finishDisconnectedEvent(gen uint64, lastErr string) {
	ok, wasStopping, wasConnected := c.tracker.finish(gen)
	if !ok {
		return
	}
	if !wasStopping && lastErr != "" {
		c.setUIState(stateDisconnected, "Error: "+lastErr)
		if wasConnected {
			c.app.SendNotification(fyne.NewNotification("SliceConnect", "VPN disconnected: "+lastErr))
		}
		return
	}
	c.setUIState(stateDisconnected, "Disconnected")
}

func (c *controller) setUIState(st connState, status string) {
	fyne.Do(func() {
		// Drop stale UI updates if the tracker already moved on (e.g. Disconnected queued
		// ahead of Disconnecting).
		if c.tracker.currentState() != st {
			return
		}
		c.statusLabel.SetText(status)
		c.setFormEditable(st == stateDisconnected)

		switch st {
		case stateDisconnected:
			c.connectBtn.SetText("Connect")
			c.connectBtn.Importance = widget.HighImportance
		case stateAuthenticating, stateConnecting:
			c.connectBtn.SetText("Cancel")
			c.connectBtn.Importance = widget.WarningImportance
		case stateConnected:
			c.connectBtn.SetText("Disconnect")
			c.connectBtn.Importance = widget.DangerImportance
		case stateDisconnecting:
			c.connectBtn.SetText("Disconnecting...")
			c.connectBtn.Importance = widget.WarningImportance
		}
		setEnabled(c.connectBtn, st != stateDisconnecting)
		c.connectBtn.Refresh()

		if c.deskApp != nil {
			switch st {
			case stateConnected:
				c.deskApp.SetSystemTrayIcon(resTrayOn)
			case stateAuthenticating, stateConnecting, stateDisconnecting:
				c.deskApp.SetSystemTrayIcon(resTrayWait)
			default:
				c.deskApp.SetSystemTrayIcon(resTrayOff)
			}
			c.trayConnect.Disabled = st != stateDisconnected
			c.trayDisconnect.Disabled = st == stateDisconnected || st == stateDisconnecting
			c.trayMenu.Refresh()
		}
	})
}

func (c *controller) setStatus(status string) {
	fyne.Do(func() { c.statusLabel.SetText(status) })
}

func (c *controller) clearLogs() {
	fyne.Do(func() {
		c.logBuffer = c.logBuffer[:0]
		c.logLabel.SetText("")
	})
}

func (c *controller) appendLog(line string) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return
	}
	now := time.Now()
	c.logFile.Write(now, line)
	uiLine := now.Format(uiTimeLayout) + "  " + line
	fyne.Do(func() {
		c.logBuffer = append(c.logBuffer, uiLine)
		if len(c.logBuffer) > maxLogLines {
			c.logBuffer = c.logBuffer[len(c.logBuffer)-maxLogLines:]
		}
		c.logLabel.SetText(strings.Join(c.logBuffer, "\n"))
		c.logScroll.ScrollToBottom()
	})
}

func runAuthSubprocess(ctx context.Context, serverURL, cookieName, readyCookie string) (auth.Result, error) {
	selfExe, err := os.Executable()
	if err != nil {
		return auth.Result{}, err
	}

	tmpProfile, err := os.MkdirTemp("", webviewTempPrefix+"*")
	if err != nil {
		return auth.Result{}, fmt.Errorf("create temporary WebView2 profile: %w", err)
	}
	defer removeDirWithRetry(tmpProfile)

	args := []string{"--auth", serverURL, "--cookie", cookieName, "--data-dir", tmpProfile}
	if readyCookie != "" {
		args = append(args, "--ready-cookie", readyCookie)
	}
	cmd := exec.CommandContext(ctx, selfExe, args...)
	cmd.WaitDelay = 3 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return auth.Result{}, ctx.Err()
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == auth.ExitCancelled {
			return auth.Result{}, context.Canceled
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return auth.Result{}, errors.New(msg)
		}
		return auth.Result{}, err
	}

	var res auth.Result
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &res); err != nil {
		return auth.Result{}, fmt.Errorf("parse auth response: %w", err)
	}
	if strings.TrimSpace(res.Cookie) == "" {
		return auth.Result{}, fmt.Errorf("no %q cookie received", cookieName)
	}
	return res, nil
}

func removeDirWithRetry(dir string) {
	for i := 0; i < 15; i++ {
		if err := os.RemoveAll(dir); err == nil {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func purgeStaleWebviewDirs() {
	entries, err := os.ReadDir(os.TempDir())
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-1 * time.Hour)
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), webviewTempPrefix) {
			continue
		}
		if info, err := e.Info(); err == nil && info.ModTime().Before(cutoff) {
			_ = os.RemoveAll(filepath.Join(os.TempDir(), e.Name()))
		}
	}
}

// pickRDPTarget returns the IPv4 address to pass to mstsc /v:. When rdpHost is set,
// it must resolve (or be an IPv4 address) and never silently falls back to another target.
// When rdpHost is empty, only the first configured target is checked.
func pickRDPTarget(rdpHost string, targets []string, resolved map[string]string) (string, error) {
	rdpHost = strings.TrimSpace(rdpHost)
	if rdpHost != "" {
		if addr, err := netip.ParseAddr(rdpHost); err == nil && addr.Is4() {
			return addr.String(), nil
		}
		if ip, ok := lookupResolved(resolved, rdpHost); ok {
			return ip, nil
		}
		return "", fmt.Errorf("RDP host %q did not resolve", rdpHost)
	}
	if len(targets) == 0 {
		return "", nil
	}
	if ip, ok := lookupResolved(resolved, targets[0]); ok {
		return ip, nil
	}
	return "", nil
}

func lookupResolved(resolved map[string]string, target string) (string, bool) {
	if ip, ok := resolved[target]; ok && ip != "" {
		return ip, true
	}
	for k, ip := range resolved {
		if strings.EqualFold(k, target) && ip != "" {
			return ip, true
		}
	}
	return "", false
}

func (c *controller) setFormEditable(editing bool) {
	controls := []fyne.Disableable{
		c.profileSelect,
		c.newBtn,
		c.nameEntry,
		c.urlEntry,
		c.protoSelect,
		c.targetsEntry,
		c.rdpCheck,
		c.rdpHostEntry,
		c.rdpFileEntry,
		c.rdpBrowseBtn,
		c.rdpAutoDisc,
		c.tlsOnlyCheck,
	}
	for _, w := range controls {
		setEnabled(w, editing)
	}
	setEnabled(c.delBtn, editing && len(c.profiles) > 1)
}

func (c *controller) updateTargetsHint(raw string) {
	text, isErr := summarizeTargets(raw)
	if isErr {
		c.targetsHint.Importance = widget.DangerImportance
	} else {
		c.targetsHint.Importance = widget.LowImportance
	}
	c.targetsHint.SetText(text)
}

func summarizeTargets(raw string) (string, bool) {
	targets := config.ParseTargets(raw)
	if len(targets) == 0 {
		return "Hosts, *.domains (split-DNS), IPs, or CIDRs", false
	}

	var hosts, domains, ips, subnets int
	for _, t := range targets {
		if err := vpn.ValidateTarget(t); err != nil {
			return err.Error(), true
		}
		switch {
		case strings.HasPrefix(t, "*.") || strings.HasPrefix(t, "."):
			domains++
		case strings.Contains(t, "/"):
			subnets++
		default:
			if _, err := netip.ParseAddr(t); err == nil {
				ips++
			} else {
				hosts++
			}
		}
	}

	var parts []string
	if hosts > 0 {
		parts = append(parts, pluralCount(hosts, "host", "hosts"))
	}
	if domains > 0 {
		parts = append(parts, pluralCount(domains, "domain", "domains")+" (split-DNS)")
	}
	if ips > 0 {
		parts = append(parts, pluralCount(ips, "IP", "IPs"))
	}
	if subnets > 0 {
		parts = append(parts, pluralCount(subnets, "subnet", "subnets"))
	}
	return strings.Join(parts, " | "), false
}

func pluralCount(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func setEnabled(w fyne.Disableable, enabled bool) {
	if enabled {
		w.Enable()
	} else {
		w.Disable()
	}
}
