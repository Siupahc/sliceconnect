//go:build windows

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/Siupahc/sliceconnect/internal/auth"
	"github.com/Siupahc/sliceconnect/internal/ui"
)

const (
	mbIconError = 0x10
	mbIconInfo  = 0x40
)

var (
	version = "dev"

	user32         = windows.NewLazySystemDLL("user32.dll")
	procMessageBox = user32.NewProc("MessageBoxW")
)

func main() {
	os.Exit(run())
}

func run() int {
	authURL := flag.String("auth", "", "Open WebView2 auth window for the given VPN URL")
	cookieName := flag.String("cookie", "DSID", "Cookie name to capture during --auth")
	readyCookie := flag.String("ready-cookie", "", "Companion cookie required before accepting --cookie")
	dataDir := flag.String("data-dir", "", "Temporary WebView2 profile directory for --auth")
	elevated := flag.Bool("elevated", false, "Internal guard set after UAC relaunch")
	flag.Parse()

	if *authURL != "" {
		res, err := auth.Authenticate(*authURL, *cookieName, *readyCookie, *dataDir)
		if err != nil {
			if errors.Is(err, auth.ErrCancelled) {
				return auth.ExitCancelled
			}
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}

	// Wintun adapter creation and IP routing require Administrator privileges.
	if !windows.GetCurrentProcessToken().IsElevated() {
		if *elevated {
			showMessageBox("Administrator privileges are required to run SliceConnect.", mbIconError)
			return 1
		}
		if err := relaunchElevated(); err != nil {
			if !errors.Is(err, windows.ERROR_CANCELLED) {
				showMessageBox("Administrator privileges are required to run SliceConnect:\n"+err.Error(), mbIconError)
			}
			return 1
		}
		return 0
	}

	lock, alreadyRunning, err := acquireSingleInstance()
	if err == nil {
		defer func() { _ = windows.CloseHandle(lock) }()
		if alreadyRunning {
			showMessageBox("SliceConnect is already running (check the system tray).", mbIconInfo)
			return 0
		}
	}

	if err := ui.Run(version); err != nil {
		showMessageBox(err.Error(), mbIconError)
		return 1
	}
	return 0
}

func acquireSingleInstance() (windows.Handle, bool, error) {
	name, err := windows.UTF16PtrFromString(`Global\SliceConnect-SingleInstance`)
	if err != nil {
		return 0, false, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return h, true, nil
	}
	if err != nil {
		return 0, false, err
	}
	return h, false, nil
}

func relaunchElevated() error {
	selfExe, err := os.Executable()
	if err != nil {
		return err
	}
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(selfExe)
	if err != nil {
		return err
	}
	args, err := windows.UTF16PtrFromString("--elevated")
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, args, nil, windows.SW_SHOWNORMAL)
}

func showMessageBox(msg string, flags uintptr) {
	t, err1 := windows.UTF16PtrFromString("SliceConnect")
	m, err2 := windows.UTF16PtrFromString(msg)
	if err1 != nil || err2 != nil {
		return
	}
	procMessageBox.Call(0, uintptr(unsafe.Pointer(m)), uintptr(unsafe.Pointer(t)), flags)
}
