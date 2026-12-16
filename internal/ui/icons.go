package ui

import (
	_ "embed"

	"fyne.io/fyne/v2"
)

var (
	//go:embed assets/icon.png
	iconAppBytes []byte

	//go:embed assets/tray_off.png
	iconTrayOffBytes []byte

	//go:embed assets/tray_wait.png
	iconTrayWaitBytes []byte

	//go:embed assets/tray_on.png
	iconTrayOnBytes []byte
)

var (
	resIconApp  = fyne.NewStaticResource("icon.png", iconAppBytes)
	resTrayOff  = fyne.NewStaticResource("tray_off.png", iconTrayOffBytes)
	resTrayWait = fyne.NewStaticResource("tray_wait.png", iconTrayWaitBytes)
	resTrayOn   = fyne.NewStaticResource("tray_on.png", iconTrayOnBytes)
)
