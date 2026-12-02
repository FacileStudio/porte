package loopback

import (
	"os"
	"os/exec"
	"runtime"
)

// BrowserAvailable reports whether opening a URL here can reach a person, and
// so whether the listener flow can finish without anyone typing a code.
//
// Two things have to hold. There has to be a window to open: an SSH session
// has none, on any OS, and a Linux box without DISPLAY or WAYLAND_DISPLAY has
// none either; xdg-open there starts a text browser that takes the terminal
// over. And the opener has to exist: a container inherits DISPLAY from its
// host without inheriting xdg-open. When this is false a CLI uses the device
// login, which needs no browser on this machine.
func BrowserAvailable() bool {
	if _, err := exec.LookPath(opener()); err != nil {
		return false
	}
	if os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" {
		return false
	}
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return true
	}
	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

// OpenBrowser hands the URL to the operating system's default browser. It is
// best effort by design: false means no browser could be launched, which is an
// ssh session or a container rather than a failure, and the caller prints the
// URL for the user to open by hand.
func OpenBrowser(rawURL string) bool {
	if runtime.GOOS == "windows" {
		return exec.Command("cmd", "/C", "start", "", rawURL).Start() == nil
	}
	return exec.Command(opener(), rawURL).Start() == nil
}

// opener is the command that puts a URL in front of a person on this OS.
func opener() string {
	switch runtime.GOOS {
	case "darwin":
		return "open"
	case "windows":
		return "cmd"
	}
	return "xdg-open"
}
