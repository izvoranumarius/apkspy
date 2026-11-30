#pragma once
#include <string>

// The operating system's light / dark preference.
//   Windows: the AppsUseLightTheme registry value.
//   macOS:   the global AppleInterfaceStyle preference ("Dark" when dark).
//   Linux:   the XDG desktop portal's org.freedesktop.appearance color-scheme (GNOME, KDE and other desktops that
//            run xdg-desktop-portal), then GNOME's gsettings, KDE's kdeglobals colour scheme and the GTK_THEME
//            variable. These are read on a background thread (they mean starting a process), so the first calls
//            return -1 until the answer is in.
namespace systemtheme {

// 1 = the system uses a dark app theme, 0 = light, -1 = unknown (this
// platform exposes no setting, or it could not be read).
int prefersDark();

// The preset id to use for the system preference ("dark-modern" or "light"),
// or an empty string when the preference is unknown.
const char* presetFor(int prefersDark);

// The readers' parsing, kept apart from the system calls so every platform's rules can be tested anywhere.
// Each returns 1 dark, 0 light, -1 when the text says nothing either way.
namespace parse {
// `dbus-send --print-reply ... org.freedesktop.portal.Settings.Read string:org.freedesktop.appearance string:color-scheme`
// output: "variant variant uint32 1" (1 prefer dark, 2 prefer light, 0 no preference).
int portalReply(const std::string& text);
// `gsettings get org.gnome.desktop.interface color-scheme`: 'prefer-dark', 'prefer-light' or 'default'.
int gnomeColorScheme(const std::string& text);
// A GTK theme name ("Adwaita-dark", "Yaru:dark", GTK_THEME=Adwaita:dark): dark when it says so.
int gtkThemeName(const std::string& name);
// ~/.config/kdeglobals: [General] ColorScheme=BreezeDark, or else the window background colour's brightness.
int kdeGlobals(const std::string& text);
// macOS AppleInterfaceStyle: "Dark" when dark; the key is absent in light mode.
int appleInterfaceStyle(const char* value);
}  // namespace parse

}  // namespace systemtheme
