#pragma once
#include <string>
#include "app/Shortcuts.hpp"
#include "imgui.h"

// ImGui side of the shortcut model: key names -> ImGuiKey, "was this chord
// pressed this frame", and key capture for the rebinding UI.
namespace shortcuts {

// ImGuiKey_None for a name this model does not know.
ImGuiKey toImGuiKey(const std::string& name);

// True on the frame the chord's key goes down with exactly its modifiers held
// (with `repeat`, also on auto-repeat). The keypad twin of a key (+ for "=",
// - , Enter, the digits) counts too. `anyShift` ignores Shift when the chord has
// none (Ctrl++ is Ctrl+Shift+= on many layouts). An invalid chord (a disabled
// action) never fires.
bool pressed(const Chord& c, bool repeat = false, bool anyShift = false);
// The same for an action of the active map (shortcuts::active()).
bool pressed(const char* actionId, bool repeat = false, bool anyShift = false);
// The active map's label for an action ("" when disabled), for menus and tooltips.
std::string label(const char* actionId);

// While the user is rebinding: the chord pressed this frame (any known key
// except Escape, with the modifiers held), if one was.
bool captureChord(Chord& out);

}  // namespace shortcuts
