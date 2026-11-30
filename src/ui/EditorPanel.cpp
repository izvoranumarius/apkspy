#include "ui/EditorPanel.hpp"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include "app/ShortcutKeys.hpp"
#include "app/Icons.hpp"
#include "app/Theme.hpp"
#include <fstream>
#include "core/Paths.hpp"
#include "core/Settings.hpp"
#include "imgui_internal.h"
namespace ImStb {
#include "imstb_textedit.h"
#include "ui/UiUtil.hpp"
}

namespace {
// Lets the multiline editor grow its std::string buffer as the user types.
int resizeCallback(ImGuiInputTextCallbackData* data) {
    if (data->EventFlag == ImGuiInputTextFlags_CallbackResize) {
        auto* s = static_cast<std::string*>(data->UserData);
        s->resize(data->BufTextLen);
        data->Buf = &(*s)[0];
    }
    return 0;
}

// Colours of the find-match overlays (drawn under the code text).
ImU32 kMatchColor() { return theme::u32(Col::FindMatch); }
ImU32 kCurrentMatchColor() { return theme::u32(Col::FindMatchCurrent); }
ImU32 kSymbolUnderline() { return theme::u32(Col::SymbolLink); }
// Error colour shared by the "No results" label.
ImVec4 kErrorColor() { return theme::vec(Col::Error); }

// Toggle button that stays lit while `on` (find bar's Aa / W switches).
bool toggleButton(const char* label, bool on) {
    if (on) ImGui::PushStyleColor(ImGuiCol_Button, ImGui::GetColorU32(ImGuiCol_ButtonActive));
    bool clicked = ui::smallButton(label);
    if (on) ImGui::PopStyleColor();
    return clicked;
}

// Byte offset the mouse sits on inside a rendered span (monospace column
// math via CalcTextSize, the same formula the find overlays use). Returns
// false when the mouse is outside the span's text range.
bool byteOffsetAtX(std::string_view line, const Span& span, float relX, int& offOut) {
    if (span.end <= span.begin) return false;
    int off = static_cast<int>(span.end) - 1;  // clicked at/behind the last glyph
    for (int c = static_cast<int>(span.begin) + 1; c <= static_cast<int>(span.end); ++c) {
        if (ImGui::CalcTextSize(line.data() + span.begin, line.data() + c).x > relX) {
            off = c - 1;
            break;
        }
    }
    if (off < static_cast<int>(span.begin) || off >= static_cast<int>(span.end)) return false;
    offOut = off;
    return true;
}

// [a,b) bounds of the identifier under `off` (expands along the line, not
// just the span, so '$'-stitched nested names stay whole).
bool identifierAround(std::string_view line, int off, int& aOut, int& bOut) {
    if (off < 0 || off >= static_cast<int>(line.size())) return false;
    if (!tex::isIdentChar(line[static_cast<size_t>(off)])) return false;
    int a = off;
    while (a > 0 && tex::isIdentChar(line[static_cast<size_t>(a) - 1])) --a;
    int b = off + 1;
    while (b < static_cast<int>(line.size()) && tex::isIdentChar(line[static_cast<size_t>(b)])) ++b;
    aOut = a;
    bOut = b;
    return true;
}
}  // namespace

bool EditorPanel::lineNumbers() const { return settings_.getBool(Settings::kLineNumbers, true); }

void EditorPanel::drawContents() {
    auto& docs = workspace_.documents();
    if (docs.empty()) {
        if (welcome_) welcome_();
        else ui::emptyState("No file open", "Open a file from the Explorer, or a class from Analysis.");
        return;
    }
    Document* focus = workspace_.takeFocusRequest();
    ImGuiTabBarFlags barFlags = ImGuiTabBarFlags_Reorderable | ImGuiTabBarFlags_AutoSelectNewTabs |
                                ImGuiTabBarFlags_FittingPolicyScroll;
    Document* promoted = nullptr;
    const ImVec4 docBg = Theme::editorBackground();
    ImGui::PushStyleColor(ImGuiCol_Tab, docBg);
    ImGui::PushStyleColor(ImGuiCol_TabDimmed, docBg);
    ImGui::PushStyleColor(ImGuiCol_TabHovered, theme::vec(Col::RowHover));
    ImGui::PushStyleColor(ImGuiCol_TabSelected, theme::vec(Col::RowHover));
    ImGui::PushStyleColor(ImGuiCol_TabDimmedSelected, theme::vec(Col::RowHover));
    // Tab colours are read as each tab is drawn: they stay pushed until the bar ends.
    if (ImGui::BeginTabBar("##documents", barFlags)) {
        for (auto& doc : docs) {
            ImGuiTabItemFlags flags = doc.get() == focus ? ImGuiTabItemFlags_SetSelected : 0;
            bool open = true;
            ImGui::PushID(doc.get());
            // The tab id comes from the "###doc" suffix, so the label can
            // grow a " *" or " (preview)" marker (or lose it) without the
            // tab jumping to the end of the bar.
            char label[640];
            const char* marker = doc->isPreview() ? " (preview)" : (doc->isDirty() ? " *" : "");
            std::snprintf(label, sizeof label, "%s%s###doc%p", doc->title().c_str(), marker, static_cast<const void*>(doc.get()));
            const bool tabOpen = ImGui::BeginTabItem(label, &open, flags);
            const bool tabHovered = ImGui::IsItemHovered();  // read now: the document body adds items of its own
            if (tabOpen) {
                if (tabHovered && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && doc->isPreview())
                    promoted = doc.get();  // preview tab double-clicked -> keep it
                drawDocument(*doc);
                ImGui::EndTabItem();
            }
            if (tabHovered && ImGui::IsMouseClicked(ImGuiMouseButton_Right)) ImGui::OpenPopup("##tab_ctx");
            if (ImGui::BeginPopup("##tab_ctx")) {
                if (doc->node() && !doc->node()->path().empty() && ImGui::MenuItem("Export...")) openExport(*doc);
                ImGui::Separator();
                if (doc->isPreview() && ImGui::MenuItem("Keep Open")) promoted = doc.get();
                if (doc->node() && ImGui::MenuItem("Reveal in Explorer"))
                    workspace_.requestReveal(doc->rootGroup(), doc->rootKind(), doc->node());
                if (doc->node() && ImGui::MenuItem("Copy Path")) ImGui::SetClipboardText(doc->node()->path().c_str());
                if (ImGui::MenuItem("Copy Name")) ImGui::SetClipboardText(doc->title().c_str());
                ImGui::Separator();
                if (ImGui::MenuItem("Close")) closingDoc_ = doc.get();
                if (ImGui::MenuItem("Close All")) {
                    batchClose_.clear();
                    for (auto& d : workspace_.documents()) batchClose_.push_back(d.get());
                }
                if (ImGui::MenuItem("Close to the Right")) {
                    batchClose_.clear();
                    bool after = false;
                    for (auto& d : workspace_.documents()) {
                        if (after) batchClose_.push_back(d.get());
                        if (d.get() == doc.get()) after = true;
                    }
                }
                if (ImGui::MenuItem("Close Others")) {
                    batchClose_.clear();
                    for (auto& d : workspace_.documents())
                        if (d.get() != doc.get()) batchClose_.push_back(d.get());
                }
                ImGui::EndPopup();
            }
            ImGui::PopID();
            if (!open) requestClose(doc.get());
        }
        ImGui::EndTabBar();
    }
    ImGui::PopStyleColor(5);
    if (promoted) workspace_.promoteDocument(promoted);

    // Menu-triggered find / go-to-line (View > Find..., Ctrl+G from the menu
    // bar). Consumed here so the popup opens in this window's ID scope.
    if (findRequest_ || goToRequest_) {
        Document* active = workspace_.activeDocument();
        if (active && active->mode() == Document::Mode::Code) {
            if (findRequest_) {
                findRequest_ = false;
                openFind(*active, *findState(*active));
            }
            if (goToRequest_) {
                goToRequest_ = false;
                openGoTo(*active);
            }
        } else {
            findRequest_ = goToRequest_ = false;  // no code document active: ignore
        }
    }
    if (gotoOpenRequest_) {
        ImGui::OpenPopup("Go to line");
        gotoOpenRequest_ = false;
    }
    drawGoToModal();
    comment_.draw(workspace_.annotations());
    drawExportBrowser();

    processCloses();
    drawConfirmModal();
    sweepFindStates();
}

void EditorPanel::requestClose(Document* doc) {
    if (!doc) return;
    if (doc->isDirty()) {
        closingDoc_ = doc;
        ImGui::OpenPopup("Close with unsaved changes?");
    } else {
        closeNow_.push_back(doc);
    }
}

void EditorPanel::processCloses() {
    if (closeNow_.empty()) return;
    for (Document* doc : closeNow_) workspace_.closeDocument(doc);
    closeNow_.clear();
    // Drop batch entries that no longer exist (they were just closed).
    batchClose_.erase(std::remove_if(batchClose_.begin(), batchClose_.end(),
                                     [this](Document* d) {
                                         return std::find_if(workspace_.documents().begin(),
                                                             workspace_.documents().end(),
                                                             [d](const std::unique_ptr<Document>& p) {
                                                                 return p.get() == d;
                                                             }) == workspace_.documents().end();
                                     }),
                      batchClose_.end());
}

void EditorPanel::drawConfirmModal() {
    if (closingDoc_ == nullptr && batchClose_.empty()) return;
    if (!ImGui::IsPopupOpen("Close with unsaved changes?")) ImGui::OpenPopup("Close with unsaved changes?");

    ImGui::SetNextWindowSize(ImVec2(ui::em(30.f), 0), ImGuiCond_Appearing);
    if (!ImGui::BeginPopupModal("Close with unsaved changes?", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;

    if (closingDoc_) {
        ImGui::Text("\"%s\" has unsaved changes.", closingDoc_->title().c_str());
        ImGui::Spacing();
        if (ui::dialogButton("Save")) {
            if (closingDoc_->save()) {
                closeNow_.push_back(closingDoc_);
                closingDoc_ = nullptr;
            } else {
                workspace_.log("Could not save the file");
            }
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ui::dialogButton("Don't Save")) {
            closingDoc_->cancelEdit();
            closeNow_.push_back(closingDoc_);
            closingDoc_ = nullptr;
            ImGui::CloseCurrentPopup();
        }
    } else {
        int dirty = 0;
        for (Document* d : batchClose_) dirty += d->isDirty() ? 1 : 0;
        ImGui::Text("%d tab(s) with unsaved changes are about to close.", dirty);
        ImGui::Spacing();
        if (ui::dialogButton("Save All")) {
            for (Document* d : batchClose_)
                if (d->isDirty() && !d->save()) workspace_.log("Could not save " + d->title());
            closeNow_.insert(closeNow_.end(), batchClose_.begin(), batchClose_.end());
            batchClose_.clear();
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ui::dialogButton("Don't Save")) {
            for (Document* d : batchClose_) d->cancelEdit();
            closeNow_.insert(closeNow_.end(), batchClose_.begin(), batchClose_.end());
            batchClose_.clear();
            ImGui::CloseCurrentPopup();
        }
    }
    ImGui::SameLine();
    if (ui::dialogButton("Cancel")) {
        closingDoc_ = nullptr;
        batchClose_.clear();
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndPopup();
}

void EditorPanel::drawDocument(Document& doc) {
    workspace_.setActiveDocument(&doc);
    processShortcuts(doc);
    if (doc.mode() == Document::Mode::Audio) {
        auto& view = audio_[&doc];
        if (!view) view = std::make_unique<AudioView>();
        view->draw(doc.bytes());
        return;
    }
    if (doc.mode() == Document::Mode::Video) {
        auto& view = videos_[&doc];
        if (!view) view = std::make_unique<VideoView>();
        view->draw(doc.bytes());
        return;
    }
    if (doc.mode() == Document::Mode::Font) {
        auto& view = fonts_[&doc];
        if (!view) view = std::make_unique<FontView>();
        view->draw(doc.bytes());
        return;
    }
    if (doc.mode() == Document::Mode::Image) {
        viewer_.drawToolbar(doc);
        ImGui::Separator();
        if (doc.imageView().showHex) drawScrollable(doc);
        else viewer_.drawCanvas(doc);
        return;
    }
    drawToolbar(doc);
    ImGui::Separator();
    FindState* f = findState(doc);
    if (f->open) {
        drawFindBar(doc, *f);
        ImGui::Separator();
    }
    if (!doc.note().empty()) ImGui::TextColored(theme::vec(Col::Warning), "%s", doc.note().c_str());
    // Read-only viewer by default; only an explicit Edit toggle switches to
    // the editor (files from the APK archive can never be edited).
    if (doc.wantsEdit() && doc.canEdit()) {
        if (!doc.isEditing()) workspace_.noteEditBegin(doc);
        doc.beginEdit();
        drawEditable(doc);
        return;
    }
    drawScrollable(doc);
}

void EditorPanel::drawToolbar(Document& doc) {
    // Back/Forward buttons (Alt+Left / Alt+Right have the same effect).
    {
        ImGui::BeginDisabled(!workspace_.canNavBack());
        if (ui::smallButton("<##navback")) workspace_.navBack();
        ImGui::EndDisabled();
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Navigate Back (Alt+Left)");
        ImGui::SameLine(0, 2.f);
        ImGui::BeginDisabled(!workspace_.canNavForward());
        if (ui::smallButton(">##navfwd")) workspace_.navForward();
        ImGui::EndDisabled();
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("Navigate Forward (Alt+Right)");
        ImGui::SameLine(0, 8.f);
    }
    // Breadcrumbs: the folders down to the file; click one to show it in the Explorer.
    Root* root = doc.node() ? workspace_.rootByGroup(doc.rootGroup(), doc.rootKind()) : nullptr;
    std::vector<const TreeNode*> chain;
    if (root && root->tree) chain = Workspace::chainTo(*root->tree, doc.node());
    if (chain.size() > 1) {
        ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(2.f, ImGui::GetStyle().ItemSpacing.y));
        // jadx output: start at the package, not at the temp folder.
        size_t first = 0;
        for (size_t i = 0; i < chain.size(); ++i)
            if (chain[i]->name() == "sources" && doc.rootKind() == RootKind::Decompiled) first = i + 1;
        for (size_t i = first; i < chain.size(); ++i) {
            const TreeNode* n = chain[i];
            const std::string name = i == 0 ? root->title : n->name();
            ImGui::PushID(static_cast<int>(i));
            const bool last = i + 1 == chain.size();
            ImGui::PushStyleColor(ImGuiCol_Text, ImGui::GetStyleColorVec4(last ? ImGuiCol_Text : ImGuiCol_TextDisabled));
            ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0, 0, 0, 0));
            if (ui::smallButton(name.c_str())) workspace_.requestReveal(doc.rootGroup(), doc.rootKind(), n);
            ImGui::PopStyleColor(2);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("Show in Explorer");
            ImGui::PopID();
            if (!last) {
                ImGui::SameLine();
                ImGui::TextDisabled("%s", Theme::hasIcons() ? icons::CHEVRON_RIGHT : ">");
                ImGui::SameLine();
            }
        }
        ImGui::PopStyleVar();
    } else {
        ImGui::TextDisabled("%s", doc.node() ? doc.node()->path().c_str() : "");
    }
    const ImGuiStyle& style = ImGui::GetStyle();
    const bool canEdit = doc.canEdit();
    const char* editLabel = doc.isEditing() ? "View" : "Edit";
    const float editW = canEdit ? ImGui::CalcTextSize(editLabel).x + style.FramePadding.x * 2.f : 0.f;
    float x = ImGui::GetWindowWidth() - style.WindowPadding.x;
    if (canEdit) {
        x -= editW;
        ImGui::SameLine();
        ImGui::SetCursorPosX(x);
        if (ImGui::Button(editLabel)) {
            if (doc.isEditing()) doc.stopEditingView();
            else doc.setWantsEdit(true);
        }
        if (ImGui::IsItemHovered())
            ImGui::SetTooltip("%s", doc.isEditing()     ? "Back to the read-only view (unsaved edits are kept)"
                                    : doc.editsInMemory() ? "Edit this listing (kept in memory; see the Edits panel to export)"
                                                          : "Edit this file in place (saved with Ctrl+S)");
    }
}

void EditorPanel::drawScrollable(Document& doc) {
    if (doc.mode() != Document::Mode::Code) {
        drawHexView(doc);
        return;
    }
    ImGui::BeginChild("##content", ImVec2(0, 0), ImGuiChildFlags_None, ImGuiWindowFlags_HorizontalScrollbar);
    ImGui::PushFont(Theme::monoFont());
    drawCode(doc);
    ImGui::PopFont();
    ImGui::EndChild();
}

void EditorPanel::drawHexView(const Document& doc) { hex_[&doc].draw(doc.bytes()); }

void EditorPanel::drawCode(Document& doc) {
    const auto& lines = doc.lines();
    const float lineHeight = ImGui::GetTextLineHeightWithSpacing();
    const float textHeight = ImGui::GetTextLineHeight();
    int target = doc.takeGoTo();
    if (target >= 0) ImGui::SetScrollY(std::max(0.f, target * lineHeight - ImGui::GetWindowHeight() * 0.33f));

    FindState* f = nullptr;
    if (!find_.empty()) {
        auto it = find_.find(&doc);
        if (it != find_.end() && it->second.open && !it->second.matches.empty()) f = &it->second;
    }
    // Consume a match jump: vertical via the shared goTo/highlight path,
    // horizontal here because only this view knows its own scroll offsets.
    if (f && f->pendingJump >= 0 && f->pendingJump < static_cast<int>(f->matches.size())) {
        const textsearch::Match& m = f->matches[static_cast<size_t>(f->pendingJump)];
        f->pendingJump = -1;
        doc.goTo(m.line);
        float gutter = 0.f;
        if (lineNumbers()) gutter = ImGui::CalcTextSize("12345").x + 14.f;  // "%5d" + SameLine spacing
        const float matchX = gutter + columnToX(lines[static_cast<size_t>(m.line)], m.col + m.len);
        const float viewW = ImGui::GetWindowWidth();
        if (matchX > ImGui::GetScrollX() + viewW - 40.f)  // off-screen to the right
            ImGui::SetScrollX(std::max(0.f, matchX - viewW * 0.5f));
    }

    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImGuiIO& io = ImGui::GetIO();
    std::vector<Span> spans;
    // Bookmarks and comments of this document, by line.
    struct LineNotes {
        const Annotation* bookmark = nullptr;
        const Annotation* comment = nullptr;
    };
    std::unordered_map<int, LineNotes> notes;
    Annotation here;
    const bool annotatable = annotationAt(doc, 0, here);
    if (annotatable)
        for (const Annotation& a : workspace_.annotations().all())
            if (a.target == Annotation::Target::File && a.group == here.group && a.root == here.root && a.path == here.path)
                (a.kind == Annotation::Kind::Bookmark ? notes[a.line].bookmark : notes[a.line].comment) = &a;
    const auto drawNote = [&](int i) {
        auto it = notes.find(i);
        if (it == notes.end()) return;
        const Annotation* a = it->second.comment;
        if (!a && it->second.bookmark && !it->second.bookmark->text.empty()) a = it->second.bookmark;
        if (!a) return;
        ImGui::SameLine(0, ImGui::GetFontSize());
        const std::string text = "// " + ui::noteFirstLine(a->text);
        ImGui::TextColored(a->kind == Annotation::Kind::Comment ? ui::kNoteColor() : ui::kBookmarkColor(), "%s", text.c_str());
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", a->text.c_str());
    };
    const bool viewHovered = ImGui::IsWindowHovered();
    ui::TextSelect& sel = textSel_[&doc];
    const ui::TextSelect::LineFn lineText = [&lines](int k) { return std::string(lines[static_cast<size_t>(k)]); };
    ImGuiListClipper clipper;
    clipper.Begin(static_cast<int>(lines.size()), lineHeight);
    while (clipper.Step()) {
        // The top visible line feeds the Back/Forward history (M2).
        doc.setViewLine(std::min(clipper.DisplayStart, std::max(0, static_cast<int>(lines.size()) - 1)));
        for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const ImVec2 rowPos = ImGui::GetCursorScreenPos();
            if (viewHovered && io.MousePos.y >= rowPos.y && io.MousePos.y < rowPos.y + lineHeight) {
                const bool right = ImGui::IsMouseClicked(ImGuiMouseButton_Right);
                if (right || (ImGui::IsMouseClicked(ImGuiMouseButton_Left) && !io.KeyCtrl)) {
                    lineDoc_ = &doc;
                    line_ = i;
                    workspace_.setEditorCursor(&doc, i);  // Java <-> smali sync follows it
                }
                if (right) ImGui::OpenPopup("##lineMenu");
            }
            if (lineDoc_ == &doc && line_ == i)
                dl->AddRectFilled(rowPos, ImVec2(ImGui::GetWindowPos().x + ImGui::GetWindowWidth(), rowPos.y + lineHeight),
                                  theme::u32(Col::LineHighlight));
            if (auto it = notes.find(i); it != notes.end() && it->second.bookmark)
                dl->AddCircleFilled(ImVec2(rowPos.x + textHeight * 0.3f, rowPos.y + textHeight * 0.5f), textHeight * 0.26f,
                                    ImGui::GetColorU32(ui::kBookmarkColor()));
            if (lineNumbers()) {
                if (i == doc.highlight()) {
                    ImVec2 p = ImGui::GetCursorScreenPos();
                    float right = ImGui::GetWindowPos().x + ImGui::GetWindowWidth();
                    dl->AddRectFilled(p, ImVec2(right, p.y + lineHeight), theme::u32(Col::Accent, 0.27f));
                }
                ImGui::TextColored(theme::vec(i == doc.highlight() ? Col::LineNumberActive : Col::LineNumber), "%5d", i + 1);
                ImGui::SameLine(0, 14);
            }
            // Match rects must be in the draw list BEFORE the line's text so
            // the glyphs stay on top.
            if (f) {
                if (auto it = f->byLine.find(i); it != f->byLine.end()) {
                    const std::string_view line = lines[static_cast<size_t>(i)];
                    const ImVec2 textPos = ImGui::GetCursorScreenPos();
                    for (int k = 0; k < it->second.second; ++k) {
                        const int idx = it->second.first + k;
                        const textsearch::Match& m = f->matches[static_cast<size_t>(idx)];
                        const float x0 = columnToX(line, m.col);
                        const float x1 = columnToX(line, m.col + m.len);
                        dl->AddRectFilled(ImVec2(textPos.x + x0, textPos.y),
                                          ImVec2(textPos.x + x1, textPos.y + textHeight),
                                          idx == f->current ? kCurrentMatchColor() : kMatchColor());
                    }
                }
            }
            bool inBlock = doc.blockStateAt(static_cast<size_t>(i));
            const std::string_view line = lines[static_cast<size_t>(i)];
            sel.row(i, line, ImGui::GetCursorScreenPos(), lineHeight, !io.KeyCtrl);  // Ctrl+click navigates instead
            // An encoded string literal under the mouse: what it decodes to.
            if (viewHovered && !io.KeyCtrl && !sel.dragging() && io.MousePos.y >= rowPos.y && io.MousePos.y < rowPos.y + lineHeight)
                ui::literalTooltip(line, ImGui::GetCursorScreenPos().x, io.MousePos.x);
            SyntaxHighlighter::tokenize(line, doc.language(), inBlock, spans);
            if (spans.empty()) {
                ImGui::TextUnformatted("");
                drawNote(i);
                continue;
            }
            for (size_t k = 0; k < spans.size(); ++k) {
                if (k > 0) ImGui::SameLine(0, 0);
                ImGui::PushStyleColor(ImGuiCol_Text, theme::syntax(spans[k].token));
                ImGui::TextUnformatted(line.data() + spans[k].begin, line.data() + spans[k].end);
                ImGui::PopStyleColor();
                // Ctrl+click navigation (M3): underline the identifier under
                // the cursor while Ctrl is held, open its file on click.
                if (io.KeyCtrl && ImGui::IsItemHovered()) {
                    int off = -1;
                    if (byteOffsetAtX(line, spans[k], io.MousePos.x - ImGui::GetItemRectMin().x, off)) {
                        int a = -1, b = -1;
                        if (identifierAround(line, off, a, b)) {
                            if (ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
                                symbolNavigate(doc, line, a, b);
                            } else if (!ImGui::IsMouseDown(ImGuiMouseButton_Left)) {
                                const ImVec2 imin = ImGui::GetItemRectMin();
                                const ImVec2 imax = ImGui::GetItemRectMax();
                                const float x0 = imin.x + ImGui::CalcTextSize(line.data() + spans[k].begin,
                                                                              line.data() + a).x;
                                const float x1 = x0 + ImGui::CalcTextSize(line.data() + a, line.data() + b).x;
                                dl->AddLine(ImVec2(x0, imax.y), ImVec2(x1, imax.y), kSymbolUnderline(), 1.3f);
                            }
                        }
                    }
                }
            }
            drawNote(i);
        }
    }
    sel.finish(static_cast<int>(lines.size()), lineText, lineHeight);
    drawLineMenu(doc);
}

bool EditorPanel::annotationAt(const Document& doc, int line, Annotation& out) const {
    const NavLocation loc = workspace_.locationOf(doc);
    if ((loc.kind != RootKind::Apk && loc.kind != RootKind::Decompiled) || loc.group.empty() || loc.path.empty()) return false;
    out = Annotation{};
    out.target = Annotation::Target::File;
    out.group = loc.group;
    out.root = loc.kind;
    out.path = loc.path;
    out.line = line;
    const auto& lines = doc.lines();
    if (line >= 0 && line < static_cast<int>(lines.size())) {
        std::string_view text = lines[static_cast<size_t>(line)];
        while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
        out.context = std::string(text.substr(0, 200));
    }
    return true;
}

void EditorPanel::drawLineMenu(Document& doc) {
    if (!ImGui::BeginPopup("##lineMenu")) return;
    const auto& lines = doc.lines();
    const ui::TextSelect::LineFn lineText = [&lines](int k) { return std::string(lines[static_cast<size_t>(k)]); };
    textSel_[&doc].menuItems(static_cast<int>(lines.size()), lineText, [this](std::string s) { workspace_.sendToDecoder(std::move(s)); });
    if (std::string lit; lineDoc_ == &doc && line_ >= 0 && line_ < static_cast<int>(lines.size()) &&
                         ui::literalForMenu(lines[static_cast<size_t>(line_)], std::string::npos, lit) &&
                         ImGui::MenuItem("Send string to Decoder"))
        workspace_.sendToDecoder(lit);
    if (lineDoc_ == &doc && line_ >= 0 && line_ < static_cast<int>(lines.size()) && ImGui::MenuItem("Copy Line"))
        ImGui::SetClipboardText(lineText(line_).c_str());
    ImGui::Separator();
    Annotation here;
    Annotations& notes = workspace_.annotations();
    if (lineDoc_ == &doc && annotationAt(doc, line_, here)) {
        const Annotation* comment = notes.at(Annotation::Kind::Comment, here);
        if (ImGui::MenuItem(notes.at(Annotation::Kind::Bookmark, here) ? "Remove bookmark" : "Add bookmark", shortcuts::label("toggle-bookmark").c_str()))
            notes.toggleBookmark(here);
        if (ImGui::MenuItem(comment ? "Edit comment..." : "Add comment...", ";")) comment_.open(notes, here);
        if (comment && ImGui::MenuItem("Remove comment")) notes.remove(comment->id);
    } else {
        ImGui::TextDisabled("Generated listings cannot be annotated");
    }
    ImGui::EndPopup();
}

void EditorPanel::drawEditable(Document& doc) {
    ImGui::PushFont(Theme::monoFont());
    std::string& text = doc.editBuffer();
    const ImGuiID editId = ImGui::GetID("##edit");
    const float fontSize = ImGui::GetFontSize();
    const ImGuiStyle& style = ImGui::GetStyle();

    // Give keyboard focus back to the editor after Esc closed the find bar.
    if (refocusEdit_) {
        refocusEdit_ = false;
        ImGui::SetKeyboardFocusHere();
    }

    // Jump to a search hit: consumed here as well, not only in the read-only
    // view (decompiled documents open in this editor).
    int goTo = doc.takeGoTo();

    // The multiline input owns every interaction (caret, selection, clipboard,
    // undo/redo). Its own text is rendered fully transparent and is replaced
    // by a syntax-highlighted overlay appended straight into the same draw
    // list, so editing keeps the exact colours of the highlighted viewer.
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.f, 0.f, 0.f, 0.f));
    ImGui::InputTextMultiline("##edit", &text[0], text.capacity() + 1, ImVec2(-FLT_MIN, -FLT_MIN),
                              ImGuiInputTextFlags_AllowTabInput | ImGuiInputTextFlags_CallbackResize,
                              &resizeCallback, &text);
    ImGui::PopStyleColor();
    if (ImGui::IsItemEdited()) doc.markDirty();

    // Remember the current selection (single line only) so Ctrl+F can prefill
    // the find bar with it - like every mainstream editor does.
    const ImGuiInputTextState* selState = ImGui::GetInputTextState(editId);
    if (selState && selState->Stb && selState->Stb->select_start != selState->Stb->select_end) {
        const int a = ImMin(selState->Stb->select_start, selState->Stb->select_end);
        const int b = ImMax(selState->Stb->select_start, selState->Stb->select_end);
        // Single line: the first newline at/after the selection start lies
        // beyond its end (npos counts as "beyond").
        if (a >= 0 && b <= static_cast<int>(text.size()) && text.find('\n', static_cast<size_t>(a)) > static_cast<size_t>(b))
            selSnippet_ = text.substr(static_cast<size_t>(a), static_cast<size_t>(b - a));
    } else if (!selSnippet_.empty()) {
        selSnippet_.clear();  // selection gone: nothing to prefill next time
    }

    // Geometry of the input's internal child window, its scroll offsets and
    // its draw list. The overlay is recorded after EndChild, so it paints on
    // top of the frame background and the text selection highlight.
    const ImVec2 frameMin = ImGui::GetItemRectMin();
    const ImVec2 frameMax = ImGui::GetItemRectMax();
    const bool active = ImGui::IsItemActive();
    // The multiline widget wraps itself in a child window that BeginChildEx
    // names "<parent window>/##edit_<widget id>"; the WINDOW's id is the hash
    // of that full string, not the widget id - so FindWindowByID(editId)
    // always returns NULL (which silently disabled the caret below). Reproduce
    // the exact name instead.
    ImGuiWindow* inputWindow = nullptr;
    {
        char childName[256];
        std::snprintf(childName, sizeof childName, "%s/##edit_%08X", ImGui::GetCurrentWindow()->Name, editId);
        inputWindow = ImGui::FindWindowByName(childName);
    }
    const ImGuiInputTextState* state = ImGui::GetInputTextState(editId);
    const float scrollX = state ? state->Scroll.x : 0.f;
    const float scrollY = inputWindow ? inputWindow->Scroll.y : 0.f;
    ImDrawList* dl = inputWindow ? inputWindow->DrawList : ImGui::GetWindowDrawList();

    // Scroll the jumped-to line into view (applied on the child's next
    // layout pass, one frame later).
    if (goTo >= 0 && inputWindow) {
        float target = std::max(0.f, goTo * fontSize - (inputWindow->Size.y - fontSize) * 0.33f);
        ImGui::SetScrollY(inputWindow, target);
    }

    const ImVec2 textOrigin(frameMin.x + style.FramePadding.x, frameMin.y + style.FramePadding.y);
    const float right = frameMax.x - (inputWindow ? inputWindow->ScrollbarSizes.x : 0.f);
    dl->PushClipRect(frameMin, ImVec2(right, frameMax.y), true);

    // Highlight band behind the search hit (under the text and the caret).
    if (doc.highlight() >= 0 && inputWindow) {
        const float y = textOrigin.y + static_cast<float>(doc.highlight()) * fontSize - scrollY;
        if (y + fontSize >= frameMin.y && y <= frameMax.y)
            dl->AddRectFilled(ImVec2(frameMin.x, y), ImVec2(right, y + fontSize), theme::u32(Col::Accent, 0.24f));
    }

    const auto lines = doc.lines();
    const std::vector<uint32_t>& offsets = doc.lineOffsets();
    const int lineCount = static_cast<int>(lines.size());
    const float viewHeight = frameMax.y - frameMin.y;
    const int first = std::max(0, static_cast<int>(scrollY / fontSize) - 1);
    const int last = std::min(lineCount, first + static_cast<int>(viewHeight / fontSize) + 3);
    doc.setViewLine(std::min(first, std::max(0, lineCount - 1)));  // for the nav history

    // Match overlays: drawn into the same overlay list, below the line's
    // glyphs (the rects are added before the AddText calls of that line).
    FindState* f = nullptr;
    if (!find_.empty()) {
        auto it = find_.find(&doc);
        if (it != find_.end() && it->second.open && !it->second.matches.empty()) f = &it->second;
    }

    std::vector<Span> spans;
    for (int i = first; i < last; ++i) {
        const std::string_view line = lines[static_cast<size_t>(i)];
        const float y = textOrigin.y + static_cast<float>(i) * fontSize - scrollY;
        if (f) {
            if (auto it = f->byLine.find(i); it != f->byLine.end()) {
                const float xBase = textOrigin.x - scrollX;
                for (int k = 0; k < it->second.second; ++k) {
                    const int idx = it->second.first + k;
                    const textsearch::Match& m = f->matches[static_cast<size_t>(idx)];
                    const float x0 = columnToX(line, m.col);
                    const float x1 = columnToX(line, m.col + m.len);
                    dl->AddRectFilled(ImVec2(xBase + x0, y), ImVec2(xBase + x1, y + fontSize),
                                      idx == f->current ? kCurrentMatchColor() : kMatchColor());
                }
            }
        }
        bool inBlock = doc.blockStateAt(static_cast<size_t>(i));
        SyntaxHighlighter::tokenize(line, doc.language(), inBlock, spans);
        float x = textOrigin.x - scrollX;
        for (const Span& span : spans) {
            if (span.end <= span.begin) continue;
            const char* s = line.data() + span.begin;
            const char* e = line.data() + span.end;
            dl->AddText(Theme::monoFont(), fontSize, ImVec2(x, y), theme::syntax(span.token), s, e);
            x += ImGui::CalcTextSize(s, e).x;
        }
    }

    // The widget's own caret is drawn with ImGuiCol_Text, which is transparent
    // here - redraw it on top so typing keeps its blinking cursor.
    if (active && state && inputWindow && !offsets.empty()) {
        ImGuiIO& io = ImGui::GetIO();
        const bool blink = !io.ConfigInputTextCursorBlink || state->CursorAnim <= 0.f ||
                           ImFmod(state->CursorAnim, 1.20f) <= 0.80f;
        const int cursor = state->Stb->cursor;
        if (blink && cursor >= 0 && cursor <= static_cast<int>(text.size())) {
            auto it = std::upper_bound(offsets.begin(), offsets.end(), static_cast<size_t>(cursor));
            size_t lineIdx = it == offsets.begin() ? 0 : static_cast<size_t>(it - offsets.begin()) - 1;
            if (lineIdx < offsets.size() && lineIdx < lines.size()) {
                const char* lineStart = text.c_str() + offsets[lineIdx];
                const float cx = textOrigin.x - scrollX +
                                 ImGui::CalcTextSize(lineStart, lineStart + (cursor - static_cast<int>(offsets[lineIdx]))).x;
                const float cy = textOrigin.y + static_cast<float>(lineIdx) * fontSize - scrollY;
                dl->AddLine(ImVec2(cx, cy), ImVec2(cx, cy + fontSize), ImGui::GetColorU32(ImGuiCol_Text));
            }
        }
    }
    dl->PopClipRect();
    ImGui::PopFont();
}

// ---------------------------------------------------------------------------
// Find in file (M1) and go to line
// ---------------------------------------------------------------------------

FindState* EditorPanel::findState(const Document& doc) { return &find_[&doc]; }

// Editor-scoped shortcuts: they must not steal Ctrl+F/G from a text field in
// another panel, hence the window-focus check. Runs only for the visible tab
// (drawDocument is called from inside its BeginTabItem).
void EditorPanel::processShortcuts(Document& doc) {
    if (doc.mode() != Document::Mode::Code) return;
    ImGuiIO& io = ImGui::GetIO();
    if (!ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows)) return;
    FindState* f = findState(doc);
    // The keys come from Settings > Keyboard (Editor). A bare key (no modifier) never fires while typing.
    const auto key = [&](const char* id) {
        const shortcuts::Chord c = shortcuts::active().chord(id);
        const bool fkey = c.key.size() >= 2 && c.key[0] == 'F' && c.key[1] >= '0' && c.key[1] <= '9';
        return (c.ctrl || c.alt || fkey || !io.WantTextInput) && shortcuts::pressed(c);
    };
    if (key("editor-find")) openFind(doc, *f);
    if (key("editor-goto-line")) openGoTo(doc);
    if (f->open && key("editor-find-next")) moveMatch(*f, 1);
    if (f->open && key("editor-find-previous")) moveMatch(*f, -1);
    if (lineDoc_ == &doc && !doc.isEditing() && !io.WantTextInput) {
        Annotation here;
        if (annotationAt(doc, line_, here)) {
            if (shortcuts::pressed("toggle-bookmark")) workspace_.annotations().toggleBookmark(here);
            if (shortcuts::pressed("add-comment")) comment_.open(workspace_.annotations(), here);
        }
    }
}

void EditorPanel::openFind(Document& /*doc*/, FindState& f) {
    f.open = true;
    f.focusInput = true;
    // Prefill with the editor selection (single line, captured while it was
    // drawn) before the user's own typing has a chance to overwrite it.
    if (!selSnippet_.empty() && selSnippet_.size() < sizeof f.query) {
        std::snprintf(f.query, sizeof f.query, "%s", selSnippet_.c_str());
        selSnippet_.clear();
    }
}

void EditorPanel::openGoTo(Document& doc) {
    const int n = std::max<int>(static_cast<int>(doc.lines().size()), 1);
    gotoValue_ = doc.highlight() >= 0 ? std::clamp(doc.highlight() + 1, 1, n) : 1;
    gotoOpenRequest_ = true;
    gotoFocus_ = true;
}

// Rebuilds the match list only when something actually changed: the query,
// the options or the document text (cheap revision counter, no text hash).
void EditorPanel::recomputeMatches(Document& doc, FindState& f) {
    const std::string query = f.query;
    if (query == f.lastQuery && f.opt.matchCase == f.lastCase && f.opt.wholeWord == f.lastWord &&
        f.docSerial == doc.textRevision())
        return;
    f.lastQuery = query;
    f.lastCase = f.opt.matchCase;
    f.lastWord = f.opt.wholeWord;
    f.docSerial = doc.textRevision();
    f.truncated = false;
    f.matches = textsearch::findAll(doc.lines(), query, f.opt, textsearch::kDefaultMaxMatches, f.truncated);
    f.byLine.clear();
    for (size_t i = 0; i < f.matches.size(); ++i) {
        auto& slot = f.byLine[f.matches[i].line];
        if (slot.second == 0) slot.first = static_cast<int>(i);
        ++slot.second;
    }
    // Anchor the current match at the visible/highlighted line; an empty
    // query or a document without matches clears it.
    if (f.matches.empty()) {
        f.current = -1;
    } else {
        const int anchor = doc.highlight() >= 0 ? doc.highlight() : 0;
        f.current = textsearch::nextIndex(f.matches, anchor, 0);
        f.pendingJump = f.current;
    }
}

void EditorPanel::moveMatch(FindState& f, int dir) {
    if (f.matches.empty()) return;
    int idx = f.current;
    if (idx < 0 || idx >= static_cast<int>(f.matches.size()))
        idx = dir > 0 ? 0 : static_cast<int>(f.matches.size()) - 1;
    else
        idx = (idx + dir + static_cast<int>(f.matches.size())) % static_cast<int>(f.matches.size());
    f.current = idx;
    f.pendingJump = idx;
}

void EditorPanel::drawFindBar(Document& doc, FindState& f) {
    const ImGuiStyle& style = ImGui::GetStyle();
    ImGui::PushID("##findbar");

    if (f.focusInput) {
        ImGui::SetKeyboardFocusHere();
        f.focusInput = false;
    }
    ImGui::SetNextItemWidth(220.f);
    const bool enter = ImGui::InputText("##find", f.query, sizeof f.query, ImGuiInputTextFlags_EnterReturnsTrue);
    if (enter) moveMatch(f, ImGui::GetIO().KeyShift ? -1 : 1);  // Enter / Shift+Enter

    ImGui::SameLine(0, style.ItemInnerSpacing.x);
    if (toggleButton("Aa", f.opt.matchCase)) f.opt.matchCase = !f.opt.matchCase;
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Match case");
    ImGui::SameLine(0, 2.f);
    if (toggleButton("W", f.opt.wholeWord)) f.opt.wholeWord = !f.opt.wholeWord;
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Whole word");

    ImGui::SameLine(0, style.ItemInnerSpacing.x);
    if (ui::smallButton("<")) moveMatch(f, -1);  // Shift+F3 / Shift+Enter
    ImGui::SameLine(0, 2.f);
    if (ui::smallButton(">")) moveMatch(f, 1);   // F3 / Enter

    ImGui::SameLine(0, style.ItemInnerSpacing.x);
    if (f.query[0] == 0) {
        ImGui::TextDisabled(" ");
    } else if (f.matches.empty()) {
        ImGui::TextColored(kErrorColor(), "No results");
    } else if (f.truncated) {
        ImGui::TextDisabled("%d+ results", static_cast<int>(textsearch::kDefaultMaxMatches));
    } else {
        const int at = f.current >= 0 ? f.current + 1 : 0;
        ImGui::TextDisabled("%d of %d", at, static_cast<int>(f.matches.size()));
    }

    ImGui::SameLine(0, style.ItemInnerSpacing.x);
    const bool editorFocused = ImGui::IsWindowFocused(ImGuiFocusedFlags_RootAndChildWindows);
    if (ui::smallButton("x##closefind") || (editorFocused && ImGui::IsKeyPressed(ImGuiKey_Escape, false))) {
        if (!ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId)) {  // let modals keep Esc
            f.open = false;
            refocusEdit_ = doc.isEditing();  // give the keyboard back to the editor
        }
    }
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Close (Esc)");

    // Typing updates the matches incrementally; this call returns immediately
    // when query, options and text are unchanged.
    recomputeMatches(doc, f);
    ImGui::PopID();
}

void EditorPanel::drawGoToModal() {
    bool open = ImGui::BeginPopupModal("Go to line", nullptr, ImGuiWindowFlags_AlwaysAutoResize);
    if (!open) return;
    Document* doc = workspace_.activeDocument();
    if (!doc || doc->mode() != Document::Mode::Code) {
        ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
        return;
    }
    const int n = std::max<int>(static_cast<int>(doc->lines().size()), 1);
    ImGui::Text("Go to line (1 - %d):", n);
    if (gotoFocus_) {
        ImGui::SetKeyboardFocusHere();
        gotoFocus_ = false;
    }
    ImGui::SetNextItemWidth(ui::em(9.f));
    const bool submit = ImGui::InputInt("##gotoline", &gotoValue_, 0, 0, ImGuiInputTextFlags_EnterReturnsTrue);
    // Out-of-range input is clamped to [1, N] instead of being rejected.
    if (submit) {
        const int target = std::clamp(gotoValue_, 1, n) - 1;  // UI is 1-based, goTo is 0-based
        // Same-document jump: record it for Back/Forward without re-opening.
        const NavLocation origin = workspace_.locationOf(*doc);
        NavLocation dest = origin;
        dest.line = target;
        workspace_.recordJump(origin, dest);
        doc->goTo(target);
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndPopup();
}

// Drops find state of documents that no longer exist (closed tab, replaced
// preview) so the map can never grow and addresses are never reused stale.
void EditorPanel::sweepFindStates() {
    auto& docs = workspace_.documents();
    const auto alive = [&](const Document* doc) {
        return std::any_of(docs.begin(), docs.end(), [&](const std::unique_ptr<Document>& d) { return d.get() == doc; });
    };
    for (auto it = hex_.begin(); it != hex_.end();) it = alive(it->first) ? std::next(it) : hex_.erase(it);
    for (auto it = audio_.begin(); it != audio_.end();) it = alive(it->first) ? std::next(it) : audio_.erase(it);
    for (auto it = fonts_.begin(); it != fonts_.end();) it = alive(it->first) ? std::next(it) : fonts_.erase(it);
    for (auto it = videos_.begin(); it != videos_.end();) it = alive(it->first) ? std::next(it) : videos_.erase(it);
    for (auto it = find_.begin(); it != find_.end();) it = alive(it->first) ? std::next(it) : find_.erase(it);
    for (auto it = textSel_.begin(); it != textSel_.end();) it = alive(it->first) ? std::next(it) : textSel_.erase(it);
}

float EditorPanel::columnToX(std::string_view line, int col) const {
    if (col <= 0) return 0.f;
    if (static_cast<size_t>(col) >= line.size()) return ImGui::CalcTextSize(line.data(), line.data() + line.size()).x;
    return ImGui::CalcTextSize(line.data(), line.data() + col).x;
}

// Ctrl+click on an identifier (M3): resolve it against the document's group
// symbol index and jump to the declaring file. Unresolved identifiers get a
// quiet log line instead of failing silently.
void EditorPanel::symbolNavigate(Document& doc, std::string_view line, int a, int b) {
    if (a < 0 || b <= a || static_cast<size_t>(b) > line.size()) return;
    const std::string ident(line.substr(static_cast<size_t>(a), static_cast<size_t>(b - a)));
    std::string hintDir;
    if (doc.node()) {
        const std::string& p = doc.node()->path();
        const size_t slash = p.find_last_of('/');
        if (slash != std::string::npos) hintDir = p.substr(0, slash);
    }
    const NavLocation origin = workspace_.locationOf(doc);
    if (!workspace_.openSymbol(doc.rootGroup(), ident, hintDir, &origin))
        workspace_.log("No source file declares '" + ident + "'");
}

// ---------------------------------------------------------------------------
// Document export (M5)
// ---------------------------------------------------------------------------

void EditorPanel::openExport(Document& doc) {
    exportDoc_ = &doc;
    exportBrowser_.open(FileBrowser::Mode::SaveFile);
    exportBrowser_.setDefaultName(doc.title());  // after open(): open() resets the name
}

// Consumes the export destination browser; the raw-vs-decoded choice follows
// the document mode (code documents export their text, everything else the
// exact bytes). The explorer's context menu offers both variants explicitly.
void EditorPanel::drawExportBrowser() {
    std::string picked;
    if (exportBrowser_.render(), exportBrowser_.takeAccepted(picked)) {
        Document* doc = exportDoc_;
        exportDoc_ = nullptr;
        if (!doc) return;
        // Unsaved edits are exported as the user sees them: dirty code
        // documents write the edit buffer instead of the on-disk bytes.
        if (doc->mode() == Document::Mode::Code && doc->isDirty()) {
            std::ofstream out(pathutil::fromUtf8(pathutil::normalize(picked)), std::ios::binary);
            if (!out) {
                workspace_.log("Export failed: cannot write " + picked);
                return;
            }
            const auto lines = doc->lines();
            for (size_t i = 0; i < lines.size(); ++i) {
                if (i) out << '\n';
                out << lines[i];
            }
            workspace_.log("Exported " + doc->title() + " (with unsaved edits) to " + picked);
            return;
        }
        Root* root = workspace_.rootByGroup(doc->rootGroup(), doc->rootKind());
        if (root && doc->node())
            workspace_.exportNode(*root, *doc->node(), picked, doc->mode() == Document::Mode::Code);
        else
            workspace_.log("Export failed: the document is no longer available");
    } else if (!exportBrowser_.isOpen() && exportDoc_) {
        exportDoc_ = nullptr;  // browser closed without accepting
    }
}
