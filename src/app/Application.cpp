#include "app/Application.hpp"
#include "ui/AudioPlayer.hpp"
#include "ui/VideoPlayer.hpp"
#include <chrono>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <thread>
#include <GLFW/glfw3.h>
#include "backends/imgui_impl_glfw.h"
#include "backends/imgui_impl_opengl3.h"
#include "imgui_internal.h"
#include "ui/AnalysisPanel.hpp"
#include "ui/BehaviorPanel.hpp"
#include "ui/DiffPanel.hpp"
#include "ui/SecurityPanel.hpp"
#include "ui/DependenciesPanel.hpp"
#include "ui/DevicePanels.hpp"
#include "ui/FridaPanel.hpp"
#include "ui/EditorPanel.hpp"
#include "ui/ExplorerPanel.hpp"
#include "ui/McpSettings.hpp"
#include "app/ShortcutKeys.hpp"
#include "core/Profile.hpp"
#include "mcp/AgentApi.hpp"
#include "app/SystemTheme.hpp"
#include "core/Bundle.hpp"
#include <atomic>
#include "ui/BookmarksPanel.hpp"
#include "ui/EditsPanel.hpp"
#include "ui/InsightsPanel.hpp"
#include "ui/RepackPanel.hpp"
#include "ui/ScriptPanel.hpp"
#include "ui/TrafficPanel.hpp"
#include "ui/TrafficCommon.hpp"
#include "ui/OutputPanel.hpp"
#include "ui/OverviewPanel.hpp"
#include "ui/SearchPanel.hpp"
#include "ui/ShellIcons.hpp"
#include "app/Theme.hpp"
#include "core/IcoLoader.hpp"
#include "core/LogSeverity.hpp"
#include "core/Paths.hpp"
#include "core/TextUtils.hpp"
#include "image/Texture.hpp"
#include "ui/UiUtil.hpp"

namespace fs = std::filesystem;

namespace {
// Config files live in the per-user config directory (see Paths.hpp); the
// first start after the move imports the old files from the working
// directory so nothing is lost.
void migrateLegacyConfig(const char* name) {
    const std::string config = pathutil::configFile(name);
    std::error_code ec;
    if (fs::exists(pathutil::fromUtf8(config), ec)) return;
    if (fs::exists(name, ec)) fs::copy_file(name, pathutil::fromUtf8(config), ec);
}

// Snapshot of the open tabs to store in the project file.
std::vector<Project::Tab> collectTabs(const Workspace& workspace) {
    std::vector<Project::Tab> tabs;
    for (const auto& doc : workspace.documents()) {
        if (doc->isPreview() || !doc->node() || doc->rootKind() == RootKind::Virtual) continue;
        tabs.push_back({doc->rootKind(), doc->rootGroup(), doc->node()->path()});
    }
    return tabs;
}

// Snapshot of the APK references to store in the project file: the live
// workspace (so add/remove is reflected), plus entries whose APK file is
// currently missing - those stay in the project so the reference survives
// instead of being silently dropped by the save.
std::vector<ProjectApk> collectApks(const Workspace& workspace, const Project& project) {
    std::vector<ProjectApk> apks;
    for (const Root* root : workspace.apkRoots()) apks.push_back({root->apkPath, root->title});
    std::error_code ec;
    for (const ProjectApk& known : project.apks())
        if (!fs::exists(pathutil::fromUtf8(known.path), ec)) apks.push_back(known);
    return apks;
}
}  // namespace

namespace {
// Version of the default dock layout (see Settings::kLayoutVersion).
constexpr int kLayoutVersion = 22;  // 22: Analysis with the code in the centre and a tools drawer
}  // namespace

struct Application::BundleJob {
    std::vector<std::string> requested;   // the paths asked for, in order
    std::vector<std::string> bundles;     // the bundles among them
    std::vector<bundle::Result> results;  // one per bundle, written by the worker
    std::atomic<size_t> finished{0};      // bundles done
    std::atomic<bool> done{false};
    double startedAt = 0;
    std::thread worker;
};

Application::Application()
    : settingsDialog_(workspace_, settings_, devices_) {
    prof::mark("startup: Application constructor");
    initWindow();
    prof::mark("startup: window created");
    initImGui();
    prof::mark("startup: ImGui and fonts ready");
    mcp_ = std::make_unique<McpHost>(workspace_, &devices_, true, [this](const std::string& title) { return showPanel(title); },
                                     [this] { return settings_.getString(Settings::kPythonPath, "python"); });
    // A queued MCP call wakes the event loop instead of waiting for input.
    mcp_->dispatcher().setWake([] { glfwPostEmptyEvent(); });
    panels_.push_back(std::make_unique<ExplorerPanel>(workspace_));
    auto editor = std::make_unique<EditorPanel>(workspace_, settings_);
    editor_ = editor.get();
    panels_.push_back(std::move(editor));
    panels_.push_back(std::make_unique<OutputPanel>(workspace_));
    auto search = std::make_unique<SearchPanel>(workspace_);
    searchPanel_ = search.get();
    panels_.push_back(std::move(search));
    panels_.push_back(std::make_unique<OverviewPanel>(workspace_));
    const auto show = [this](const std::string& title) { showPanel(title); };
    auto analysis = std::make_unique<AnalysisPanel>(workspace_, show);
    analysisPanel_ = analysis.get();
    analysis->setSettings(&settings_);
    panels_.push_back(std::move(analysis));
    panels_.push_back(std::make_unique<FunctionPanel>(workspace_, *analysisPanel_));
    panels_.push_back(std::make_unique<ReferencesPanel>(workspace_, *analysisPanel_));
    panels_.push_back(std::make_unique<DecompilerPanel>(workspace_, *analysisPanel_));
    panels_.push_back(std::make_unique<BehaviorPanel>(workspace_, show));
    panels_.push_back(std::make_unique<DiffPanel>(workspace_, show));
    panels_.push_back(std::make_unique<SecurityPanel>(workspace_, show));
    panels_.push_back(std::make_unique<DependenciesPanel>(workspace_, settings_));
    panels_.push_back(std::make_unique<DevicesPanel>(workspace_, devices_, settings_, show));
    auto debugger = std::make_unique<DebuggerPanel>(workspace_, devices_);
    debuggerPanel_ = debugger.get();
    panels_.push_back(std::move(debugger));
    panels_.push_back(std::make_unique<LogcatPanel>(workspace_, devices_));
    panels_.push_back(std::make_unique<FridaPanel>(workspace_, devices_));
    panels_.push_back(std::make_unique<TrafficPanel>(workspace_, devices_, settings_));
    panels_.push_back(std::make_unique<BookmarksPanel>(workspace_, show));
    panels_.push_back(std::make_unique<EditsPanel>(workspace_));
    panels_.push_back(std::make_unique<InsightsPanel>(workspace_, show));
    panels_.push_back(std::make_unique<RepackPanel>(workspace_, settings_));
    mcpSettings_ = std::make_unique<McpSettings>(workspace_, settings_, *mcp_);
    settingsDialog_.setMcp(mcpSettings_.get());
    settingsDialog_.setZoomControl([this] { return zoomTarget(); }, [this](float zoom) { setZoom(zoom); });
    settingsDialog_.setResetLayout([this] { resetLayout_ = true; });
    settingsDialog_.setShortcuts(&shortcuts_);
    auto scriptPanel = std::make_unique<ScriptPanel>(workspace_, settings_, *mcp_);
    scriptPanel_ = scriptPanel.get();
    panels_.push_back(std::move(scriptPanel));
    auto decoder = std::make_unique<DecoderPanel>(workspace_);
    decoder_ = decoder.get();
    panels_.push_back(std::move(decoder));
    auto terminal = std::make_unique<TerminalPanel>(workspace_, settings_, [this] { return projectFolder(); });
    terminal_ = terminal.get();
    panels_.push_back(std::move(terminal));
    palette_ = std::make_unique<CommandPalette>(workspace_);
    palette_->setCommands([this] { return paletteCommands(); });
    palette_->setShowEditor([this] { showPanel("Editor"); });
    // The welcome page belongs to an empty window. With a project or an APK open,
    // an editor without files shows a quiet hint instead (an empty dock area
    // otherwise reads as a broken layout).
    editor_->setWelcome([this] {
        if (!project_.isOpen() && workspace_.roots().empty()) {
            drawWelcome();
            return;
        }
        std::string hint = "Open a file from the Explorer, or a class from Analysis.";
        const std::string quick = shortcuts_.label("quick-open"), find = shortcuts_.label("find-in-project");
        if (!quick.empty()) hint += "\n" + quick + "  go to file";
        if (!find.empty()) hint += "\n" + find + "  find in project";
        ui::emptyState("No file open", hint.c_str());
    });
    prof::mark("startup: panels created");
    initPerspectives();
    loadSettings();
    prof::mark("startup: settings loaded (and last session restored)");
    initTitleBar();
    mcpSettings_->autoStart();
    mcpSettings_->publishAgentSession();
}

Application::~Application() { shutdown(); }

void Application::initWindow() {
    if (!glfwInit()) throw std::runtime_error("glfwInit failed");
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 0);
#ifdef _WIN32
    glfwWindowHint(GLFW_WIN32_KEYBOARD_MENU, GLFW_TRUE);
#endif
    window_ = glfwCreateWindow(1500, 900, "ApkSpy", nullptr, nullptr);
    if (!window_) throw std::runtime_error("window creation failed");
    glfwMakeContextCurrent(window_);
    glfwSwapInterval(1);
    glfwSetWindowUserPointer(window_, this);
    glfwSetDropCallback(window_, &Application::onDrop);
    glfwSetWindowRefreshCallback(window_, &Application::onRefresh);
    // The OS close (X / Alt+F4 / system menu) goes through the same
    // confirmation as File > Exit instead of discarding unsaved work.
    glfwSetWindowCloseCallback(window_, &Application::onCloseRequested);
    glfwSetWindowContentScaleCallback(window_, &Application::onContentScale);
    float sx = 1.f, sy = 1.f;
    glfwGetWindowContentScale(window_, &sx, &sy);
    contentScale_ = std::clamp(std::max(sx, sy), 0.75f, 3.f);
    loadWindowIcon();
}

void Application::loadWindowIcon() {
    const std::string icoPath = pathutil::assetsFile("favicon.ico");
    if (icoPath.empty()) return;  // no asset: keep the platform default icon
    std::vector<uint8_t> bytes;
    {
        std::ifstream in(pathutil::fromUtf8(icoPath), std::ios::binary);
        bytes.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    }
    std::vector<ico::Image> frames;
    std::string err;
    if (bytes.empty() || !ico::decode(bytes, frames, err) || frames.empty()) {
        // The icon is decorative: never let a bad asset break the start-up.
        if (!err.empty()) workspace_.log("favicon.ico could not be used: " + err);
        return;
    }
    // OS window + taskbar icon: GLFW picks the size that fits each surface.
    std::vector<GLFWimage> images;
    images.reserve(frames.size());
    for (const ico::Image& f : frames)
        images.push_back({f.width, f.height, const_cast<unsigned char*>(f.rgba.data())});
    glfwSetWindowIcon(window_, static_cast<int>(images.size()), images.data());
    // Best frame for the custom title bar (~32 logical px).
    if (const ico::Image* pick = ico::bestFrame(frames, 32)) {
        appIcon_ = std::make_unique<Texture>(pick->rgba.data(), pick->width, pick->height);
        // Dark-theme variant: the neutral greys get their lightness flipped
        // (dark figure -> light figure, contrast between its parts kept);
        // coloured pixels such as the red handle are left as they are.
        std::vector<uint8_t> light(pick->rgba);
        for (size_t i = 0; i + 3 < light.size(); i += 4) {
            const int r = light[i], g = light[i + 1], b = light[i + 2];
            if (std::max({r, g, b}) - std::min({r, g, b}) > 48) continue;  // saturated: keep
            // Flip the brightness only, to a pure grey (inverting each channel
            // turned the faintly blue greys beige).
            const int luma = (r * 2 + g * 5 + b) / 8;
            const auto v = static_cast<uint8_t>(std::clamp(235 - luma * 9 / 10, 0, 255));
            light[i] = light[i + 1] = light[i + 2] = v;
        }
        appIconDark_ = std::make_unique<Texture>(light.data(), pick->width, pick->height);
    }
}

void Application::initTitleBar() {
    if (!WindowFrame::isSupported()) return;
    windowFrame_ = std::make_unique<WindowFrame>(window_);
    if (!windowFrame_->active()) {
        windowFrame_.reset();
        return;
    }
    titleBar_ = std::make_unique<TitleBar>(*windowFrame_);
    titleBar_->setCloseHandler([this] { requestAction(PendingAction::Exit); });
    titleBar_->addMenu("File", [this] { drawFileMenu(); });
    titleBar_->addMenu("View", [this] { drawViewMenu(); });
    titleBar_->addMenu("Navigate", [this] { drawNavigateMenu(); });
    if (appIcon_)
        titleBar_->setIcon(static_cast<ImTextureID>(appIcon_->id()), static_cast<float>(appIcon_->width()),
                           static_cast<float>(appIcon_->height()),
                           appIconDark_ ? static_cast<ImTextureID>(appIconDark_->id()) : ImTextureID{0});
}

void Application::initImGui() {
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_DockingEnable | ImGuiConfigFlags_NavEnableKeyboard;
    migrateLegacyConfig("apkspy.ini");
    static const std::string iniPath = pathutil::configFile("apkspy.ini");
    io.IniFilename = iniPath.c_str();  // dock layout persistence between sessions
    // Fonts, zoom and colours are needed before the general settings are
    // loaded (the first frame must already use them).
    Settings early;
    early.load(pathutil::configFile("apkspy.settings"));
    fullCjkFonts_ = early.getBool(Settings::kFullCjkFonts, false);
    uiZoom_ = std::clamp(early.getInt(Settings::kUiZoomPercent, 100), 60, 200) / 100.f;
    Theme::loadFonts(io, contentScale_ * uiZoom_, fullCjkFonts_);
    Theme::apply();
    Theme::load(early);
    Theme::scaleStyle(contentScale_ * uiZoom_);
    ImGui_ImplGlfw_InitForOpenGL(window_, true);
    ImGui_ImplOpenGL3_Init("#version 130");
}

namespace {
// The Settings > Keyboard action that switches to workspace i (0-based, up to 9).
std::string workspaceAction(int i) { return "workspace-" + std::to_string(i + 1); }
}  // namespace

void Application::loadSettings() {
    migrateLegacyConfig("apkspy.settings");
    settings_.load(pathutil::configFile("apkspy.settings"));
    shortcuts_.load(settings_);
    shortcuts::setActive(&shortcuts_);  // the panels read their keys from it
    workspace_.setJadxPath(settings_.getString(Settings::kJadxPath, "jadx"));
    workspace_.setJadxArgs(settings_.getString(Settings::kJadxArgs, ""));
    devices_.setAdbPath(settings_.getString(Settings::kAdbPath, "adb"));
    // HTTPS interception: load (first run: generate) ApkSpy's CA. A failure
    // is not fatal - the proxy then relays tunnels blind, as it always did.
    if (settings_.getBool(Settings::kTrafficInterceptHttps, true)) {
        std::string caError;
        if (devices_.enableTlsInterception(caError))
            devices_.setUpstreamVerification(settings_.getBool(Settings::kTrafficVerifyUpstream, true));
        else
            workspace_.log("HTTPS interception is off: " + caError);
    }
    {
        TrafficProxy::Mode mode;
        std::string modeError;
        if (trafficui::modeFromSettings(settings_, mode, modeError)) devices_.traffic().setMode(mode);
        else workspace_.log("Traffic proxy mode not applied: " + modeError);
        devices_.traffic().setLimits(static_cast<size_t>(settings_.getInt(Settings::kTrafficMaxFlows, 5000)),
                                     static_cast<size_t>(settings_.getInt(Settings::kTrafficMaxBodyKb, 2048)) * 1024);
    }
    mcpSettings_->loadSettings();  // before restoreSession(), which saves the settings
    // A new layout version resets the docks, so it also resets which panels they hold.
    const bool newLayout = settings_.getInt(Settings::kLayoutVersion, 1) < kLayoutVersion;
    if (!newLayout)
        for (Perspective& p : perspectives_)
            for (auto& [title, shown] : p.visible)
                shown = settings_.getBool(Settings::workspacePanelKey(p.name, title), shown);
    const std::string activeName = settings_.getString(Settings::kActiveWorkspace, "");
    for (size_t i = 0; i < perspectives_.size(); ++i)
        if (perspectives_[i].name == activeName) activePerspective_ = static_cast<int>(i);
    if (newLayout) {
        resetAllLayouts_ = true;  // new panels: dock them into the default layouts once
        settings_.set(Settings::kLayoutVersion, kLayoutVersion);
    }
    int const count = settings_.getInt(Settings::kRecentCount, 0);
    recents_.clear();
    for (int i = 0; i < count; ++i) {
        std::string path = settings_.getString(Settings::recentKey(i));
        if (!path.empty()) recents_.push_back(std::move(path));
    }
    restoreSession();
}

void Application::restoreSession() {
    if (!settings_.getBool(Settings::kRestoreSession, true)) return;
    std::string const last = settings_.getString(Settings::kLastProject, "");
    if (last.empty()) return;
    std::error_code ec;
    if (!fs::exists(pathutil::fromUtf8(last), ec)) {
        workspace_.log("Last session: project no longer exists: " + last);
        return;
    }
    if (openProject(last)) workspace_.log("Restored last session: " + last);
}

void Application::saveSettings() {
    for (const Perspective& p : perspectives_)
        for (const auto& [title, shown] : p.visible) settings_.set(Settings::workspacePanelKey(p.name, title), shown);
    settings_.set(Settings::kActiveWorkspace, perspectives_[static_cast<size_t>(activePerspective_)].name);
    settings_.set(Settings::kJadxPath, workspace_.jadxPath());
    settings_.set(Settings::kJadxArgs, workspace_.jadxArgs());
    settings_.set(Settings::kAdbPath, devices_.adbPath());
    settings_.set(Settings::kUiZoomPercent, static_cast<int>(std::lround(uiZoom_ * 100.f)));
    if (mcpSettings_) mcpSettings_->storeSettings();
    shortcuts_.save(settings_);
    settings_.set(Settings::kLastProject, project_.isOpen() ? project_.path() : "");
    const int n = static_cast<int>(std::min<size_t>(recents_.size(), 10));
    settings_.set(Settings::kRecentCount, n);
    for (int i = 0; i < n; ++i) settings_.set(Settings::recentKey(i), recents_[static_cast<size_t>(i)]);
    settings_.save(pathutil::configFile("apkspy.settings"));
}

void Application::shutdown() {
    if (!window_) return;
    if (bundleJob_ && bundleJob_->worker.joinable()) bundleJob_->worker.join();  // a merge cannot be interrupted
    saveSettings();
    // MCP first: no tool call may run against a workspace being torn down.
    agentapi::removeSession();
    if (mcp_) mcp_->shutdown();
    // A device routed through the sniffer must get its proxy setting back.
    devices_.stopTraffic();
    // Stop a running jadx immediately instead of letting an invisible
    // process hold the exit hostage.
    workspace_.cancelDecompile();
    workspace_.closeAll();
    panels_.clear();
    titleBar_.reset();
    windowFrame_.reset();
    // Icon textures must be released while the GL context is still alive.
    ShellIcons::shutdown();
    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    glfwDestroyWindow(window_);
    glfwTerminate();
    window_ = nullptr;
}

void Application::onRefresh(GLFWwindow* window) {
    auto* app = static_cast<Application*>(glfwGetWindowUserPointer(window));
    if (app && app->window_) app->frame();
}

void Application::onCloseRequested(GLFWwindow* window) {
    auto* app = static_cast<Application*>(glfwGetWindowUserPointer(window));
    if (!app) return;
    // Cancel the OS close and take the File > Exit path instead: unsaved
    // edits get their confirmation, a clean project closes immediately.
    glfwSetWindowShouldClose(window, GLFW_FALSE);
    app->requestAction(PendingAction::Exit);
}

void Application::onContentScale(GLFWwindow* window, float x, float y) {
    auto* app = static_cast<Application*>(glfwGetWindowUserPointer(window));
    if (!app) return;
    app->pendingContentScale_ = std::clamp(std::max(x, y), 0.75f, 3.f);
}

void Application::onDrop(GLFWwindow* window, int count, const char** paths) {
    if (count <= 0) return;
    auto* app = static_cast<Application*>(glfwGetWindowUserPointer(window));
    // Dropping APKs always lands in a project: an implicit "Untitled
    // Project" is created when none is open.
    if (!app->project_.isOpen()) app->project_.reset();
    std::vector<std::string> apks;
    for (int i = 0; i < count; ++i) {
        std::string ext = tex::asciiLower(fs::path(paths[i]).extension().string());
        if (ext == ".apk" || ext == ".xapk" || ext == ".apks" || ext == ".apkm" || ext == ".aab") apks.push_back(paths[i]);
    }
    if (!apks.empty()) {
        app->addApkPaths(apks);
        app->saveSettings();
    }
}

int Application::run() {
    while (!glfwWindowShouldClose(window_)) {
        // Render continuously while something is in flight (jadx streaming
        // results, a running search); otherwise wait for input, waking up
        // ~10 times per second so the caret keeps blinking. Expose events
        // (onRefresh) trigger frames on their own.
        const bool busy = settleFrames_ > 0 || pendingZoom_ > 0.f || ImGui::IsAnyMouseDown() || AudioPlayer::anyPlaying() || VideoPlayer::anyPlaying() ||
                          workspace_.jadx().state() == JadxRunner::State::Running ||
                          workspace_.search().running() || ImGui::GetIO().WantTextInput ||
                          mcp_->dispatcher().hasPending() || devices_.logcatRunning() ||
                          devices_.monitoring() || bundleJob_ != nullptr;
        if (busy) glfwPollEvents();
        else glfwWaitEventsTimeout(0.10);
        // ImGui answers input over a few frames (a tab selected by a click only
        // shows its contents on the next one). No event wakes those frames, so
        // without this each of them waits out the timeout above.
        constexpr int kSettleFrames = 8;
        if (!ImGui::GetCurrentContext()->InputEventsQueue.empty() || mcp_->dispatcher().hasPending())
            settleFrames_ = kSettleFrames;
        else if (settleFrames_ > 0)
            --settleFrames_;
        if (glfwGetWindowAttrib(window_, GLFW_ICONIFIED)) {
            // Minimised: no rendering, but MCP clients and background work
            // keep being served.
            mcp_->pump();
            scriptPanel_->pollOutput();
            workspace_.update();
            pollBundleJob();
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            continue;
        }
        frame();
        if (!openOnStart_.empty()) {  // after the first frame: the window shows before the work starts
            std::vector<std::string> paths = std::move(openOnStart_);
            openOnStart_.clear();
            std::vector<std::string> apks;
            for (const std::string& p : paths) {
                std::string ext = pathutil::toUtf8(fs::path(pathutil::fromUtf8(p)).extension());
                for (char& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                if (ext == ".apkspy") openProject(p);
                else apks.push_back(p);
            }
            if (!apks.empty()) addApkPaths(apks);
        }
    }
    return 0;
}

void Application::rebuildFonts() {
    ImGuiIO& io = ImGui::GetIO();
    io.Fonts->Clear();
    Theme::loadFonts(io, contentScale_ * uiZoom_, fullCjkFonts_);
    Theme::scaleStyle(contentScale_ * uiZoom_);
    ImGui_ImplOpenGL3_DestroyFontsTexture();
    ImGui_ImplOpenGL3_CreateFontsTexture();
    fontBuildDataPending_ = true;
}

void Application::setZoom(float zoom) {
    // Snap to 10% steps so repeated zooming returns to round sizes.
    pendingZoom_ = std::clamp(std::round(zoom * 10.f) / 10.f, 0.6f, 2.0f);
    zoomRequestedAt_ = glfwGetTime();
}

void Application::frame() {
    if (inFrame_) return;
    inFrame_ = true;
    const double frameStart = prof::on() ? prof::ms() : 0.0;

    // Tell the panels which ABIs the selected device runs.
    {
        Workspace::DeviceAbiState state;
        const std::string serial = devices_.selected();
        if (!serial.empty()) {
            const DeviceService::DeviceInfo info = devices_.deviceInfo(serial);
            state.label = (info.model.empty() ? serial : info.model + " [" + serial + "]");
            if (info.loaded) state.abis = info.abis;
        }
        workspace_.setDeviceAbis(std::move(state));
    }

    // Follow the system light / dark setting (polled twice a second: the registry read is cheap).
    if (glfwGetTime() - lastSystemThemeCheck_ > 0.5) {
        lastSystemThemeCheck_ = glfwGetTime();
        if (settings_.getBool(Settings::kFollowSystemTheme, false) && !settingsDialog_.isOpen()) {
            const char* want = systemtheme::presetFor(systemtheme::prefersDark());
            if (*want && Theme::currentId() != want) Theme::setPreset(want);
        }
    }

    // DPI or zoom change: rebuild the font atlas and rescale the style
    // before anything renders with them (the atlas is locked mid-frame).
    bool rebuild = false;
    if (pendingContentScale_ > 0.f) {
        if (std::fabs(pendingContentScale_ - contentScale_) > 0.01f) {
            contentScale_ = pendingContentScale_;
            rebuild = true;
        }
        pendingContentScale_ = 0.f;
    }
    // A rebuild takes ~100 ms, so a run of wheel steps becomes one rebuild.
    if (pendingZoom_ > 0.f && glfwGetTime() - zoomRequestedAt_ >= 0.12) {
        if (std::fabs(pendingZoom_ - uiZoom_) > 0.001f) {
            uiZoom_ = pendingZoom_;
            rebuild = true;
        }
        pendingZoom_ = 0.f;
    }
    if (rebuild) rebuildFonts();

    mcp_->pump();  // MCP tool calls run here, on the thread that owns the workspace
    scriptPanel_->pollOutput();
    editor_->sweep();  // a closed tab's audio / video stops even when the editor is hidden
    if (workspace_.takeRevealShow()) showPanel("Explorer");
    if (workspace_.hasComparerRequest() && !comparerShown_) {  // the Traffic panel takes it once it is drawn
        comparerShown_ = true;
        showPanel("Traffic");
    } else if (!workspace_.hasComparerRequest()) {
        comparerShown_ = false;
    }
    if (std::string text; workspace_.takeDecoderRequest(text) && decoder_) {
        decoder_->setInput(std::move(text));
        showPanel("Decoder");
    }
    workspace_.update();
    pollBundleJob();
    ImGui_ImplOpenGL3_NewFrame();  // creates the font texture on the first frame
    if (fontBuildDataPending_) {
        // The texture is on the GPU now: drop the atlas' CPU copies.
        fontBuildDataPending_ = false;
        Theme::releaseFontBuildData(ImGui::GetIO());
    }
    ImGui_ImplGlfw_NewFrame();
    ImGui::NewFrame();

    ImGuiIO& io = ImGui::GetIO();
    // Global shortcuts (Settings > Keyboard changes them): the chords come from shortcuts_.
    if (!settingsDialog_.capturingShortcut() && (!io.WantTextInput || io.KeyCtrl || io.KeyAlt)) {  // a bare chord never fires while typing
        using shortcuts::pressed;
        if (pressed(shortcuts_.chord("open-project"))) requestAction(PendingAction::OpenProject);
        // VS Code keys: quick open, commands, find in project, terminal.
        if (pressed(shortcuts_.chord("quick-open"))) palette_->open("");
        if (pressed(shortcuts_.chord("command-palette"))) palette_->open(">");
        if (pressed(shortcuts_.chord("find-in-project")) && showPanel("Search") && searchPanel_) searchPanel_->focusQuery();
        if (pressed(shortcuts_.chord("toggle-terminal"))) toggleTerminal();
        if (pressed(shortcuts_.chord("toggle-drawer"))) toggleDrawer();
        if (pressed(shortcuts_.chord("new-terminal"))) newTerminal();
        if (pressed(shortcuts_.chord("save-project"))) saveRequested_ = true;
        if (pressed(shortcuts_.chord("settings"))) settingsRequested_ = true;
        // Back/Forward (M2) and mouse buttons 4/5.
        if (pressed(shortcuts_.chord("nav-back"))) workspace_.navBack();
        if (pressed(shortcuts_.chord("nav-forward"))) workspace_.navForward();
    }
    if (ImGui::IsMouseClicked(3)) workspace_.navBack();
    if (ImGui::IsMouseClicked(4)) workspace_.navForward();
    debuggerPanel_->processShortcuts();  // the debugger keys while a debug session is attached
    if (!settingsDialog_.capturingShortcut()) {
        // Workspace switching and zoom (Settings > Keyboard, View). Zoom repeats, and takes Ctrl++ with Shift.
        for (int i = 0; i < static_cast<int>(perspectives_.size()) && i < 9; ++i)
            if (shortcuts::pressed(workspaceAction(i).c_str())) pendingPerspective_ = i;
        if (shortcuts::pressed("zoom-in", true, true)) setZoom(zoomTarget() + 0.1f);
        if (shortcuts::pressed("zoom-out", true, true)) setZoom(zoomTarget() - 0.1f);
        if (shortcuts::pressed("zoom-reset", false, true)) setZoom(1.f);
    }
    // Ctrl+mouse wheel zooms too.
    if (io.KeyCtrl && !io.KeyAlt && io.MouseWheel != 0.f) setZoom(zoomTarget() + (io.MouseWheel > 0.f ? 0.1f : -0.1f));

    updateTitle();
    if (titleBar_) titleBar_->render();
    else drawMenuBar();
    // A file opened from a workspace without an editor needs one.
    if (workspace_.hasFocusRequest() && pendingPerspective_ < 0 && !perspectives_[static_cast<size_t>(activePerspective_)].shows("Editor"))
        showPanel("Editor");
    // Nothing open: the window is the welcome page alone, as in VS Code. Asking for a
    // panel or a workspace (Terminal, Find, Ctrl+1..5, View menu) shows the workbench.
    const bool empty = !project_.isOpen() && workspace_.roots().empty() && workspace_.documents().empty();
    if (!empty) hadContent_ = true;
    else if (hadContent_) hadContent_ = false, workbench_ = false;  // project closed: back to the welcome page
    if (pendingPerspective_ >= 0 || !pendingFocusPanel_.empty()) workbench_ = true;
    welcomeOnly_ = empty && !workbench_;
    drawDockHost();
    Perspective& perspective = perspectives_[static_cast<size_t>(activePerspective_)];
    if (welcomeOnly_) {
        // (drawn by drawDockHost, inside its window: a separate window would sit under it)
        // A link asked for a panel or workspace: show the workbench from the next frame
        // (the request is still pending then: it is applied once the windows exist).
        if (pendingPerspective_ >= 0 || !pendingFocusPanel_.empty()) {
            workbench_ = true;
            glfwPostEmptyEvent();
        }
    } else {
        for (auto& panel : panels_)
            if (perspective.shows(panel->title())) panel->render(perspective.windowName(panel->title()));
    }
    // The windows exist only once the workbench shows (not under the welcome page): wait for them.
    if (!pendingTabs_.empty() && !welcomeOnly_ && --pendingTabsDelay_ <= 0) {
        for (const std::string& name : pendingTabs_)
            if (ImGuiWindow const* window = ImGui::FindWindowByName(name.c_str()))
                if (window->DockNode && window->DockNode->TabBar) window->DockNode->TabBar->NextSelectedTabId = window->TabId;
        ImGui::SetWindowFocus(pendingTabs_.back().c_str());  // listed last: the workspace's main tool
        pendingTabs_.clear();
    }
    // Waits for a pending switch: the target window does not exist yet.
    if (!pendingReveal_.empty() && pendingPerspective_ < 0 && !welcomeOnly_) {
        for (const std::string& title : pendingReveal_) {
            if (!perspective.shows(title)) continue;
            ImGuiWindow* w = ImGui::FindWindowByName(perspective.windowName(title).c_str());
            if (w && w->DockNode && w->DockNode->TabBar) w->DockNode->TabBar->NextSelectedTabId = w->TabId;
        }
        pendingReveal_.clear();
    }
    if (!pendingFocusPanel_.empty() && pendingPerspective_ < 0 && !welcomeOnly_) {
        ImGui::SetWindowFocus(perspective.windowName(pendingFocusPanel_).c_str());
        pendingFocusPanel_.clear();
    }
    if (pendingPerspective_ >= 0 || !pendingTabs_.empty()) glfwPostEmptyEvent();  // no waiting for the next wake-up

    // Requested actions ----------------------------------------------------
    if (saveRequested_) {
        saveRequested_ = false;
        saveProject();
    }
    if (addApkRequested_) {
        addApkRequested_ = false;
        apkBrowser_.open(FileBrowser::Mode::OpenApkMulti);
    }

    // Modal file browsers ---------------------------------------------------
    std::string picked;
    if (projOpenBrowser_.render(), projOpenBrowser_.takeAccepted(picked))
        openProject(picked);
    if (projSaveBrowser_.render(), projSaveBrowser_.takeAccepted(picked)) {
        if (saveProjectAs(picked) && pendingAction_ != PendingAction::None) {
            PendingAction const action = pendingAction_;
            pendingAction_ = PendingAction::None;
            performAction(action, pendingOpenPath_);
        }
        saveAsPending_ = false;
    }
    // The pending action is cancelled when the Save-As dialog is closed
    // without saving.
    if (saveAsPending_ && !projSaveBrowser_.isOpen()) {
        saveAsPending_ = false;
        pendingAction_ = PendingAction::None;
    }
    std::vector<std::string> apks;
    if (apkBrowser_.render(), apkBrowser_.takeAcceptedMulti(apks)) addApkPaths(apks);

    if (settingsRequested_) {
        settingsRequested_ = false;
        settingsDialog_.open();
    }
    if (settingsDialog_.render()) saveSettings();

    drawWindowBorder();

    palette_->draw();
    drawLoadingOverlay();
    ImGui::Render();
    int w = 0, h = 0;
    glfwGetFramebufferSize(window_, &w, &h);
    glViewport(0, 0, w, h);
    glClearColor(0.12f, 0.12f, 0.12f, 1.f);
    glClear(GL_COLOR_BUFFER_BIT);
    ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
    glfwSwapBuffers(window_);
    inFrame_ = false;
    if (prof::on()) {  // the first frames, and every frame whose own work is slow enough to be felt
        static int frames = 0;
        const double took = prof::ms() - frameStart;
        if (++frames <= 3) prof::mark("frame " + std::to_string(frames) + " shown (" + std::to_string(static_cast<int>(took)) + " ms)");
        else if (took > 50) prof::mark("slow frame: " + std::to_string(static_cast<int>(took)) + " ms");
    }
}

// ---------------------------------------------------------------------------
// Project flows
// ---------------------------------------------------------------------------

// Edited files as stored in the project (live text of open tabs included).
static std::vector<ProjectEdit> collectEdits(Workspace& ws) {
    ws.refreshEdits();
    std::vector<ProjectEdit> out;
    for (const auto& r : ws.editRecords())
        if (r.current != r.original) out.push_back({r.kind, r.group, r.nodePath, r.display, r.original, r.current});
    return out;
}

static std::vector<Workspace::EditRecord> editsFromProject(const std::vector<ProjectEdit>& in) {
    std::vector<Workspace::EditRecord> out;
    for (const ProjectEdit& e : in) out.push_back({e.group, e.kind, e.nodePath, e.display, e.original, e.current});
    return out;
}

bool Application::projectHasUnsavedChanges() const {
    // Edited documents are part of the project (annotations).
    for (const auto& doc : workspace_.documents())
        if (doc->isDirty()) return true;
    if (workspace_.annotations().version() != savedAnnotations_) return true;  // bookmarks and comments
    if (workspace_.editsVersion() != savedEdits_) return true;                 // edited files tracked or reverted
    // The open APK set must match the project. Entries whose file is
    // missing from disk are unresolved: they stay in the project (and in
    // the saved file) and are excluded here, so a missing APK neither
    // flags the project as dirty forever nor gets dropped by a save.
    std::vector<Root*> const apks = workspace_.apkRoots();
    size_t resolved = 0;
    std::error_code ec;
    for (const ProjectApk& apk : project_.apks()) {
        if (!fs::exists(pathutil::fromUtf8(apk.path), ec)) continue;
        ++resolved;
        const Root* match = nullptr;
        for (const Root* r : apks)
            if (r->apkPath == apk.path) {
                match = r;
                break;
            }
        if (!match || match->title != apk.group) return true;
    }
    if (apks.size() != resolved) return true;  // added or removed an APK
    // Permanently opened tabs must match the saved session.
    std::vector<Project::Tab> tabs = collectTabs(workspace_);
    const std::vector<Project::Tab>& saved = project_.tabs();
    if (tabs.size() != saved.size()) return true;
    for (size_t i = 0; i < tabs.size(); ++i)
        if (tabs[i].rootKind != saved[i].rootKind || tabs[i].group != saved[i].group ||
            tabs[i].path != saved[i].path)
            return true;
    return false;
}

void Application::requestAction(PendingAction action, const std::string& path) {
    if (!project_.isOpen() || !projectHasUnsavedChanges()) {
        performAction(action, path);
        return;
    }
    pendingAction_ = action;
    pendingOpenPath_ = path;
}

void Application::performAction(PendingAction action, const std::string& path) {
    switch (action) {
    case PendingAction::NewProject:
        workspace_.closeAll();
        savedAnnotations_ = workspace_.annotations().version();
    savedEdits_ = workspace_.editsVersion();
        project_.reset();
        workspace_.log("New project created");
        break;
    case PendingAction::OpenProject:
        if (path.empty()) projOpenBrowser_.open(FileBrowser::Mode::OpenProject);
        else openProject(path);
        break;
    case PendingAction::CloseProject:
        workspace_.closeAll();
        savedAnnotations_ = workspace_.annotations().version();
    savedEdits_ = workspace_.editsVersion();
        project_.close();
        workspace_.log("Project closed");
        break;
    case PendingAction::Exit:
        glfwSetWindowShouldClose(window_, GLFW_TRUE);
        break;
    case PendingAction::None:
        break;
    }
}

void Application::drawProjectConfirm() {
    if (pendingAction_ == PendingAction::None || saveAsPending_) return;
    if (!ImGui::IsPopupOpen("Save project changes?")) ImGui::OpenPopup("Save project changes?");
    if (!ImGui::BeginPopupModal("Save project changes?", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;
    ImGui::Text("The project has unsaved changes.");
    ImGui::Spacing();
    if (ui::dialogButton("Save")) {
        ImGui::CloseCurrentPopup();
        if (project_.hasPath()) {
            if (saveProject()) {
                PendingAction const action = pendingAction_;
                pendingAction_ = PendingAction::None;
                performAction(action, pendingOpenPath_);
            }
        } else {
            // No location yet: ask for one, then run the pending action.
            projSaveBrowser_.setDefaultName(project_.name());
            projSaveBrowser_.open(FileBrowser::Mode::SaveProject);
            saveAsPending_ = true;
        }
    }
    ImGui::SameLine();
    if (ui::dialogButton("Don't Save")) {
        ImGui::CloseCurrentPopup();
        PendingAction const action = pendingAction_;
        pendingAction_ = PendingAction::None;
        performAction(action, pendingOpenPath_);
    }
    ImGui::SameLine();
    if (ui::dialogButton("Cancel")) {
        ImGui::CloseCurrentPopup();
        pendingAction_ = PendingAction::None;
        pendingOpenPath_.clear();
    }
    ImGui::EndPopup();
}

bool Application::saveProject() {
    if (!project_.isOpen()) return false;
    if (!project_.hasPath()) {
        projSaveBrowser_.setDefaultName(project_.name());
        projSaveBrowser_.open(FileBrowser::Mode::SaveProject);
        saveAsPending_ = true;
        return false;
    }
    // Persist the annotations first: edited decompiled files are written to
    // disk so the project snapshot is consistent.
    for (auto& doc : workspace_.documents())
        if (doc->isDirty() && doc->canEdit() && !doc->save())
            workspace_.log("Could not save " + doc->title());
    project_.setApks(collectApks(workspace_, project_));
    project_.setTabs(collectTabs(workspace_));
    project_.setAnnotations(workspace_.annotations().all());
    project_.setEdits(collectEdits(workspace_));
    if (!project_.save(project_.path())) {
        workspace_.log("Could not save the project - see the Output panel");
        return false;
    }
    savedAnnotations_ = workspace_.annotations().version();
    savedEdits_ = workspace_.editsVersion();
    addRecent(project_.path());
    saveSettings();
    workspace_.log("Project saved: " + project_.path());
    return true;
}

bool Application::saveProjectAs(const std::string& path) {
    project_.setApks(collectApks(workspace_, project_));
    project_.setTabs(collectTabs(workspace_));
    project_.setAnnotations(workspace_.annotations().all());
    project_.setEdits(collectEdits(workspace_));
    if (!project_.save(path)) {
        workspace_.log("Could not save the project - see the Output panel");
        return false;
    }
    savedAnnotations_ = workspace_.annotations().version();
    savedEdits_ = workspace_.editsVersion();
    addRecent(project_.path());
    saveSettings();
    workspace_.log("Project saved: " + project_.path());
    return true;
}

bool Application::openProject(const std::string& path) {
    Project loaded;
    if (!loaded.load(path)) {
        workspace_.log("Not a valid ApkSpy project: " + path);
        return false;
    }
    workspace_.closeAll();
    project_ = std::move(loaded);
    workspace_.annotations().replaceAll(project_.annotations());
    workspace_.replaceEdits(editsFromProject(project_.edits()));
    savedAnnotations_ = workspace_.annotations().version();
    savedEdits_ = workspace_.editsVersion();
    // Queued first: addApk opens the tabs of each APK as its trees attach.
    std::vector<PendingTab> pending;
    for (const Project::Tab& tab : project_.tabs()) {
        PendingTab p;
        p.rootKind = tab.rootKind;
        p.group = tab.group;
        p.path = tab.path;
        pending.push_back(std::move(p));
    }
    workspace_.setPendingTabs(std::move(pending));
    // Reopen every APK. The jadx output directory is derived from each APK
    // itself; a jadxOut key inside the project file is never trusted.
    // Missing files are reported and their entries stay in the project.
    for (const ProjectApk& apk : project_.apks()) {
        std::error_code ec;
        std::string apkPath = apk.path;
        if (!fs::exists(pathutil::fromUtf8(apkPath), ec) && !apk.bundle.empty() && fs::exists(pathutil::fromUtf8(apk.bundle), ec)) {
            // Made from a bundle, and gone from the cache: make it again (the same file name comes back).
            const bundle::Result r = bundle::extract(apk.bundle, Workspace::jadxCacheRoot() + "/bundles");
            const std::string name = pathutil::toUtf8(fs::path(pathutil::fromUtf8(apkPath)).filename());
            for (const auto& e : r.apks)
                if (pathutil::toUtf8(fs::path(pathutil::fromUtf8(e.path)).filename()) == name) apkPath = e.path;
            if (r.ok()) workspace_.log("Rebuilt " + name + " from " + apk.bundle);
        }
        if (!fs::exists(pathutil::fromUtf8(apkPath), ec)) {
            workspace_.log("Missing APK file: " + apk.path + (apk.bundle.empty() ? std::string() : " (bundle " + apk.bundle + ")"));
            continue;
        }
        workspace_.addApk(apkPath, apk.group);
    }
    addRecent(path);
    saveSettings();
    return true;
}

void Application::addApkPaths(const std::vector<std::string>& requested) {
    if (!project_.isOpen()) project_.reset();
    if (bundleJob_) {  // one open at a time, in the order asked
        openQueue_.push_back(requested);
        return;
    }
    // Bundles are turned into APKs (bundle::extract): an .xapk / .apks / .apkm into one APK, its base with every
    // split merged in; an .aab into one APK per module. The project remembers the bundle the APK came from.
    auto job = std::make_unique<BundleJob>();
    for (const std::string& path : requested)
        if (bundle::isBundle(path)) job->bundles.push_back(path);
    if (job->bundles.empty()) {
        std::vector<std::pair<std::string, std::string>> paths;
        for (const std::string& path : requested) paths.emplace_back(path, std::string());
        addOpenedApks(paths);
        return;
    }
    job->requested = requested;
    job->results.resize(job->bundles.size());
    job->startedAt = glfwGetTime();
    prof::mark("open: bundle merge started");
    BundleJob* j = job.get();
    job->worker = std::thread([j, dest = Workspace::jadxCacheRoot() + "/bundles"] {
        for (size_t i = 0; i < j->bundles.size(); ++i) {
            j->results[i] = bundle::extract(j->bundles[i], dest);
            j->finished = i + 1;
        }
        j->done = true;
        glfwPostEmptyEvent();  // wake the UI thread
    });
    bundleJob_ = std::move(job);
}

void Application::pollBundleJob() {
    if (!bundleJob_ || !bundleJob_->done.load()) return;
    std::unique_ptr<BundleJob> job = std::move(bundleJob_);
    job->worker.join();
    prof::mark("open: bundle merge finished");
    std::vector<std::pair<std::string, std::string>> paths;  // APK, the bundle it came from ("" if none)
    size_t next = 0;
    for (const std::string& path : job->requested) {
        if (!bundle::isBundle(path)) {
            paths.emplace_back(path, std::string());
            continue;
        }
        const bundle::Result& r = job->results[next++];
        if (!r.ok()) {
            workspace_.log("Cannot open bundle " + path + ": " + r.error);
            continue;
        }
        for (const auto& e : r.apks) paths.emplace_back(e.path, pathutil::normalize(path));
        std::string what = r.merged ? std::to_string(r.merged) + " split(s) merged into the base APK"
                                    : std::to_string(r.apks.size()) + " APK(s)";
        if (r.skipped) what += ", " + std::to_string(r.skipped) + " module(s) without code skipped";
        workspace_.log("Opened bundle " + path + ": " + what);
        if (!r.summary.empty()) workspace_.log("  " + r.summary);
        for (const std::string& note : r.notes) workspace_.log("  " + note);
    }
    addOpenedApks(paths);
    saveSettings();
    if (!openQueue_.empty()) {
        std::vector<std::string> queued = std::move(openQueue_.front());
        openQueue_.erase(openQueue_.begin());
        addApkPaths(queued);
    }
}

void Application::addOpenedApks(const std::vector<std::pair<std::string, std::string>>& paths) {
    if (!project_.isOpen()) project_.reset();
    for (const auto& [path, source] : paths) {
        std::string const group = project_.uniqueGroupName(
            pathutil::toUtf8(fs::path(pathutil::fromUtf8(path)).stem()));
        prof::mark("open: addApk " + group);
        if (!workspace_.addApk(path, group)) continue;
        prof::mark("open: addApk returned");
        project_.addApk(pathutil::normalize(path), group, source);
    }
}

// The loading screen while bundles are merged: a modal card over the dimmed window (so nothing changes the
// project underneath), with a spinner, what is being opened and an indeterminate bar. Shown only once the work
// has taken a moment: reopening a bundle merged before takes milliseconds and must not flash a dialog.
void Application::drawLoadingOverlay() {
    static const char* kId = "##apkspy-loading";
    if (!bundleJob_) {
        if (loadingShown_) {
            loadingShown_ = false;
            if (ImGui::BeginPopupModal(kId, nullptr, ImGuiWindowFlags_NoTitleBar)) {
                ImGui::CloseCurrentPopup();
                ImGui::EndPopup();
            }
        }
        return;
    }
    const BundleJob& job = *bundleJob_;
    const double elapsed = glfwGetTime() - job.startedAt;
    if (elapsed < 0.2 && !loadingShown_) return;
    loadingShown_ = true;
    if (!ImGui::IsPopupOpen(kId)) ImGui::OpenPopup(kId);
    const float em = ImGui::GetFontSize();
    ImGui::SetNextWindowPos(ImGui::GetMainViewport()->GetCenter(), ImGuiCond_Always, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(ImVec2(em * 26.f, 0.f), ImGuiCond_Always);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(em * 1.25f, em * 1.1f));
    const bool open = ImGui::BeginPopupModal(kId, nullptr, ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                                                               ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoSavedSettings);
    ImGui::PopStyleVar();
    if (!open) return;
    const size_t total = job.bundles.size();
    const size_t done = std::min(job.finished.load(), total - 1);
    std::string name = pathutil::toUtf8(fs::path(pathutil::fromUtf8(job.bundles[done])).filename());
    if (name.size() > 44) {  // APKMirror names run to 100 characters: keep the start (the app) and the extension
        size_t cut = 30;
        while (cut > 0 && (static_cast<unsigned char>(name[cut]) & 0xC0) == 0x80) --cut;  // not inside a UTF-8 character
        name = name.substr(0, cut) + "..." + name.substr(name.size() - 10);
    }

    // Spinner: an arc turning at a steady pace, in the accent colour.
    const float r = em * 0.62f;
    const ImVec2 at = ImGui::GetCursorScreenPos();
    const ImVec2 centre(at.x + r, at.y + r + em * 0.1f);
    const float a = static_cast<float>(ImGui::GetTime()) * 5.5f;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddCircle(centre, r, ImGui::GetColorU32(ImGuiCol_Border), 32, r * 0.26f);
    dl->PathArcTo(centre, r, a, a + 1.9f, 20);
    dl->PathStroke(ImGui::GetColorU32(ImGuiCol_CheckMark), ImDrawFlags_None, r * 0.26f);
    ImGui::Dummy(ImVec2(r * 2.f + em * 0.2f, r * 2.f));
    ImGui::SameLine(0.f, em * 0.7f);
    ImGui::BeginGroup();
    ImGui::PushTextWrapPos(0.f);
    ImGui::TextUnformatted(("Opening " + name).c_str());
    std::string detail = "Merging the split APKs into one APK";
    if (total > 1) detail += " (" + std::to_string(done + 1) + " of " + std::to_string(total) + ")";
    ImGui::TextDisabled("%s", detail.c_str());
    ImGui::PopTextWrapPos();
    ImGui::EndGroup();
    ImGui::Dummy(ImVec2(0.f, em * 0.35f));
    ImGui::PushStyleColor(ImGuiCol_PlotHistogram, ImGui::GetStyleColorVec4(ImGuiCol_CheckMark));
    ImGui::ProgressBar(-1.0f * static_cast<float>(ImGui::GetTime()), ImVec2(-FLT_MIN, em * 0.3f), "");
    ImGui::PopStyleColor();
    if (elapsed >= 3.0) ImGui::TextDisabled("%d s", static_cast<int>(elapsed));
    ImGui::EndPopup();
}

void Application::addRecent(const std::string& path) {
    for (auto it = recents_.begin(); it != recents_.end(); ++it) {
        if (*it == path) {
            recents_.erase(it);
            break;
        }
    }
    recents_.insert(recents_.begin(), path);
    if (recents_.size() > 10) recents_.resize(10);
}

// ---------------------------------------------------------------------------
// Menus
// ---------------------------------------------------------------------------

void Application::drawFileMenu() {
    if (ImGui::MenuItem("New Project")) requestAction(PendingAction::NewProject);
    if (ImGui::MenuItem("Open Project...", shortcuts_.label("open-project").c_str())) requestAction(PendingAction::OpenProject);
    drawRecentProjects();
    ImGui::Separator();
    if (ImGui::MenuItem("Add APK(s) to Project...", nullptr, false, project_.isOpen())) addApkRequested_ = true;
    ImGui::Separator();
    if (ImGui::MenuItem("Save Project", shortcuts_.label("save-project").c_str(), false, project_.isOpen())) saveRequested_ = true;
    ImGui::Separator();
    if (ImGui::MenuItem("Close Project", nullptr, false, project_.isOpen()))
        requestAction(PendingAction::CloseProject);
    if (ImGui::MenuItem("Exit")) requestAction(PendingAction::Exit);
    ImGui::Separator();
    if (ImGui::MenuItem("Settings...", shortcuts_.label("settings").c_str())) settingsRequested_ = true;
}

void Application::drawRecentProjects() {
    if (ImGui::BeginMenu("Recent Projects")) {
        if (recents_.empty()) {
            ImGui::TextDisabled("No recent projects");
        } else {
            for (const std::string& path : recents_) {
                std::error_code ec;
                bool const exists = fs::exists(pathutil::fromUtf8(path), ec);
                const std::string label = pathutil::toUtf8(fs::path(pathutil::fromUtf8(path)).filename());
                if (ImGui::MenuItem(label.c_str(), nullptr, false, exists))
                    requestAction(PendingAction::OpenProject, path);
                if (exists && ImGui::IsItemHovered()) ImGui::SetTooltip("%s", path.c_str());
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Clear List")) {
                recents_.clear();
                saveSettings();
            }
        }
        ImGui::EndMenu();
    }
}

void Application::drawViewMenu() {
    for (int i = 0; i < static_cast<int>(perspectives_.size()); ++i) {
        const Perspective& p = perspectives_[static_cast<size_t>(i)];
        const std::string shortcut = i < 9 ? shortcuts_.label(workspaceAction(i)) : std::string();
        if (ImGui::MenuItem(p.name.c_str(), shortcut.c_str(), i == activePerspective_)) pendingPerspective_ = i;
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", p.description.c_str());
    }
    ImGui::Separator();
    if (ImGui::BeginMenu("Panels in this Workspace")) {
        Perspective& perspective = perspectives_[static_cast<size_t>(activePerspective_)];
        for (auto& panel : panels_)
            if (ImGui::MenuItem(panel->title().c_str(), nullptr, &perspective.visible[panel->title()])) workbench_ = true;
        ImGui::EndMenu();
    }
    {
        const Perspective& cur = perspectives_[static_cast<size_t>(activePerspective_)];
        if (!cur.drawer.empty() && ImGui::MenuItem("Tools Drawer", shortcuts_.label("toggle-drawer").c_str(), cur.drawerOpen())) toggleDrawer();
    }
    if (ImGui::MenuItem("Reset Workspace Layout")) resetLayout_ = true, workbench_ = true;
    ImGui::Separator();
    if (ImGui::MenuItem("Zoom In", shortcuts_.label("zoom-in").c_str())) setZoom(zoomTarget() + 0.1f);
    if (ImGui::MenuItem("Zoom Out", shortcuts_.label("zoom-out").c_str())) setZoom(zoomTarget() - 0.1f);
    char zoomLabel[48];
    std::snprintf(zoomLabel, sizeof zoomLabel, "Reset Zoom (%d%%)", static_cast<int>(std::lround(uiZoom_ * 100.f)));
    if (ImGui::MenuItem(zoomLabel, shortcuts_.label("zoom-reset").c_str())) setZoom(1.f);
}

void Application::drawNavigateMenu() {
    const Document* active = workspace_.activeDocument();
    const bool codeActive = active && active->mode() == Document::Mode::Code;
    if (ImGui::MenuItem("Back", shortcuts_.label("nav-back").c_str(), false, workspace_.canNavBack())) workspace_.navBack();
    if (ImGui::MenuItem("Forward", shortcuts_.label("nav-forward").c_str(), false, workspace_.canNavForward())) workspace_.navForward();
    ImGui::Separator();
    if (ImGui::MenuItem("Find in File...", shortcuts_.label("editor-find").c_str(), false, codeActive)) editor_->requestFind();
    if (ImGui::MenuItem("Find in Project...")) showPanel("Search");
    if (ImGui::MenuItem("Go to Line...", shortcuts_.label("editor-goto-line").c_str(), false, codeActive)) editor_->requestGoToLine();
    if (ImGui::MenuItem("Bookmarks")) showPanel("Bookmarks");
}

void Application::drawMenuBar() {
    if (!ImGui::BeginMainMenuBar()) return;
    if (ImGui::BeginMenu("File")) {
        drawFileMenu();
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("View")) {
        drawViewMenu();
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Navigate")) {
        drawNavigateMenu();
        ImGui::EndMenu();
    }
    ImGui::EndMainMenuBar();
}

void Application::updateTitle() {
    // The dirty check walks the documents and roots; run it only when the
    // workspace, the project or a document actually changed.
    const uint64_t version = workspace_.stateVersion() + Document::editSerial() + workspace_.annotations().version();
    if (version != dirtyCheckVersion_ || project_.epoch() != dirtyCheckEpoch_) {
        dirtyCheckVersion_ = version;
        dirtyCheckEpoch_ = project_.epoch();
        dirtyCheckResult_ = projectHasUnsavedChanges();
    }
    const std::string& workspaceName = perspectives_[static_cast<size_t>(activePerspective_)].name;
    std::string title = workspaceName + " - ApkSpy";
    if (project_.isOpen()) {
        title = project_.name();
        if (dirtyCheckResult_) title += " *";
        title += " - " + workspaceName + " - ApkSpy";
    }
    if (titleBar_) titleBar_->setTitle(title);
    if (title != windowTitle_) {
        windowTitle_ = title;
        glfwSetWindowTitle(window_, title.c_str());
    }
}

void Application::drawWindowBorder() {
    if (!titleBar_ || windowFrame_->maximized()) return;
    ImGuiViewport const* vp = ImGui::GetMainViewport();
    ImVec2 const max(vp->Pos.x + vp->Size.x, vp->Pos.y + vp->Size.y);
    ImGui::GetForegroundDrawList()->AddRect(vp->Pos, max, theme::u32(Col::Border));
}

void Application::drawDockHost() {
    ImGuiViewport const* vp = ImGui::GetMainViewport();
    ImVec2 hostPos = vp->WorkPos;
    ImVec2 hostSize = vp->WorkSize;
    if (titleBar_) {
        hostPos = ImVec2(vp->Pos.x, vp->Pos.y + titleBar_->height());
        hostSize = ImVec2(vp->Size.x, vp->Size.y - titleBar_->height());
    }
    if (resetAllLayouts_) {
        // Clearing the ini settings removes every dock tree; each default
        // layout is rebuilt when its workspace is first shown.
        ImGui::LoadIniSettingsFromMemory("");
        resetAllLayouts_ = false;
    }
    ImGui::SetNextWindowPos(hostPos);
    ImGui::SetNextWindowSize(hostSize);
    ImGui::SetNextWindowViewport(vp->ID);
    ImGuiWindowFlags const flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_NoResize |
                             ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoBringToFrontOnFocus |
                             ImGuiWindowFlags_NoNavFocus | ImGuiWindowFlags_NoDocking | ImGuiWindowFlags_NoBackground |
                             ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse;
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0.f, 0.f));
    ImGui::Begin("##dockhost", nullptr, flags);
    ImGui::PopStyleVar(3);
    if (pendingPerspective_ >= 0) {
        switchPerspective(pendingPerspective_);
        pendingPerspective_ = -1;
    }
    Perspective& active = perspectives_[static_cast<size_t>(activePerspective_)];
    const ImGuiID dockId = ImGui::GetID(active.dockName().c_str());
    if (resetLayout_) {
        std::vector<std::string> titles;
        for (const auto& panel : panels_) titles.push_back(panel->title());
        active.resetVisibility(titles);
        ImGui::DockBuilderRemoveNode(dockId);
        resetLayout_ = false;
    }
    if (!ImGui::DockBuilderGetNode(dockId)) buildLayout(active, dockId, ImGui::GetContentRegionAvail());
    // A panel alone in its dock needs no tab: the workspace already says what it is.
    const float statusHeight = std::round(ImGui::GetFontSize() * 1.45f);
    if (welcomeOnly_) {
        ImGui::DockSpace(dockId, ImVec2(0.f, 0.f), ImGuiDockNodeFlags_KeepAliveOnly);  // kept for later, not shown
        drawWelcomeScreen();
    } else {
        ImGui::DockSpace(dockId, ImVec2(0.f, -statusHeight), ImGuiDockNodeFlags_AutoHideTabBar);
        drawStatusBar();
    }
    // Hidden workspaces submit no windows: this keeps their dock trees intact.
    for (const Perspective& p : perspectives_) {
        const ImGuiID id = ImGui::GetID(p.dockName().c_str());
        if (id != dockId && ImGui::DockBuilderGetNode(id)) ImGui::DockSpace(id, ImVec2(0.f, 0.f), ImGuiDockNodeFlags_KeepAliveOnly);
    }
    drawProjectConfirm();  // popup needs a window context
    ImGui::End();
}

void Application::initPerspectives() {
    perspectives_ = {
        {"Code", "Browse the APK, read and search the sources", "Editor", {"Explorer", "Overview", "Editor", "Search", "Bookmarks", "Edits", "Output", "Terminal", "Decoder"}, {}},
        {"Analysis", "Classes, native code, graphs, strings and resources", "Analysis",
         {"Analysis", "Function", "Behavior", "Diff", "Decompiler", "Editor", "References", "Insights", "Bookmarks"}, {},
         {"Edits", "Repack", "Decoder"}},
        {"Debug", "Attach to a process: threads, stack, locals and logs", "Debugger", {"Devices", "Debugger", "Editor", "Logcat", "Frida", "Terminal"}, {}},
        {"Network", "Capture the app's traffic and map its API", "Traffic", {"Traffic", "Logcat", "Terminal", "Decoder"}, {}},
        {"Scripts", "Automate ApkSpy with Python", "Script", {"Script", "Output", "Terminal"}, {}},
        // Last, so the Ctrl+1.. shortcuts of the existing workspaces stay where they were.
        {"Security", "Find vulnerabilities, secrets and risky dependencies", "Security", {"Security", "Dependencies", "Editor", "Output"}, {}},
    };
    std::vector<std::string> titles;
    for (const auto& panel : panels_) titles.push_back(panel->title());
    for (Perspective& p : perspectives_) p.resetVisibility(titles);
}

bool Application::showPanel(const std::string& request) {
    // "reveal:<title>": select the panel's tab in its dock, leave focus alone
    // (e.g. the Decompiler beside a listing the user keeps typing in).
    if (request.rfind("reveal:", 0) == 0) {
        const std::string title = request.substr(7);
        const bool exists = std::any_of(panels_.begin(), panels_.end(), [&](const auto& p) { return p->title() == title; });
        if (exists) pendingReveal_.push_back(title);
        return exists;
    }
    const std::string& title = request;
    const bool known = std::any_of(panels_.begin(), panels_.end(), [&](const auto& p) { return p->title() == title; });
    if (!known) return false;
    const int current = pendingPerspective_ >= 0 ? pendingPerspective_ : activePerspective_;
    int target = current;
    if (Perspective& here = perspectives_[static_cast<size_t>(current)]; here.inDrawer(title) && !here.shows(title))
        here.setDrawer(true);  // a tool of this workspace: open its drawer rather than go to another workspace
    if (!perspectives_[static_cast<size_t>(current)].shows(title)) {
        target = -1;
        for (int i = 0; i < static_cast<int>(perspectives_.size()) && target < 0; ++i)
            if (perspectives_[static_cast<size_t>(i)].shows(title)) target = i;
        if (target < 0) {  // closed everywhere: bring it back here
            target = current;
            perspectives_[static_cast<size_t>(target)].visible[title] = true;
        }
    }
    if (target != activePerspective_) pendingPerspective_ = target;
    pendingFocusPanel_ = title;  // ImGui focus calls are only valid inside a frame
    return true;
}

void Application::switchPerspective(int index) {
    if (index == activePerspective_) return;
    activePerspective_ = index;
    // Otherwise ImGui focuses whichever window comes next, which also flips its dock tab.
    if (pendingFocusPanel_.empty()) pendingFocusPanel_ = perspectives_[static_cast<size_t>(index)].mainPanel;
    // Each workspace has its own editor tab bar: keep it on the current file.
    if (perspectives_[static_cast<size_t>(index)].shows("Editor") && !workspace_.hasFocusRequest())
        workspace_.requestFocus(workspace_.activeDocument());
}

// One line under the docks: the latest message (click for the full log) and what
// is running. It stands in for keeping Output open in every workspace.
void Application::drawStatusBar() {
    const float height = std::round(ImGui::GetFontSize() * 1.45f);
    const ImVec2 origin = ImGui::GetCursorScreenPos();
    const float width = ImGui::GetContentRegionAvail().x;
    const float pad = ImGui::GetFontSize() * 0.6f;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(origin, ImVec2(origin.x + width, origin.y + height), theme::u32(Col::StatusBar));

    std::string activity;
    const JadxRunner& jadx = workspace_.jadx();
    if (jadx.state() == JadxRunner::State::Running)
        activity = jadx.totalCount() > 0 ? "Decompiling " + std::to_string(jadx.processedCount()) + " / " + std::to_string(jadx.totalCount())
                                         : "Decompiling...";
    for (Root const* r : workspace_.apkRoots()) {
        const AnalysisService::Status st = workspace_.analysis().status(r->title);
        if (st.state != AnalysisService::State::Running) continue;
        activity += (activity.empty() ? "" : "   ") + std::string("Analyzing ") + std::to_string(st.done) + " / " + std::to_string(st.total);
    }
    // What used to need a look at another workspace: visible from everywhere.
    const auto addActivity = [&](const char* text) { activity += (activity.empty() ? "" : "   ") + std::string(text); };
    const DebugSession::State debugger = devices_.debugger().state();
    if (debugger == DebugSession::State::Suspended) addActivity("Debugger paused");
    else if (debugger == DebugSession::State::Running) addActivity("Debugger running");
    if (devices_.traffic().running()) addActivity("Capturing traffic");
    if (scriptPanel_->running()) addActivity("Script running");
    if (mcp_->http().running()) addActivity("MCP on");
    const float activityW = ImGui::CalcTextSize(activity.c_str()).x;
    const float textY = origin.y + (height - ImGui::GetTextLineHeight()) * 0.5f;
    if (!activity.empty())
        dl->AddText(ImVec2(origin.x + width - activityW - pad, textY), theme::u32(Col::Info), activity.c_str());

    // Workspace switcher, bottom left: the current workspace, click for the others.
    ImGui::SetCursorScreenPos(origin);
    const std::string current = ui::icon(Perspective::workspaceIcon(perspectives_[static_cast<size_t>(activePerspective_)].name),
                                         perspectives_[static_cast<size_t>(activePerspective_)].name.c_str());
    const float arrow = ImGui::GetFontSize() * 0.32f;  // drawn: the UI font has no triangle glyphs
    const float switchW = ImGui::CalcTextSize(current.c_str()).x + arrow * 2.f + pad * 3.f;
    const bool switchClicked = ImGui::InvisibleButton("##workspace", ImVec2(switchW, height));
    const bool switchHovered = ImGui::IsItemHovered();
    const bool switchOpen = ImGui::IsPopupOpen("##workspaces");
    dl->AddRectFilled(origin, ImVec2(origin.x + switchW, origin.y + height),
                      switchHovered || switchOpen ? theme::blend(Col::Accent, Col::TextOnAccent, 0.15f) : theme::u32(Col::Accent));
    dl->AddText(ImVec2(origin.x + pad, textY), theme::u32(Col::TextOnAccent), current.c_str());
    {
        const float cx = origin.x + switchW - pad - arrow, cy = origin.y + height * 0.5f;
        dl->AddTriangleFilled(ImVec2(cx - arrow, cy + arrow * 0.5f), ImVec2(cx + arrow, cy + arrow * 0.5f),
                              ImVec2(cx, cy - arrow * 0.6f), theme::u32(Col::TextOnAccent));
    }
    if (switchHovered && !switchOpen) ImGui::SetTooltip("Switch workspace (Ctrl+1 to Ctrl+%d)", static_cast<int>(perspectives_.size()));
    if (switchClicked) ImGui::OpenPopup("##workspaces");
    ImGui::SetNextWindowPos(origin, ImGuiCond_Appearing, ImVec2(0.f, 1.f));  // opens upward
    if (ImGui::BeginPopup("##workspaces")) {
        for (int i = 0; i < static_cast<int>(perspectives_.size()); ++i) {
            const Perspective& p = perspectives_[static_cast<size_t>(i)];
            const std::string shortcut = i < 9 ? shortcuts_.label(workspaceAction(i)) : std::string();
            if (ImGui::MenuItem(ui::icon(Perspective::workspaceIcon(p.name), p.name.c_str()).c_str(), shortcut.c_str(), i == activePerspective_))
                pendingPerspective_ = i;
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", p.description.c_str());
        }
        ImGui::EndPopup();
    }

    // The drawer of this workspace (Analysis: Edits, Repack, Decoder): open or closed from here, or Ctrl+J.
    float toolsW = 0.f;
    if (const Perspective& cur = perspectives_[static_cast<size_t>(activePerspective_)]; !cur.drawer.empty()) {
        const char* label = "Tools";
        toolsW = ImGui::CalcTextSize(label).x + pad * 2.f;
        const ImVec2 at(origin.x + switchW, origin.y);
        ImGui::SetCursorScreenPos(at);
        const bool toolsClicked = ImGui::InvisibleButton("##drawer", ImVec2(toolsW, height));
        const bool open = cur.drawerOpen(), hovered = ImGui::IsItemHovered();
        if (open || hovered)
            dl->AddRectFilled(at, ImVec2(at.x + toolsW, at.y + height), open ? theme::blend(Col::StatusBar, Col::Accent, 0.45f) : theme::blend(Col::StatusBar, Col::Accent, 0.2f));
        dl->AddText(ImVec2(at.x + pad, textY), theme::u32(Col::StatusBarText), label);
        if (hovered) {
            std::string tip;
            for (const std::string& t : cur.drawer) tip += (tip.empty() ? "" : ", ") + t;
            const std::string key = shortcuts_.label("toggle-drawer");
            ImGui::SetTooltip("%s the tools drawer: %s%s", open ? "Close" : "Open", tip.c_str(), key.empty() ? "" : ("  (" + key + ")").c_str());
        }
        if (toolsClicked) toggleDrawer();
    }
    const ImVec2 logOrigin(origin.x + switchW + toolsW, origin.y);
    ImGui::SetCursorScreenPos(logOrigin);
    const float logWidth = std::max(1.f, width - switchW - toolsW - activityW - pad * 3.f);
    const bool clicked = ImGui::InvisibleButton("##status", ImVec2(logWidth, height));
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Show or hide the log");
    const auto& lines = workspace_.logLines();
    if (!lines.empty()) {
        const LogSeverity severity = logsev::classify(lines.back());
        const ImU32 color = severity == LogSeverity::Error  ? theme::u32(Col::Error)
                            : severity == LogSeverity::Warn ? theme::u32(Col::Warning)
                                                            : theme::u32(Col::StatusBarText);
        dl->PushClipRect(logOrigin, ImVec2(logOrigin.x + logWidth, origin.y + height), true);
        dl->AddText(ImVec2(logOrigin.x + pad, textY), color, lines.back().c_str());
        dl->PopClipRect();
    }
    if (clicked) {
        Perspective& p = perspectives_[static_cast<size_t>(activePerspective_)];
        ImGuiWindow const* output = ImGui::FindWindowByName(p.windowName("Output").c_str());
        if (p.shows("Output") && output && GImGui->NavWindow == output) {
            p.visible["Output"] = false;
        } else {
            p.visible["Output"] = true;
            pendingFocusPanel_ = "Output";
        }
    }
}

void Application::buildLayout(const Perspective& p, unsigned int dockId, ImVec2 size) {
    ImGui::DockBuilderRemoveNode(dockId);
    ImGui::DockBuilderAddNode(dockId, ImGuiDockNodeFlags_DockSpace);
    ImGui::DockBuilderSetNodeSize(dockId, size);
    const auto dock = [&](const char* title, ImGuiID node) { ImGui::DockBuilderDockWindow(p.windowName(title).c_str(), node); };
    // The tabs a new layout opens on: applied once their windows exist.
    pendingTabs_.clear();
    pendingTabsDelay_ = 3;
    const auto select = [&](const char* title) { pendingTabs_.push_back(p.windowName(title)); };
    ImGuiID main = 0, side = 0, bottom = 0, rest = 0;
    // The main tool of each workspace takes the central area.
    if (p.name == "Analysis") {
        // Left to right, the way a symbol is read: the browser picks it, the code (decompiled, or the source in the
        // Editor) takes the centre, and beside it the views of that same symbol (listing / graph / calls, behaviour,
        // diff) over the context around it (references, insights, bookmarks). The tools (edits, repack, decoder)
        // sit in a drawer under the code that starts closed and opens with Ctrl+J or the status bar.
        side = ImGui::DockBuilderSplitNode(dockId, ImGuiDir_Left, 0.20f, nullptr, &rest);
        bottom = ImGui::DockBuilderSplitNode(rest, ImGuiDir_Down, 0.30f, nullptr, &rest);  // the drawer
        // The right column holds wide tables too (Insights' findings, the reference lists): not a sliver.
        ImGuiID const symbol = ImGui::DockBuilderSplitNode(rest, ImGuiDir_Right, 0.42f, nullptr, &main);
        ImGuiID context = 0;
        ImGuiID const views = ImGui::DockBuilderSplitNode(symbol, ImGuiDir_Up, 0.52f, nullptr, &context);
        dock("Analysis", side);
        dock("Decompiler", main);
        dock("Editor", main);
        dock("Function", views);
        dock("Behavior", views);
        dock("Diff", views);
        dock("References", context);
        dock("Insights", context);
        dock("Bookmarks", context);
        for (const std::string& t : p.drawer) dock(t.c_str(), bottom);
        select("Function"), select("References"), select("Decompiler");
    } else if (p.name == "Security") {
        // Findings in the centre, the code they point to on the right.
        ImGuiID const right = ImGui::DockBuilderSplitNode(dockId, ImGuiDir_Right, 0.40f, nullptr, &rest);
        bottom = ImGui::DockBuilderSplitNode(rest, ImGuiDir_Down, 0.22f, nullptr, &main);
        dock("Security", main);
        dock("Dependencies", main);
        dock("Editor", right);
        dock("Output", bottom);
        select("Security");
    } else if (p.name == "Debug") {
        side = ImGui::DockBuilderSplitNode(dockId, ImGuiDir_Left, 0.17f, nullptr, &rest);
        ImGuiID const editor = ImGui::DockBuilderSplitNode(rest, ImGuiDir_Right, 0.30f, nullptr, &rest);
        bottom = ImGui::DockBuilderSplitNode(rest, ImGuiDir_Down, 0.24f, nullptr, &main);
        dock("Devices", side);
        dock("Debugger", main);
        dock("Editor", editor);
        dock("Logcat", bottom);
        dock("Frida", bottom);
        dock("Terminal", bottom);
        select("Logcat"), select("Debugger");
    } else if (p.name == "Network") {
        bottom = ImGui::DockBuilderSplitNode(dockId, ImGuiDir_Down, 0.26f, nullptr, &main);
        dock("Traffic", main);
        dock("Logcat", bottom);
        dock("Terminal", bottom);
        dock("Decoder", bottom);
        select("Logcat"), select("Traffic");
    } else if (p.name == "Scripts") {
        bottom = ImGui::DockBuilderSplitNode(dockId, ImGuiDir_Down, 0.34f, nullptr, &main);
        dock("Script", main);
        dock("Output", bottom);
        dock("Terminal", bottom);
        select("Output"), select("Script");
    } else {
        // Explorer, Search (find in project) and Overview as sidebar tabs, as in VS Code.
        side = ImGui::DockBuilderSplitNode(dockId, ImGuiDir_Left, 0.20f, nullptr, &rest);
        bottom = ImGui::DockBuilderSplitNode(rest, ImGuiDir_Down, 0.25f, nullptr, &main);
        dock("Explorer", side), dock("Search", side), dock("Overview", side);
        dock("Editor", main);
        dock("Bookmarks", bottom), dock("Edits", bottom), dock("Output", bottom), dock("Terminal", bottom), dock("Decoder", bottom);
        select("Output"), select("Explorer"), select("Editor");
    }
    // Panels added later from the View menu start beside the streams.
    for (const auto& panel : panels_)
        if (std::find(p.defaultPanels.begin(), p.defaultPanels.end(), panel->title()) == p.defaultPanels.end())
            dock(panel->title().c_str(), bottom ? bottom : main);
    ImGui::DockBuilderFinish(dockId);
}

// ---------------------------------------------------------------------------
// Command palette, terminal and welcome page
// ---------------------------------------------------------------------------

std::string Application::projectFolder() const {
    if (project_.isOpen() && !project_.path().empty())
        return pathutil::toUtf8(pathutil::fromUtf8(project_.path()).parent_path());
    for (Root const* r : workspace_.apkRoots())
        if (!r->apkPath.empty()) return pathutil::toUtf8(pathutil::fromUtf8(r->apkPath).parent_path());
    return {};
}

void Application::toggleTerminal() {
    Perspective& p = perspectives_[static_cast<size_t>(activePerspective_)];
    ImGuiWindow const* window = ImGui::FindWindowByName(p.windowName("Terminal").c_str());
    // Focused terminal: hide it (as Ctrl+` does in VS Code); otherwise show and focus it.
    const bool focused = window && GImGui->NavWindow && GImGui->NavWindow->RootWindow == window;
    if (p.shows("Terminal") && focused) {
        p.visible["Terminal"] = false;
    } else {
        p.visible["Terminal"] = true;
        pendingFocusPanel_ = "Terminal";
    }
}

void Application::toggleDrawer() {
    Perspective& p = perspectives_[static_cast<size_t>(activePerspective_)];
    if (p.drawer.empty()) return;
    if (p.drawerOpen()) {
        for (const std::string& t : p.drawer) {  // the tab on top, to come back to it
            ImGuiWindow const* w = ImGui::FindWindowByName(p.windowName(t).c_str());
            if (p.shows(t) && w && w->DockNode && w->DockNode->TabBar && w->DockNode->TabBar->SelectedTabId == w->TabId) drawerLast_ = t;
        }
        p.setDrawer(false);
        return;
    }
    p.setDrawer(true);
    pendingFocusPanel_ = p.inDrawer(drawerLast_) ? drawerLast_ : p.drawer.front();
}

// Ctrl+Shift+`: another shell, in a new tab of the Terminal panel (as in VS Code).
void Application::newTerminal() {
    terminal_->newTerminal();
    perspectives_[static_cast<size_t>(activePerspective_)].visible["Terminal"] = true;
    pendingFocusPanel_ = "Terminal";
}

std::vector<CommandPalette::Command> Application::paletteCommands() {
    std::vector<CommandPalette::Command> c;
    const auto add = [&](std::string name, std::string keys, const char* icon, std::function<void()> run) {
        c.push_back({std::move(name), std::move(keys), icon, std::move(run)});
    };
    for (int i = 0; i < static_cast<int>(perspectives_.size()); ++i)
        add("Workspace: " + perspectives_[static_cast<size_t>(i)].name, i < 9 ? shortcuts_.label(workspaceAction(i)) : std::string(), Perspective::workspaceIcon(perspectives_[static_cast<size_t>(i)].name),
            [this, i] { pendingPerspective_ = i; });
    add("Go to File...", shortcuts_.label("quick-open"), icons::FILE, [this] { palette_->open(""); });
    add("Go to Class...", "", icons::CODE, [this] { palette_->open("@"); });
    add("Go to Line...", shortcuts_.label("editor-goto-line"), icons::LIST, [this] { palette_->open(":"); });
    add("Find in Files", "", icons::SEARCH, [this] { showPanel("Search"); });
    add("Find in File", shortcuts_.label("editor-find"), icons::SEARCH, [this] { editor_->requestFind(); });
    add("Navigate Back", shortcuts_.label("nav-back"), icons::BACK, [this] { workspace_.navBack(); });
    add("Navigate Forward", shortcuts_.label("nav-forward"), icons::FORWARD, [this] { workspace_.navForward(); });
    add("Terminal: Toggle", "Ctrl+`", icons::TERMINAL, [this] { toggleTerminal(); });
    add("Terminal: New Terminal", shortcuts_.label("new-terminal"), icons::ADD, [this] { newTerminal(); });
    add("Terminal: Restart Shell", "", icons::REFRESH, [this] { terminal_->restart(); showPanel("Terminal"); });
    add("Terminal: Kill Terminal", "", icons::TRASH, [this] { terminal_->killActive(); });
    add("File: Open Project...", shortcuts_.label("open-project"), icons::FOLDER_OPEN, [this] { requestAction(PendingAction::OpenProject); });
    add("File: New Project", "", icons::ADD, [this] { requestAction(PendingAction::NewProject); });
    add("File: Add APK to Project...", "", icons::PACKAGE, [this] { addApkRequested_ = true; });
    add("File: Save Project", shortcuts_.label("save-project"), icons::SAVE, [this] { saveRequested_ = true; });
    add("File: Close Project", "", icons::CLOSE, [this] { requestAction(PendingAction::CloseProject); });
    add("Preferences: Settings", shortcuts_.label("settings"), icons::SETTINGS, [this] { settingsRequested_ = true; });
    add("View: Reset Workspace Layout", "", icons::REFRESH, [this] { resetLayout_ = true; });
    add("View: Toggle Tools Drawer (Analysis: Edits, Repack, Decoder)", shortcuts_.label("toggle-drawer"), icons::CONVERT, [this] { toggleDrawer(); });
    add("View: Zoom In", shortcuts_.label("zoom-in"), nullptr, [this] { setZoom(zoomTarget() + 0.1f); });
    add("View: Zoom Out", shortcuts_.label("zoom-out"), nullptr, [this] { setZoom(zoomTarget() - 0.1f); });
    add("View: Reset Zoom", shortcuts_.label("zoom-reset"), nullptr, [this] { setZoom(1.f); });
    for (const auto& panel : panels_) {
        const std::string title = panel->title();
        add("View: Show " + title, "", Perspective::panelIcon(title), [this, title] { showPanel(title); });
    }
    return c;
}

// The welcome page filling the dock host (below the title bar) while nothing is open.
void Application::drawWelcomeScreen() {
    ImGui::SetCursorPos(ImVec2(0.f, 0.f));
    ImGui::PushStyleColor(ImGuiCol_ChildBg, Theme::editorBackground());
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImGui::GetStyle().FramePadding);
    ImGui::BeginChild("##welcome", ImVec2(0.f, 0.f), ImGuiChildFlags_AlwaysUseWindowPadding);
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
    drawWelcome();
    ImGui::EndChild();
}

void Application::drawWelcome() {
    // Centred both ways on its size from the last frame (the first frame guesses).
    const ImVec2 avail = ImGui::GetContentRegionAvail();
    const ImVec2 size = welcomeSize_.x > 0.f ? welcomeSize_ : ImVec2(ui::em(24.f), ui::em(20.f));
    ImGui::SetCursorPos(ImVec2(ImGui::GetCursorPosX() + std::max(0.f, (avail.x - size.x) * 0.5f),
                               ImGui::GetCursorPosY() + std::max(0.f, (avail.y - size.y) * 0.5f)));
    ImGui::BeginGroup();
    ImGui::PushFont(nullptr);
    ImGui::SetWindowFontScale(1.8f);
    ImGui::TextUnformatted("ApkSpy");
    ImGui::SetWindowFontScale(1.f);
    ImGui::PopFont();
    ImGui::TextDisabled("Android reverse engineering");
    ImGui::Dummy(ImVec2(0, ui::em(1.f)));

    const auto link = [](const char* icon, const char* text, const char* keys) {
        const bool clicked = ImGui::Selectable(ui::icon(icon, text).c_str(), false, ImGuiSelectableFlags_None,
                                               ImVec2(ui::em(16.f), 0));
        if (keys && *keys) {
            ImGui::SameLine(ui::em(17.f));
            ImGui::TextDisabled("%s", keys);
        }
        return clicked;
    };
    ImGui::TextColored(theme::vec(Col::Info), "Start");
    if (link(icons::PACKAGE, "Open an APK...", nullptr)) addApkRequested_ = true;
    if (link(icons::FOLDER_OPEN, "Open Project...", shortcuts_.label("open-project").c_str())) requestAction(PendingAction::OpenProject);
    if (link(icons::ADD, "New Project", nullptr)) requestAction(PendingAction::NewProject);
    ImGui::Dummy(ImVec2(0, ui::em(0.8f)));

    if (!recents_.empty()) {
        ImGui::TextColored(theme::vec(Col::Info), "Recent");
        for (size_t i = 0; i < recents_.size() && i < 6; ++i) {
            const std::string& path = recents_[i];
            const std::string name = pathutil::toUtf8(pathutil::fromUtf8(path).stem());
            ImGui::PushID(static_cast<int>(i));
            if (ImGui::Selectable(ui::icon(icons::HISTORY, name.c_str()).c_str(), false, ImGuiSelectableFlags_None, ImVec2(ui::em(16.f), 0)))
                requestAction(PendingAction::OpenProject, path);
            if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", path.c_str());
            ImGui::PopID();
        }
        ImGui::Dummy(ImVec2(0, ui::em(0.8f)));
    }

    ImGui::TextColored(theme::vec(Col::Info), "Get around");
    if (link(icons::FILE, "Go to file", shortcuts_.label("quick-open").c_str())) palette_->open("");
    if (link(icons::SEARCH, "Run a command", shortcuts_.label("command-palette").c_str())) palette_->open(">");
    if (link(icons::SEARCH, "Find in project", shortcuts_.label("find-in-project").c_str()) && showPanel("Search") && searchPanel_) searchPanel_->focusQuery();
    if (link(icons::TERMINAL, "Terminal", "Ctrl+`")) toggleTerminal();
    if (link(icons::ANALYSIS, "Analyse the code", shortcuts_.label("workspace-2").c_str())) pendingPerspective_ = 1;
    ImGui::Dummy(ImVec2(0, ui::em(0.6f)));
    ImGui::TextDisabled("Drop APK files anywhere on the window to add them.");
    ImGui::EndGroup();
    const ImVec2 measured = ImGui::GetItemRectSize();
    if (measured.x != welcomeSize_.x || measured.y != welcomeSize_.y) {
        welcomeSize_ = measured;
        glfwPostEmptyEvent();  // one more frame, now centred on the real size
    }
}

