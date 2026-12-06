#pragma once
#include <atomic>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "core/Paths.hpp"
#include "core/TreeNode.hpp"

// Follows a folder that another process is filling (jadx writing its sources) and grows a tree to match. The
// folder is listed on a worker thread; the UI thread only inserts what is new. Listing a large jadx output takes
// 50-200 ms, which used to freeze the window every 1.5 s while the results streamed in.
//
// Nodes are only ever added, never removed, so TreeNode pointers held elsewhere stay valid. The worker touches
// the file system and its own containers only, never the tree.
class TreeStream {
public:
    TreeStream() = default;
    TreeStream(const TreeStream&) = delete;
    TreeStream& operator=(const TreeStream&) = delete;
    ~TreeStream() { stop(); }

    // Starts following `dir` into `root` (whose existing nodes are kept and not added twice).
    void begin(TreeNode& root, const std::filesystem::path& dir) {
        stop();
        root_ = &root;
        dir_ = dir;
        rootKey_ = pathutil::toUtf8(dir);
        folders_.clear();
        seen_.clear();
        seed(root);
    }

    bool active() const { return root_ != nullptr; }

    // UI thread. Applies a finished listing and starts the next one. With `final`, the next listing is the last
    // one (it starts once the writer has stopped, so it sees everything): returns true once it has been applied.
    // `changed` is set when the tree gained nodes.
    bool pump(bool final, bool& changed) {
        changed = false;
        if (!root_ || busy_.load()) return false;
        if (worker_.joinable()) {
            worker_.join();
            changed = apply();
            if (lastWasFinal_) return true;
        }
        lastWasFinal_ = final;
        busy_ = true;
        worker_ = std::thread([this] { scan(); });
        return false;
    }

    // Stops following (waits for a listing in progress; its results are dropped).
    void stop() {
        if (worker_.joinable()) worker_.join();
        busy_ = false;
        found_.clear();
        root_ = nullptr;
        lastWasFinal_ = false;
    }

private:
    struct Entry {
        std::string path;  // UTF-8, as the tree stores it
        size_t nameAt = 0;  // where the file name starts in `path`
        bool dir = false;
    };

    void seed(const TreeNode& node) {
        if (!node.path().empty()) seen_.insert(node.path());
        if (node.isFolder()) {
            if (&node != root_ && !node.path().empty()) folders_[node.path()] = const_cast<TreeNode*>(&node);
            for (const auto& c : node.children()) seed(*c);
        }
    }

    // Worker thread.
    void scan() {
        namespace fs = std::filesystem;
        std::error_code ec;
        for (fs::recursive_directory_iterator it(dir_, fs::directory_options::skip_permission_denied, ec), end;
             !ec && it != end; it.increment(ec)) {
            std::string key = pathutil::toUtf8(it->path());
            if (seen_.count(key)) continue;
            std::error_code dirEc;
            const bool dir = it->is_directory(dirEc);
            const size_t sep = key.find_last_of("/\\");
            seen_.insert(key);
            found_.push_back({std::move(key), sep == std::string::npos ? 0 : sep + 1, dir});
        }
        busy_ = false;
    }

    // UI thread, the worker joined. Parents always come before their children (the listing is depth-first).
    bool apply() {
        if (found_.empty()) return false;
        std::unordered_set<TreeNode*> grown;
        for (Entry& e : found_) {
            const std::string parentKey = e.nameAt ? e.path.substr(0, e.nameAt - 1) : std::string();
            TreeNode* parent = root_;
            if (parentKey != rootKey_) {
                auto it = folders_.find(parentKey);
                if (it == folders_.end()) continue;  // its folder was not listed (cannot happen depth-first)
                parent = it->second;
            }
            std::string name = e.path.substr(e.nameAt);
            const NodeKind kind = e.dir ? NodeKind::Folder : TreeNode::classify(name);
            TreeNode* child = parent->addChild(std::make_unique<TreeNode>(std::move(name), e.path, kind));
            if (e.dir) folders_[e.path] = child;
            grown.insert(parent);
        }
        found_.clear();
        for (TreeNode* n : grown) n->sortChildren();
        return !grown.empty();
    }

    TreeNode* root_ = nullptr;
    std::filesystem::path dir_;
    std::string rootKey_;
    std::unordered_map<std::string, TreeNode*> folders_;  // UI thread
    std::unordered_set<std::string> seen_;                 // the worker's while busy_
    std::vector<Entry> found_;                             // the worker's while busy_
    std::thread worker_;
    std::atomic<bool> busy_{false};
    bool lastWasFinal_ = false;
};
