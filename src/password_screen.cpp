#include "password_screen.hpp"
#include "password_manager.hpp"
#include "password_sync.hpp"
#include "imgui.h"
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <future>
#include <functional>
#include <optional>

namespace {
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
struct Form {
    char search[256]{}, master[256]{}, confirm[256]{}, login[256]{}, secret[1024]{}, seed[256]{}, invitation[8192]{}, device[81]{"My device"};
    ~Form() { secure::zeroize(this, sizeof(*this)); }
};
}

struct PasswordScreen::State {
    std::string path, status, selected;
    PasswordSync sync;
    std::unique_ptr<PasswordManager> manager;
    SecretString master, clipboard;
    Form form;
    std::future<std::string> task;
    bool confirmDelete = false, conflict = false, reveal = false, lockPending = false;
    Clock::time_point lastActivity = Clock::now(), nextSync{}, clearClipboard{};
    explicit State(std::string p) : path(std::move(p)), sync(path) {}

    void start(std::function<std::string()> action) {
        status = "Working...";
        task = std::async(std::launch::async, std::move(action));
    }
    void reload() {
        auto fresh = std::make_unique<PasswordManager>(path);
        if (!fresh->initialize(master)) throw std::runtime_error("Unable to unlock this copy. Check its master password.");
        manager = std::move(fresh);
    }
    std::string synchronize(ConflictChoice choice = ConflictChoice::preserveBoth) {
        bool replaced = false;
        std::string message;
        try { message = sync.run(master, choice, &replaced); }
        catch (...) {
            if (manager && replaced) reload();
            throw;
        }
        if (manager && replaced) reload();
        conflict = false;
        return message;
    }
    std::string afterSave() {
        if (!sync.paired()) return "Saved on this device.";
        try { return synchronize(); }
        catch (const std::exception& e) { return std::string("Saved on this device. ") + e.what(); }
    }
    void clearCopy() {
        if (!clipboard.empty()) {
            auto current = ImGui::GetClipboardText();
            if (current && clipboard.view() == current) ImGui::SetClipboardText("");
            clipboard.wipe();
        }
    }
    void lockNow() {
        clearCopy();
        manager.reset();
        master.wipe();
        secure::zeroize(&form, sizeof(form));
        std::snprintf(form.device,sizeof(form.device),"%s","My device");
        selected.clear();
        conflict = reveal = confirmDelete = lockPending = false;
        status = "Locked.";
    }
    void panel() {
        auto now = Clock::now();
        if (ImGui::IsMouseClicked(0) || ImGui::GetIO().MouseWheel || ImGui::GetIO().InputQueueCharacters.Size ||
            ImGui::IsKeyPressed(ImGuiKey_Tab) || ImGui::IsKeyPressed(ImGuiKey_Enter)) lastActivity = now;
        if (!clipboard.empty() && now >= clearClipboard) clearCopy();
        if (task.valid()) {
            if (task.wait_for(0s) != std::future_status::ready) { ImGui::TextUnformatted("Working..."); return; }
            try { status = task.get(); } catch (const std::exception& e) { status = e.what(); }
            conflict = status.find("Conflict:") != std::string::npos;
            nextSync = now + 60s;
        }
        if (lockPending || (manager && now - lastActivity > 5min)) lockNow();
        if (!status.empty()) ImGui::TextWrapped("%s", status.c_str());
        if (!manager) {
            const bool creating = !std::filesystem::exists(path) && !sync.paired();
            ImGui::TextUnformatted(creating ? "Create your password vault" : "Unlock your vault");
            ImGui::InputText("Master password", form.master, sizeof(form.master), ImGuiInputTextFlags_Password);
            if (creating) ImGui::InputText("Confirm password", form.confirm, sizeof(form.confirm), ImGuiInputTextFlags_Password);
            if (ImGui::Button(creating ? "Create vault" : "Unlock") && form.master[0]) {
                if (creating && std::string_view(form.master) != form.confirm) { status = "The master passwords differ."; return; }
                master.assign_cstr(form.master);
                secure::zeroize(form.master, sizeof(form.master)); secure::zeroize(form.confirm, sizeof(form.confirm));
                start([this] {
                    std::string message = "Unlocked.";
                    if (sync.paired()) {
                        try { message = synchronize(); }
                        catch (const std::exception& e) {
                            if (!std::filesystem::exists(path)) throw;
                            message = e.what();
                        }
                    }
                    reload();
                    if (sync.paired() && message == "Server is ready for your first vault.") return afterSave();
                    return message;
                });
                return;
            }
        } else {
            if (ImGui::Button("Lock vault")) { lockNow(); return; }
            ImGui::SeparatorText("Logins");
            ImGui::InputTextWithHint("##search","Find a login",form.search,sizeof(form.search));
            if (ImGui::BeginListBox("##logins", ImVec2(-1, ImGui::GetTextLineHeightWithSpacing()*5))) {
            for (const auto& login : manager->listServices()) {
                if (form.search[0] && login.find(form.search)==std::string::npos) continue;
                ImGui::PushID(login.c_str());
                if (ImGui::Selectable(login.c_str(), selected == login)) { selected = login; reveal = confirmDelete = false; }
                ImGui::PopID();
            }
            ImGui::EndListBox();
            }
            if (!selected.empty()) {
                ImGui::Text("Selected: %s", selected.c_str());
                ImGui::Checkbox("Show password", &reveal);
                if (reveal) ImGui::TextWrapped("%s",manager->getPassword(selected).c_str());
                if (ImGui::Button("Copy password")) {
                    clipboard = manager->getPassword(selected);
                    ImGui::SetClipboardText(clipboard.c_str());
                    clearClipboard = now + 30s;
                }
                const auto epoch = vault::nowEpochSeconds();
                auto code = manager->totp(selected, epoch);
                if (!code.empty()) ImGui::Text("Authenticator: %s   (%u seconds)", code.c_str(), unsigned(30 - epoch % 30));
                if (ImGui::TreeNode("Authenticator setup")) {
                    ImGui::InputText("Base32 setup key", form.seed, sizeof(form.seed), ImGuiInputTextFlags_Password);
                    if (ImGui::Button("Save authenticator") && form.seed[0]) {
                        start([this] { auto seed = SecretString::from_cstr(form.seed); secure::zeroize(form.seed,sizeof(form.seed));
                            manager->setTotp(selected, seed); return afterSave(); });
                    }
                    ImGui::TreePop();
                    if (task.valid()) return;
                }
                if (ImGui::Button(confirmDelete ? "Confirm deletion" : "Delete selected login")) {
                    if (confirmDelete) { start([this] { manager->deletePassword(selected); selected.clear(); confirmDelete=false; return afterSave(); }); return; }
                    confirmDelete = true;
                }
            }
            ImGui::SeparatorText("Add or update a login");
            ImGui::InputText("Service", form.login, sizeof(form.login));
            ImGui::InputText("Password", form.secret, sizeof(form.secret), ImGuiInputTextFlags_Password);
            if (ImGui::Button("Save login") && form.login[0] && form.secret[0]) {
                start([this] { auto pw = SecretString::from_cstr(form.secret); secure::zeroize(form.secret,sizeof(form.secret));
                    manager->addPassword(form.login, pw); selected=form.login; form.login[0]=0; reveal=false; return afterSave(); }); return;
            }
            if (ImGui::TreeNode("Change master password")) {
                ImGui::InputText("New master password", form.master,sizeof(form.master),ImGuiInputTextFlags_Password);
                ImGui::InputText("Confirm new password", form.confirm,sizeof(form.confirm),ImGuiInputTextFlags_Password);
                if (ImGui::Button("Change password") && form.master[0]) {
                    if (std::string_view(form.master) != form.confirm) status = "The master passwords differ.";
                    else start([this] { auto pw=SecretString::from_cstr(form.master); secure::zeroize(form.master,sizeof(form.master));
                        secure::zeroize(form.confirm,sizeof(form.confirm)); manager->changeMasterKey(master,pw); master=std::move(pw); return afterSave(); });
                }
                ImGui::TreePop();
                if (task.valid()) return;
            }
        }
        ImGui::SeparatorText("Sync");
        if (!sync.paired()) {
            ImGui::TextWrapped("To connect another device, paste a single-use invitation from your password sync server.");
            ImGui::InputText("Invitation", form.invitation, sizeof(form.invitation), ImGuiInputTextFlags_Password);
            if (ImGui::SmallButton("Paste invitation")) {
                const char* text = ImGui::GetClipboardText();
                if (text && std::char_traits<char>::length(text) < sizeof(form.invitation))
                    std::snprintf(form.invitation, sizeof(form.invitation), "%s", text);
            }
            ImGui::InputText("Device name", form.device, sizeof(form.device));
            if (ImGui::Button("Pair device")) {
                if (!form.invitation[0] || !form.device[0]) { status="Enter a pairing invitation and a device name."; return; }
                start([this] { auto invitation = SecretString::from_cstr(form.invitation); secure::zeroize(form.invitation,sizeof(form.invitation));
                    sync.pair(std::string(invitation.view()), form.device); return manager ? synchronize() : "Paired. Unlock to sync."; });
            }
        } else {
            if (manager && ImGui::Button("Sync now")) { start([this]{return synchronize();}); return; }
            if (conflict && manager) {
                ImGui::TextWrapped("Both copies are preserved. Choose which one should become the current vault.");
                if (ImGui::Button("Use server copy")) { start([this]{return synchronize(ConflictChoice::useServer);}); return; }
                if (ImGui::Button("Use this device's copy")) { start([this]{return synchronize(ConflictChoice::useLocal);}); return; }
            }
            if (ImGui::Button("Disconnect this device")) { sync.disconnect(); conflict=false; status="Disconnected. Local vault retained."; return; }
            if (manager && !conflict && now >= nextSync) start([this]{return synchronize();});
        }
    }
};

PasswordScreen::PasswordScreen(std::string path) : state_(std::make_unique<State>(std::move(path))) {}
PasswordScreen::~PasswordScreen() { if (state_->task.valid()) state_->task.wait(); }
void PasswordScreen::offerInvitation(const std::string& value) const
{
    if (!state_->task.valid() && !state_->sync.paired() && value.size() < sizeof(state_->form.invitation)) {
        std::snprintf(state_->form.invitation,sizeof(state_->form.invitation),"%s",value.c_str());
        state_->status="Invitation received. Check the device name and choose Pair device.";
    }
}
void PasswordScreen::lock() const
{
    if (state_->task.valid()) state_->lockPending = true;
    else state_->lockNow();
}
void PasswordScreen::close() const
{
    if (state_->task.valid()) state_->task.wait();
    state_->lockNow();
}
void PasswordScreen::draw() const
{
    auto* viewport = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(viewport->WorkPos); ImGui::SetNextWindowSize(viewport->WorkSize);
    ImGui::Begin("Vault Passwords", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove);
    ImGui::TextUnformatted("Vault Passwords"); ImGui::Separator();
    try { state_->panel(); } catch (const std::exception& e) { state_->status = e.what(); }
    ImGui::End();
}
