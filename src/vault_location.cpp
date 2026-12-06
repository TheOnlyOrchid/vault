#include "vault_location.hpp"
#include <filesystem>
#include <cstdlib>
#include <stdexcept>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/file.h>
#include <unistd.h>
#include <fcntl.h>
#endif
namespace fs = std::filesystem;
std::string passwordVaultPath(int argc, char** argv) {
    if (argc == 3 && std::string(argv[1]) == "--vault") return fs::absolute(argv[2]).string();
    if (argc != 1) throw std::runtime_error("Usage: PasswordManager [--vault PATH]");
    if (fs::exists("vault.dat")) return fs::absolute("vault.dat").string();
#ifdef _WIN32
    auto home = std::getenv("LOCALAPPDATA");
    if (!home) throw std::runtime_error("Local app data directory unavailable.");
    auto dir = fs::path(home) / "Vault" / "Passwords";
#else
    auto home = std::getenv("HOME");
    if (!home) throw std::runtime_error("Home directory unavailable.");
    auto dir = fs::path(home) / ".local" / "share" / "vault-passwords";
#endif
    fs::create_directories(dir);
#ifndef _WIN32
    fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace);
#endif
    return (dir / "vault.dat").string();
}
VaultSessionLock::VaultSessionLock(const std::string& path) {
    const fs::path lock(path + ".lock");
#ifdef _WIN32
    auto file = CreateFileW(lock.c_str(), GENERIC_READ|GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) throw std::runtime_error("Vault already open, or its folder is not writable.");
    handle_ = reinterpret_cast<std::intptr_t>(file);
#else
    int file = open(lock.c_str(), O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW, 0600);
    if (file < 0 || flock(file, LOCK_EX|LOCK_NB)) {
        if (file >= 0) close(file);
        throw std::runtime_error("Vault already open, or its folder is not writable.");
    }
    handle_ = file;
#endif
}
VaultSessionLock::~VaultSessionLock() {
#ifdef _WIN32
    CloseHandle(reinterpret_cast<HANDLE>(handle_));
#else
    close(static_cast<int>(handle_));
#endif
}
