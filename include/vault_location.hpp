#pragma once
#include <string>
#include <cstdint>
std::string passwordVaultPath(int argc, char** argv);
class VaultSessionLock {
public:
    explicit VaultSessionLock(const std::string& path);
    ~VaultSessionLock();
    VaultSessionLock(const VaultSessionLock&) = delete;
    VaultSessionLock& operator=(const VaultSessionLock&) = delete;
private:
    std::intptr_t handle_;
};
