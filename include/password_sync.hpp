#pragma once
#include "secret_string.hpp"
#include <string>

enum class ConflictChoice { preserveBoth, useLocal, useServer };

class PasswordSync {
public:
    explicit PasswordSync(std::string vaultPath);
    bool paired() const;
    void pair(const std::string& invitation, const std::string& deviceName) const;
    void disconnect() const;
    std::string run(const SecretString& master, ConflictChoice choice = ConflictChoice::preserveBoth,
                    bool* localReplaced = nullptr) const;
private:
    std::string path_;
    std::string settings_;
};
