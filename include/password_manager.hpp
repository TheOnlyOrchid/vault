#pragma once

#include <mutex>
#include <string>
#include <vector>

#include "async_worker.hpp"
#include "secret_string.hpp"
#include "vault_file_store.hpp"
#include "vault_types.hpp"

class PasswordManager {
public:
    explicit PasswordManager(std::string path = "vault.dat");
    void setTotp(const std::string& service, const SecretString& seed);
    std::string totp(const std::string& service, std::uint64_t epoch) const;

    bool initialize(const SecretString& masterPassword);
    void addPassword(const std::string& service, const SecretString& password);
    SecretString getPassword(const std::string& service) const;
    std::vector<std::string> listServices() const;
    bool deletePassword(const std::string& service);

    void changeMasterKey(const SecretString& currentMasterPass, const SecretString& newMasterPass);

    bool beginInitialize(SecretString masterPassword);
    bool beginAddPassword(std::string service, SecretString password);
    bool beginDeletePassword(std::string service);
    bool pollAsync();
    bool consumeAsyncResult(bool& outSuccess, std::string& outMessage);
    bool isBusy() const;
    bool isInitialized() const;

private:
    vault::Entry* findPasswordEntry(const std::string& service);
    const vault::Entry* findPasswordEntry(const std::string& service) const;
    static vault::Field* findPasswordField(vault::Entry& entry);
    static const vault::Field* findPasswordField(const vault::Entry& entry) ;

    mutable std::mutex data_mutex_;
    vault::VaultData vault_;
    VaultFileStore file_store_;
    AsyncWorker async_worker_;
};
