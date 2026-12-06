#pragma once
#include <memory>
#include <string>

class PasswordScreen {
public:
    explicit PasswordScreen(std::string vaultPath);
    ~PasswordScreen();
    void draw() const;
    void lock() const;
    void close() const;
    void offerInvitation(const std::string& value) const;
private:
    struct State;
    std::unique_ptr<State> state_;
};
