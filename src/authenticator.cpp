#include "password_manager.hpp"
#include <openssl/hmac.h>
#include <algorithm>
#include <cctype>
#include <cstdio>

namespace {
secure::SecureBytes decodeSeed(const std::string_view text) {
    unsigned accumulator = 0, bits = 0;
    secure::SecureBytes key;
    bool padding = false;
    for (unsigned char c : text) {
        if (c == ' ' || c == '-') continue;
        if (c == '=') { padding = true; continue; }
        c = static_cast<unsigned char>(std::toupper(c));
        const int value = c >= 'A' && c <= 'Z' ? c - 'A' : c >= '2' && c <= '7' ? c - '2' + 26 : -1;
        if (value < 0 || padding) throw std::runtime_error("Enter a Base32 authenticator setup key.");
        accumulator = (accumulator << 5) | static_cast<unsigned>(value);
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            key.push_back(static_cast<unsigned char>(accumulator >> bits));
        }
    }
    if (key.size() < 10 || bits >= 5 || (accumulator & ((1u << bits) - 1)) != 0)
        throw std::runtime_error("Incomplete authenticator setup key.");
    return key;
}
}

void PasswordManager::setTotp(const std::string& service, const SecretString& seed) {
    std::lock_guard lock(data_mutex_);
    auto* entry = findPasswordEntry(service);
    if (!entry) throw std::runtime_error("Select a saved login first.");
    decodeSeed(seed.view());
    auto copy = vault_;
    auto& updated = copy.entries[entry - vault_.entries.data()];
    auto it = std::find_if(updated.fields.begin(), updated.fields.end(), [](const auto& f) {
        return f.value_type == vault::FieldValueType::totp_seed;
    });
    if (it == updated.fields.end()) {
        it = updated.fields.emplace(updated.fields.end());
        it->id = vault::generateIdHex();
        it->key = "authenticator";
        it->value_type = vault::FieldValueType::totp_seed;
        it->concealed = true;
    }
    it->value.assign(seed.view().begin(), seed.view().end());
    updated.updated_at = copy.metadata.updated_at = vault::nowEpochSeconds();
    file_store_.save(copy);
    vault_ = std::move(copy);
}

std::string PasswordManager::totp(const std::string& service, std::uint64_t epoch) const {
    std::lock_guard lock(data_mutex_);
    auto* entry = findPasswordEntry(service);
    if (!entry) return {};
    for (const auto& f : entry->fields) {
        if (f.value_type != vault::FieldValueType::totp_seed) continue;
        auto key = decodeSeed({reinterpret_cast<const char*>(f.value.data()), f.value.size()});
        unsigned char counter[8]{};
        auto steps = epoch / 30;
        for (int i = 7; i >= 0; --i, steps >>= 8) counter[i] = static_cast<unsigned char>(steps);
        unsigned char md[EVP_MAX_MD_SIZE];
        unsigned length = 0;
        if (!HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), counter, 8, md, &length) || length != 20)
            throw std::runtime_error("Authenticator unavailable.");
        unsigned i = md[19] & 15;
        unsigned n = ((md[i] & 127u) << 24) | (md[i+1] << 16) | (md[i+2] << 8) | md[i+3];
        secure::zeroize(md, sizeof(md));
        char code[7];
        std::snprintf(code, sizeof(code), "%06u", n % 1000000);
        return code;
    }
    return {};
}
