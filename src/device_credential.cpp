#include "device_credential.hpp"
#ifdef _WIN32
#include "crypto_utils.hpp"
#include <windows.h>
#include <wincrypt.h>
namespace {
std::string convert(const std::string& value, const bool protect) {
    auto input = protect
        ? std::vector<unsigned char>(value.begin(),value.end())
        : CryptoUtils::hexToBytes(value);

    DATA_BLOB in{
        .cbData = static_cast<DWORD>(
            input.size()
        ),
        .pbData = input.data()
    },out{};

    const BOOL ok = protect
        ? CryptProtectData(&in,
            L"Vault Passwords device",
            nullptr,
            nullptr,
            nullptr,
            CRYPTPROTECT_UI_FORBIDDEN,
            &out)
        : CryptUnprotectData(&in,
            nullptr,
            nullptr,
            nullptr,
            nullptr,
            CRYPTPROTECT_UI_FORBIDDEN,
            &out);

    secure::zeroize(input.data(),input.size());

    if (!ok) throw std::runtime_error("Failed to protect data in wincrypt");

    std::string result = protect
        ? CryptoUtils::bytesToHex(std::span(out.pbData,out.cbData))
        : std::string(reinterpret_cast<char*>(out.pbData),out.cbData);

    SecureZeroMemory(out.pbData,out.cbData);
    LocalFree(out.pbData);
    return result;
}
}
std::string protectDeviceToken(const std::string& token) { return convert(token,true); }
std::string readDeviceToken(const std::string& stored) { return convert(stored,false); }
#else
std::string protectDeviceToken(const std::string& token) { return token; }
std::string readDeviceToken(const std::string& stored) { return stored; }
#endif

