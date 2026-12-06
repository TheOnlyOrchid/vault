#include "password_sync.hpp"
#include "device_credential.hpp"
#include "crypto_utils.hpp"
#include "file_utils.hpp"
#include "vault_file_store.hpp"
#include "external/json/json.hpp"
#include "external/httplib/httplib.h"
#include <filesystem>
#include <openssl/sha.h>
#include <regex>

namespace {
using json = nlohmann::json;
constexpr size_t maxBlob = 16 * 1024 * 1024;
using Bytes = std::vector<unsigned char>;

void store(const std::string& path, const json& doc) {
    const auto s = doc.dump();

    FileUtils::writeFileAtomic(path,
        Bytes(s.begin(), s.end()));
}

std::string hash(const Bytes& bytes) {
    unsigned char md[SHA256_DIGEST_LENGTH];

    SHA256(bytes.data(),
        bytes.size(),
        md);

    return CryptoUtils::bytesToHex(md);
}

std::unique_ptr<httplib::SSLClient> client(const json& config) {
    std::string host = config.at("host");
    int port = config.at("port");
    const std::string ca = config.at("ca");

    if (config.at("version") != 1 ||
        host.empty() ||
        host.size() > 253 ||
        host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:") != std::string::npos ||
        port < 1 ||
        port > 65535 ||
        ca.size() > 8192 ||
        !ca.starts_with("-----BEGIN CERTIFICATE-----")) {
        throw std::runtime_error("Invalid pairing invitation.");
    }


    auto http = std::make_unique<httplib::SSLClient>(host, port);
    http->load_ca_cert_store(ca.data(), ca.size());
    http->set_connection_timeout(4);
    http->set_read_timeout(12);
    http->set_write_timeout(12);
    http->set_payload_max_length(maxBlob);
    return http;
}

void check(const httplib::Result& r) {
    if (!r) throw std::runtime_error("Sync unavailable: " + httplib::to_string(r.error()) + " Your local copy is available offline.");
    if (r->status == 401) throw std::runtime_error("Device access revoked. Disconnect and pair again.");
    if (r->status == 403) throw std::runtime_error("This invitation expired or was already used.");
    if (r->status == 412) throw std::runtime_error("Another device saved. Sync again to compare both copies.");
    if (r->status < 200 || r->status >= 300) throw std::runtime_error("Sync server returned HTTP: " + std::to_string(r->status));
}

void validate(const Bytes& blob, const SecretString& master) {
    vault::VaultData verified;
    VaultFileStore::decode(
        blob,
        master,
        verified);
}

std::string revision(const httplib::Response& response) {
    const auto tag = response.get_header_value("etag");
    static const std::regex allowed("\"(0|[0-9a-f]{32})\"");
    if (!std::regex_match(tag, allowed)) throw std::runtime_error("Invalid revision from server.");
    return tag.substr(1, tag.size() - 2);
}
}

PasswordSync::PasswordSync(std::string path) : path_(std::move(path)), settings_(path_ + ".device") {}

bool PasswordSync::paired() const { return std::filesystem::exists(settings_); }

void PasswordSync::disconnect() const { std::filesystem::remove(settings_); }

void PasswordSync::pair(const std::string& invitation, const std::string& name) const
{
    if (paired()) throw std::runtime_error("Disconnect the current server before pairing.");
    if (invitation.size() > 16384) throw std::runtime_error("Invalid pairing invitation.");

    auto cfg = json::parse(invitation);
    const auto http = client(cfg);

    auto response = http->Post(
        "/v1/pair",
        json{
            {
                "name",
                name
            },
        {
            "code",
            cfg.at("code")
        }
        }.dump(),

"application/json");
    check(response);
    cfg.erase("code");

    cfg["token"] = protectDeviceToken(
        json::parse(response->body).at("token").get<std::string>()
        );

    cfg["revision"] = "0";
    cfg["hash"] = "";
    store(settings_, cfg);
}

std::string PasswordSync::run(const SecretString& master, ConflictChoice choice, bool* localReplaced) const
{
    if (localReplaced) *localReplaced = false;
    auto cfg = json::parse(FileUtils::readFile(settings_));
    auto http = client(cfg);

    httplib::Headers headers{
        {"Authorization",
            "Bearer " + readDeviceToken(cfg.at("token").get<std::string>())
        }
    };

    const bool exists = std::filesystem::exists(path_);
    const Bytes local = exists ? FileUtils::readFileBytes(path_) : Bytes{};

    if (exists && local.empty()) throw std::runtime_error("Local vault is empty or damaged.");

    const auto localHash = exists ? hash(local) : std::string();
    const auto baseRevision = cfg.at("revision").get<std::string>();
    auto readHeaders = headers;
    const bool clean = exists && localHash == cfg.at("hash").get<std::string>() && baseRevision != "0";

    if (clean) readHeaders.emplace("If-None-Match", "\"" + baseRevision + "\"");

    auto response = http->Get("/v1/vault", readHeaders);
    if (clean && response && response->status == 304) return "Vault is up to date.";

    check(response);
    const auto rev = revision(*response);
    const Bytes remote(response->body.begin(), response->body.end());

    if ((rev == "0") != remote.empty()) throw std::runtime_error("Server sent an invalid vault.");

    if (!exists && remote.empty()) return "Server is ready for your first vault.";

    const auto remoteHash = remote.empty() ? std::string() : hash(remote);
    const bool changedRemote = rev != cfg.at("revision").get<std::string>();
    const bool changedLocal = exists && localHash != cfg.at("hash").get<std::string>();
    const bool conflict = changedRemote && changedLocal && remoteHash != localHash;

    if (conflict && (choice == ConflictChoice::preserveBoth ||
        cfg.value("review_revision", "") != rev ||
        cfg.value("review_hash", "") != localHash)) {

        cfg["review_revision"] = rev;
        cfg["review_hash"] = localHash;
        store(settings_, cfg);
        throw std::runtime_error("Conflict: both devices edited this vault. Choose a copy under Sync.");
    }

    cfg.erase("review_revision");
    cfg.erase("review_hash");

    if (conflict) {
        if (const auto& other = choice == ConflictChoice::useLocal ? remote : local;
                !other.empty()) FileUtils::writeFileAtomic(
                    path_ + ".conflict-" + hash(other),
                    other);
    }

    if (localHash != remoteHash &&
        (!exists ||
            (changedRemote &&
                (!conflict || choice == ConflictChoice::useServer)))) {
        if (remote.empty()) throw std::runtime_error("The server was reset. Pair again to seed it from this device.");

        validate(remote, master);
        FileUtils::writeFileAtomic(path_, remote);

        if (localReplaced) *localReplaced = true;
    } else if (localHash != remoteHash) {
        validate(local, master);
        headers.emplace("If-Match", "\"" + rev + "\"");

        auto reply = http->Put("/v1/vault", headers, reinterpret_cast<const char*>(local.data()),
                                local.size(), "application/octet-stream");

        check(reply);
        cfg["revision"] = json::parse(reply->body).at("revision");
        cfg["hash"] = localHash;
        store(settings_, cfg);
        return "Uploaded encrypted changes.";
    }
    cfg["revision"] = rev;
    cfg["hash"] = remoteHash;
    store(settings_, cfg);
    return conflict ? "Conflict resolved. The other encrypted copy is beside the vault." : "Vault is up to date.";
}

