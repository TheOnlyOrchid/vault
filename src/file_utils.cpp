#include "file_utils.hpp"
#include "vault_types.hpp"
#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#endif

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>

void FileUtils::writeFileAtomic(const std::string& filename, const std::vector<unsigned char>& content) {
    namespace fs = std::filesystem;
    const fs::path target(filename);
    const fs::path temp = target.parent_path() / (target.filename().string() + "." + vault::generateIdHex() + ".tmp");

// We use win32 functions when possible as std::filesystem doesn't provide us with
// enough to ensure full atomic file writes on Windows.
#ifdef _WIN32

    HANDLE file = CreateFileW(temp.c_str(),
        GENERIC_WRITE,
        0,
        nullptr,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL,
        nullptr
        );
    if (file == INVALID_HANDLE_VALUE) throw std::runtime_error("Cannot create temporary file.");

    bool ok = true;
    size_t offset = 0;

    while (ok && offset < content.size()) {
        DWORD bytesWritten = 0;
        const auto chunk = static_cast<DWORD>(std::min<size_t>(content.size() - offset, 1u << 20));

        ok = WriteFile(file,
            content.data() + offset,
            chunk,
            &bytesWritten,
            nullptr) && bytesWritten > 0;

        offset += bytesWritten;
    }

    ok = ok && FlushFileBuffers(file);
    if (const bool closed = CloseHandle(file);
        !ok ||
        !closed ||
        !MoveFileExW(temp.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
            ) {
        DeleteFileW(temp.c_str());
        throw std::runtime_error("Cannot replace file, please check file permissions and disk space.");
    }
#else
    int fileDescriptor = ::open(temp.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fileDescriptor < 0) throw std::runtime_error("Cannot create temporary file.");

    size_t offset = 0;
    while (offset < content.size()) {
        ssize_t bytesWritten = ::write(fileDescriptor,
            content.data() + offset,
            content.size() - offset);

        if (bytesWritten < 0 && errno == EINTR) continue;
        if (bytesWritten <= 0) break;
        offset += static_cast<size_t>(bytesWritten);
    }

    bool ok = offset == content.size() && ::fsync(fileDescriptor) == 0;
    const bool closed = ::close(fileDescriptor) == 0;

    if (!ok || !closed || ::rename(temp.c_str(), target.c_str()) != 0) {
        ::unlink(temp.c_str());
        throw std::runtime_error("Cannot publish file. Check permissions and disk space.");
    }

    const auto parent = target.has_parent_path() ? target.parent_path() : fs::path(".");
    int dir = ::open(parent.c_str(), O_RDONLY | O_DIRECTORY);
    if (dir >= 0) { ::fsync(dir); ::close(dir); }
#endif
}

std::string FileUtils::readFile(const std::string& filename) {
    if (!std::filesystem::exists(filename)) {
        throw std::runtime_error("File does not exist: " + filename);
    }

    std::ifstream file(filename, std::ios::binary);
    if (!file) {
        throw std::runtime_error("Failed to read from: " + filename);
    }

    return{
        (std::istreambuf_iterator(file)),
        std::istreambuf_iterator<char>()};
}

std::vector<unsigned char> FileUtils::readFileBytes(const std::string& filename) {
    std::string content = readFile(filename);
    return {
        content.begin(),
        content.end()};
}
