// End-to-end test of the C++ bindings. Needs the `tests` Samba service.
#include "env.hpp"
#include "smb_ffi.hpp"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <thread>

#define CHECK(condition)                                                        \
    do {                                                                        \
        if (!(condition)) {                                                     \
            std::cerr << __FILE__ << ":" << __LINE__ << ": " #condition "\n";   \
            return 1;                                                           \
        }                                                                       \
    } while (0)

constexpr uint32_t STATUS_SHARING_VIOLATION = 0xC0000043;
constexpr uint32_t STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034;

int main() {
    using namespace smb_ffi;
    auto client = Client::init({.timeout_ms = 10000});
    client->connect_share(SHARE, USER, PASSWORD);

    const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    const std::string dir = SHARE + "\\ffi_cpp_" + std::to_string(stamp);
    const std::string path = dir + "\\data.bin";
    client->create_dir(dir);

    std::vector<uint8_t> data(3 * 1024 * 1024 + 17);
    for (size_t i = 0; i < data.size(); i++) data[i] = static_cast<uint8_t>(i * 31 + i / 251);
    auto file = client->open(path, OpenMode::kCreateNew);
    file->write_at(0, data);
    file->flush();
    CHECK(file->size() == data.size());
    CHECK(file->read_at(0, data.size() + 100) == data);
    CHECK(file->read_at(data.size(), 10).empty());

    // The open handle denies other writers; destroying it must close it.
    bool shared = false;
    try {
        client->open(path, OpenMode::kReadWrite);
    } catch (const smb_error::Other &e) {
        shared = e.status == STATUS_SHARING_VIOLATION;
    }
    CHECK(shared);
    file.reset();
    bool reopened = false;
    for (int i = 0; i < 100 && !reopened; i++) {
        try {
            client->open(path, OpenMode::kReadWrite)->close();
            reopened = true;
        } catch (const smb_error::Other &) {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    CHECK(reopened);

    bool missing = false;
    try {
        client->open(dir + "\\missing", OpenMode::kRead);
    } catch (const smb_error::NotFound &e) {
        missing = e.status == STATUS_OBJECT_NAME_NOT_FOUND;
        std::cout << "what(): '" << e.what() << "' detail: '" << e.detail << "'\n";
    }
    CHECK(missing);

    auto entries = client->list_dir(dir);
    CHECK(entries.size() == 1 && entries[0].name == "data.bin");
    CHECK(entries[0].stat.size == data.size());
    auto shares = client->list_shares(SERVER, USER, PASSWORD);
    CHECK(std::find(shares.begin(), shares.end(), "MyShare") != shares.end());

    client->delete_path(path);
    client->delete_path(dir);
    client->close();
    std::cout << "ok\n";
}
