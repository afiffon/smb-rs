// Throughput of the C++ bindings. Compare with `cargo run --example bench`.
#include "env.hpp"
#include "smb_ffi.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>

int main() {
    using namespace smb_ffi;
    using Clock = std::chrono::steady_clock;
    constexpr size_t TOTAL = 64 << 20;
    auto client = Client::init({});
    client->connect_share(SHARE, USER, PASSWORD);
    const std::string path = SHARE + "\\ffi_bench_cpp.bin";
    auto file = client->open(path, OpenMode::kTruncate);
    for (size_t block : {size_t(64) << 10, size_t(1) << 20}) {
        std::vector<uint8_t> data(block, 0xA5);
        double write = 1e9, read = 1e9;
        for (int round = 0; round < 3; round++) {
            auto start = Clock::now();
            for (size_t offset = 0; offset < TOTAL; offset += block) file->write_at(offset, data);
            write = std::min(write, std::chrono::duration<double>(Clock::now() - start).count());
            start = Clock::now();
            for (size_t offset = 0; offset < TOTAL; offset += block)
                if (file->read_at(offset, block).size() != block) return 1;
            read = std::min(read, std::chrono::duration<double>(Clock::now() - start).count());
        }
        const double mb = TOTAL >> 20;
        std::printf("c++    %4zu KiB  write %7.1f MiB/s  read %7.1f MiB/s\n", block >> 10,
                    mb / write, mb / read);
    }
    file->close();
    client->delete_path(path);
    client->close();
}
