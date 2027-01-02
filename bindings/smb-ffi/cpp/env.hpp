#pragma once
#include <cstdlib>
#include <string>

inline std::string env(const char *name, const char *fallback) {
    const char *value = std::getenv(name);
    return value ? value : fallback;
}
inline const std::string SERVER = env("SMB_RUST_TESTS_SERVER", "127.0.0.1");
inline const std::string USER = env("SMB_RUST_TESTS_USER_NAME", "LocalAdmin");
inline const std::string PASSWORD = env("SMB_RUST_TESTS_PASSWORD", "123456");
inline const std::string SHARE = "\\\\" + SERVER + "\\MyShare";
