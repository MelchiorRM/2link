#pragma once

// The device name chosen with `--name`, kept in the data directory so every
// command uses it. It is not secret and not integrity-protected: anyone who can
// change it can also change the device key. Peers receive it in the handshake
// and treat it as an unverified label (spec §4.6).

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace twolink::identity {

inline constexpr std::size_t kMaxDeviceNameBytes = 64;

enum class DeviceNameStatus : std::uint8_t {
  kOk,
  kNotFound,  // no name saved yet
  kInvalid,   // empty, over 64 bytes or not UTF-8
  kIoError,
};

// Reads the saved name; out is only written on kOk.
[[nodiscard]] DeviceNameStatus load_device_name(const std::filesystem::path& file,
                                                std::string& out);

// Saves name (1..64 bytes of UTF-8), replacing the file atomically.
[[nodiscard]] DeviceNameStatus save_device_name(const std::filesystem::path& file,
                                                std::string_view name);

}  // namespace twolink::identity
