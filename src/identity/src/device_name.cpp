#include "twolink/identity/device_name.hpp"

#include <span>
#include <utility>
#include <vector>

#include "twolink/identity/private_file.hpp"
#include "twolink/core/utf8.hpp"

namespace twolink::identity {

namespace {

bool valid(std::string_view name) {
  return !name.empty() && name.size() <= kMaxDeviceNameBytes && is_valid_utf8(name);
}

}  // namespace

DeviceNameStatus load_device_name(const std::filesystem::path& file, std::string& out) {
  std::vector<std::uint8_t> bytes;
  switch (detail::read_private_file(file, kMaxDeviceNameBytes, bytes)) {
    case detail::FileStatus::kOk: break;
    case detail::FileStatus::kNotFound: return DeviceNameStatus::kNotFound;
    case detail::FileStatus::kTooLarge: return DeviceNameStatus::kInvalid;
    case detail::FileStatus::kInsecure:
    case detail::FileStatus::kIoError: return DeviceNameStatus::kIoError;
  }
  std::string name(bytes.begin(), bytes.end());
  if (!valid(name)) return DeviceNameStatus::kInvalid;
  out = std::move(name);
  return DeviceNameStatus::kOk;
}

DeviceNameStatus save_device_name(const std::filesystem::path& file, std::string_view name) {
  if (!valid(name)) return DeviceNameStatus::kInvalid;
  if (detail::ensure_private_dir(file.parent_path()) != detail::FileStatus::kOk) {
    return DeviceNameStatus::kIoError;
  }
  const std::span<const std::uint8_t> data(reinterpret_cast<const std::uint8_t*>(name.data()),
                                           name.size());
  return detail::replace_private_file(file, data) == detail::FileStatus::kOk
             ? DeviceNameStatus::kOk
             : DeviceNameStatus::kIoError;
}

}  // namespace twolink::identity
