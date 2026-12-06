#include "twolink/transfer/names.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>

#include "twolink/core/utf8.hpp"
#include "twolink/transfer/payloads.hpp"

namespace twolink::transfer {

namespace {

constexpr std::size_t kMaxKeptExtension = 16;
constexpr std::string_view kTempPrefix = ".2link-";

// Length of the UTF-8 sequence starting with lead byte b (input is valid UTF-8).
std::size_t sequence_length(unsigned char b) {
  if (b < 0x80) return 1;
  if (b < 0xE0) return 2;
  if (b < 0xF0) return 3;
  return 4;
}

std::uint32_t decode_at(std::string_view s, std::size_t i, std::size_t n) {
  const auto b = [&](std::size_t k) { return static_cast<std::uint32_t>(static_cast<unsigned char>(s[i + k])); };
  switch (n) {
    case 1: return b(0);
    case 2: return ((b(0) & 0x1F) << 6) | (b(1) & 0x3F);
    case 3: return ((b(0) & 0x0F) << 12) | ((b(1) & 0x3F) << 6) | (b(2) & 0x3F);
    default: return ((b(0) & 0x07) << 18) | ((b(1) & 0x3F) << 12) | ((b(2) & 0x3F) << 6) | (b(3) & 0x3F);
  }
}

bool replaced_code_point(std::uint32_t cp) {
  switch (cp) {
    case '<': case '>': case ':': case '"': case '|': case '?': case '*':
    case '/': case '\\': return true;
    default: break;
  }
  return cp < 0x20 || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F) ||
         (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069);
}

// Largest prefix of s of at most max bytes that ends on a UTF-8 boundary.
std::string_view utf8_prefix(std::string_view s, std::size_t max) {
  if (s.size() <= max) return s;
  std::size_t end = max;
  while (end > 0 && (static_cast<unsigned char>(s[end]) & 0xC0) == 0x80) --end;
  return s.substr(0, end);
}

std::string lower_ascii(std::string_view s) {
  std::string out(s);
  std::transform(out.begin(), out.end(), out.begin(),
                 [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return out;
}

bool is_reserved_device_name(std::string_view name) {
  // Windows ignores the extension and trailing spaces: "con .txt" is CON.
  std::string_view base = name.substr(0, name.find('.'));
  while (!base.empty() && base.back() == ' ') base.remove_suffix(1);
  const std::string b = lower_ascii(base);
  if (b == "con" || b == "prn" || b == "aux" || b == "nul") return true;
  return b.size() == 4 && (b.starts_with("com") || b.starts_with("lpt")) && b[3] >= '1' &&
         b[3] <= '9';
}

// Position of the extension's dot, or npos.
std::size_t extension_dot(std::string_view name) {
  const auto dot = name.rfind('.');
  return dot == 0 ? std::string_view::npos : dot;
}

}  // namespace

std::string local_file_name(std::string_view wire_name) {
  std::string out;
  out.reserve(wire_name.size());
  for (std::size_t i = 0; i < wire_name.size();) {
    const std::size_t n = std::min(sequence_length(static_cast<unsigned char>(wire_name[i])),
                                   wire_name.size() - i);
    if (replaced_code_point(decode_at(wire_name, i, n))) {
      out += '_';
    } else {
      out.append(wire_name.substr(i, n));
    }
    i += n;
  }
  while (!out.empty() && (out.back() == '.' || out.back() == ' ')) out.pop_back();
  if (out.empty()) out = "file";

  if (out.size() > kMaxLocalName) {
    const std::size_t dot = extension_dot(out);
    std::string ext;
    if (dot != std::string::npos && out.size() - dot <= kMaxKeptExtension) ext = out.substr(dot);
    std::string stem(utf8_prefix(out, kMaxLocalName - ext.size()));
    while (!stem.empty() && (stem.back() == '.' || stem.back() == ' ')) stem.pop_back();
    if (stem.empty()) stem = "file";
    out = stem + ext;
  }
  if (is_reserved_device_name(out) || out.starts_with(kTempPrefix)) out.insert(out.begin(), '_');
  return out;
}

std::string numbered_name(std::string_view name, unsigned n) {
  if (n == 0) return std::string(name);
  const std::string suffix = " (" + std::to_string(n) + ")";
  const std::size_t dot = extension_dot(name);
  if (dot == std::string_view::npos) return std::string(name) + suffix;
  return std::string(name.substr(0, dot)) + suffix + std::string(name.substr(dot));
}

std::filesystem::path path_from_utf8(std::string_view utf8) {
  return std::filesystem::path(std::u8string(utf8.begin(), utf8.end()));
}

std::string path_to_utf8(const std::filesystem::path& path) {
  const std::u8string s = path.u8string();
  return std::string(s.begin(), s.end());
}

std::optional<std::string> wire_file_name(const std::filesystem::path& path) {
  std::string name;
  try {
    name = path_to_utf8(path.filename());
  } catch (const std::exception&) {  // not convertible (invalid UTF-16 on Windows)
    return std::nullopt;
  }
  if (name.empty() || name == "." || name == ".." || !is_valid_utf8(name)) return std::nullopt;
  for (char& c : name) {
    const auto u = static_cast<unsigned char>(c);
    if (u < 0x20 || u == 0x7F || c == '\\') c = '_';
  }
  name = std::string(utf8_prefix(name, kMaxFileName));
  if (!is_valid_file_name(name)) return std::nullopt;
  return name;
}

}  // namespace twolink::transfer
