#pragma once

// File names on both ends of a transfer (spec v0.2 §3.3.2, §3.3.6; threat
// model F1).

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace twolink::transfer {

// Longest local name produced, in bytes. Leaves room for " (9999)" within the
// 255-unit limit of common file systems (ext4: bytes, NTFS: UTF-16 units).
inline constexpr std::size_t kMaxLocalName = 240;

// Receiver: maps a FILE_NAME that passed is_valid_file_name() to a name that is
// a single, safe component on Windows and POSIX alike:
// - < > : " | ? * , C1 controls (U+0080-U+009F) and bidirectional overrides
//   (U+202A-U+202E, U+2066-U+2069) become '_';
// - trailing dots and spaces are removed;
// - a reserved device name (CON, PRN, AUX, NUL, COM1-9, LPT1-9, any case, with
//   or without an extension) and a name that looks like our temporary files
//   (".2link-...") get a '_' prefix;
// - a name left empty becomes "file";
// - a name over kMaxLocalName bytes is shortened at a UTF-8 boundary, keeping
//   an extension of up to 16 bytes.
[[nodiscard]] std::string local_file_name(std::string_view wire_name);

// "name (n).ext" for n >= 1; n == 0 returns name unchanged. The extension is
// the part after the last '.', unless that dot starts the name.
[[nodiscard]] std::string numbered_name(std::string_view name, unsigned n);

// Sender: FILE_NAME for a local path: its final component as UTF-8, with '\'
// and control characters replaced by '_' and shortened to 255 bytes.
// Nothing if the path has no final component or it is not valid UTF-8.
[[nodiscard]] std::optional<std::string> wire_file_name(const std::filesystem::path& path);

// UTF-8 <-> std::filesystem::path, correct on Windows too.
[[nodiscard]] std::filesystem::path path_from_utf8(std::string_view utf8);
[[nodiscard]] std::string path_to_utf8(const std::filesystem::path& path);

}  // namespace twolink::transfer
