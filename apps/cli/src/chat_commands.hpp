#pragma once

// What the user types in `2link chat`: messages and slash commands
// (/send, /accept, /reject, /cancel, /transfers, /help, /quit).
// "/cancel r2" drops interrupted transfer r2 (spec v0.3 §3.3.7).

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace twolink::cli {

struct ChatCommand {
  enum class Kind : std::uint8_t {
    kMessage,    // `text` is the message ("//x" sends "/x")
    kQuit,
    kHelp,
    kSend,       // `text` is the path
    kAccept,     // `id`: the transfer number, or none for "the only one"
    kReject,
    kCancel,
    kTransfers,
    kInvalid,    // `text` says what is wrong
  };
  Kind kind = Kind::kMessage;
  std::string text;
  std::optional<std::uint32_t> id;
  bool interrupted = false;  // /cancel rN: `id` is N, an interrupted transfer
};

[[nodiscard]] ChatCommand parse_chat_line(std::string_view line);

[[nodiscard]] std::string chat_help();

// "512 B", "3.2 KiB", "1.5 MiB", "2.0 GiB".
[[nodiscard]] std::string format_size(std::uint64_t bytes);

// "less than a minute", "12 min", "3 h" (rounded down).
[[nodiscard]] std::string format_age(std::int64_t seconds);

// "45%" of `done` out of `total` (an empty file is 100%).
[[nodiscard]] std::string format_percent(std::uint64_t done, std::uint64_t total);

// "3.2 s" / "4 min 05 s" and "132.4 MiB/s" for a finished transfer (P2/P3).
[[nodiscard]] std::string format_duration(double seconds);
[[nodiscard]] std::string format_rate(std::uint64_t bytes, double seconds);

}  // namespace twolink::cli
