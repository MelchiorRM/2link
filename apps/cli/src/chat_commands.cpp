#include "chat_commands.hpp"

#include <cstdint>
#include <cstdio>

namespace twolink::cli {

namespace {

std::string_view trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return s;
}

std::optional<std::uint32_t> parse_number(std::string_view s) {
  if (s.empty() || s.size() > 10) return std::nullopt;
  std::uint64_t v = 0;
  for (const char c : s) {
    if (c < '0' || c > '9') return std::nullopt;
    v = v * 10 + static_cast<std::uint64_t>(c - '0');
  }
  if (v == 0 || v > 0xFFFF'FFFFu) return std::nullopt;
  return static_cast<std::uint32_t>(v);
}

ChatCommand invalid(std::string why) { return {ChatCommand::Kind::kInvalid, std::move(why), {}}; }

}  // namespace

ChatCommand parse_chat_line(std::string_view line) {
  if (!line.starts_with('/')) return {ChatCommand::Kind::kMessage, std::string(line), {}};
  if (line.starts_with("//")) return {ChatCommand::Kind::kMessage, std::string(line.substr(1)), {}};

  const auto space = line.find_first_of(" \t");
  const std::string_view name = line.substr(0, space);
  const std::string_view arg = space == std::string_view::npos ? std::string_view{} : trim(line.substr(space));
  using Kind = ChatCommand::Kind;

  if (name == "/quit" || name == "/help" || name == "/transfers") {
    if (!arg.empty()) return invalid(std::string(name) + " takes no argument");
    return {name == "/quit" ? Kind::kQuit : name == "/help" ? Kind::kHelp : Kind::kTransfers, {}, {}};
  }
  if (name == "/send") {
    std::string_view path = arg;
    // Paths pasted with quotes around them (Windows "Copy as path").
    if (path.size() >= 2 && path.front() == '"' && path.back() == '"') path = path.substr(1, path.size() - 2);
    if (path.empty()) return invalid("usage: /send <file>");
    return {Kind::kSend, std::string(path), {}};
  }
  if (name == "/accept" || name == "/reject" || name == "/cancel") {
    const Kind kind = name == "/accept" ? Kind::kAccept : name == "/reject" ? Kind::kReject : Kind::kCancel;
    if (arg.empty()) return {kind, {}, std::nullopt};
    if (kind == Kind::kCancel && (arg.front() == 'r' || arg.front() == 'R')) {
      const auto n = parse_number(arg.substr(1));
      if (!n) return invalid("usage: /cancel [<transfer number> | r<number>]");
      return {kind, {}, n, true};
    }
    const auto id = parse_number(arg);
    if (!id) return invalid("usage: " + std::string(name) + " [<transfer number>]");
    return {kind, {}, id};
  }
  return invalid("unknown command " + std::string(name) + " (/help lists them; start with // to send a /)");
}

std::string chat_help() {
  return "  /send <file>       offer a file to the other device\n"
         "  /accept [n]        accept incoming transfer n (or the only one waiting)\n"
         "  /reject [n]        decline incoming transfer n\n"
         "  /cancel [n]        stop transfer n, in either direction\n"
         "  /cancel rn         drop interrupted transfer rn, so it does not continue\n"
         "  /transfers         list transfers and their progress\n"
         "  /quit              leave (transfers pause and continue next time, if the\n"
         "                     other device's 2link can resume them)\n"
         "  //text             send a message that starts with /\n";
}

std::string format_size(std::uint64_t bytes) {
  if (bytes < 1024) return std::to_string(bytes) + " B";
  static constexpr const char* kUnits[] = {"KiB", "MiB", "GiB", "TiB"};
  double v = static_cast<double>(bytes) / 1024.0;
  std::size_t u = 0;
  while (v >= 1024.0 && u + 1 < std::size(kUnits)) {
    v /= 1024.0;
    ++u;
  }
  char buf[32];
  std::snprintf(buf, sizeof buf, "%.1f %s", v, kUnits[u]);
  return buf;
}

std::string format_age(std::int64_t seconds) {
  if (seconds < 60) return "less than a minute";
  if (seconds < 3600) return std::to_string(seconds / 60) + " min";
  return std::to_string(seconds / 3600) + " h";
}

std::string format_percent(std::uint64_t done, std::uint64_t total) {
  if (total == 0) return "100%";
  const std::uint64_t pct = total > UINT64_MAX / 100 ? done / (total / 100) : done * 100 / total;
  if (done < total) return std::to_string(pct > 99 ? 99 : pct) + "%";  // never 100% before it is done
  return "100%";
}

std::string format_duration(double seconds) {
  char buf[32];
  if (seconds < 60.0) {
    std::snprintf(buf, sizeof buf, "%.1f s", seconds);
  } else {
    const auto total = static_cast<unsigned long long>(seconds);
    std::snprintf(buf, sizeof buf, "%llu min %02llu s", total / 60, total % 60);
  }
  return buf;
}

std::string format_rate(std::uint64_t bytes, double seconds) {
  if (seconds <= 0.0) return "-";
  return format_size(static_cast<std::uint64_t>(static_cast<double>(bytes) / seconds)) + "/s";
}

}  // namespace twolink::cli
