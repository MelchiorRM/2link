// 2link command-line front end (spec v0.1.3, Phase 1).

#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include "src/app.hpp"
#include "src/args.hpp"

namespace {

#ifdef _WIN32
// True when Windows created a console just for us, i.e. 2link.exe was opened
// from Explorer: the window would close as soon as we exit.
bool own_console() {
  DWORD ids[2];
  return GetConsoleProcessList(ids, 2) == 1;
}
#endif

}  // namespace

int main(int argc, char** argv) {
#ifdef _WIN32
  SetConsoleOutputCP(CP_UTF8);  // names and messages are UTF-8 (spec §1)
  SetConsoleCP(CP_UTF8);
  if (argc == 1 && own_console()) {
    std::cout << "2link is a command-line program. Open a terminal in this folder\n"
                 "(right-click > Open in Terminal) and run, for example:\n\n"
                 "  .\\2link.exe help\n"
                 "  .\\2link.exe pair --listen\n\n"
                 "Press Enter to close this window."
              << std::flush;
    std::string ignored;
    std::getline(std::cin, ignored);
    return 0;
  }
#endif
  std::vector<std::string_view> args(argv + 1, argv + argc);
  const auto parsed = twolink::cli::parse_args(args);
  if (const auto* error = std::get_if<std::string>(&parsed)) {
    std::cerr << "2link: " << *error << "\n\n" << twolink::cli::usage();
    return 2;
  }
  const int code = twolink::cli::run(std::get<twolink::cli::Command>(parsed), std::cout, std::cerr);
  std::cout.flush();
  std::cerr.flush();
  // Not a normal return: the stdin reader thread is still blocked in read()
  // holding stdin's lock, and exit() would wait for that lock while flushing
  // every stdio stream (glibc), i.e. until the user types another line.
  // Everything that must be saved is saved by now.
  std::_Exit(code);
}
