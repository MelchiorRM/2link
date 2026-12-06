# All third-party packages come from vcpkg (vcpkg.json, manifest mode).

find_package(unofficial-sodium CONFIG REQUIRED)
find_package(asio CONFIG REQUIRED)  # standalone Asio, header-only (target asio::asio)
find_package(BLAKE3 CONFIG REQUIRED)  # target BLAKE3::blake3

if(TWOLINK_BUILD_TESTS)
  find_package(GTest CONFIG REQUIRED)
endif()

# Later phases: SQLite (Phase 7). noise-c is built by
# third_party/noise-c.
