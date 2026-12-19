add_library(twolink_transfer src/hash.cpp src/payloads.cpp src/names.cpp src/file_io.cpp
  src/engine.cpp src/store.cpp)
if(WIN32)
  target_sources(twolink_transfer PRIVATE src/file_io_windows.cpp)
else()
  target_sources(twolink_transfer PRIVATE src/file_io_posix.cpp)
endif()
add_library(twolink::transfer ALIAS twolink_transfer)
target_include_directories(twolink_transfer PUBLIC include)
target_link_libraries(twolink_transfer
  PUBLIC twolink::core twolink::framing twolink::identity
  PRIVATE BLAKE3::blake3 unofficial-sodium::sodium twolink::options)
