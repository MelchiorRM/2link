add_library(twolink_transfer src/hash.cpp src/payloads.cpp)
add_library(twolink::transfer ALIAS twolink_transfer)
target_include_directories(twolink_transfer PUBLIC include)
target_link_libraries(twolink_transfer
  PRIVATE twolink::core BLAKE3::blake3 twolink::options)
