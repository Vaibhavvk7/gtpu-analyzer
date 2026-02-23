cmake_minimum_required(VERSION 3.16)
project(gtpu_analyzer CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_path(PCAP_INCLUDE_DIR pcap.h)
find_library(PCAP_LIBRARY pcap)

if(NOT PCAP_INCLUDE_DIR OR NOT PCAP_LIBRARY)
  message(FATAL_ERROR "libpcap not found. Install libpcap-dev (Linux) or libpcap (brew).")
endif()

include_directories(${PCAP_INCLUDE_DIR} include)

add_executable(gtpu_analyzer
  src/main.cpp
  src/gtpu.cpp
  src/stats.cpp
  src/util.cpp
)

target_link_libraries(gtpu_analyzer ${PCAP_LIBRARY})