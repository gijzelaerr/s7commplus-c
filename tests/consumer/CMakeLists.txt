# A project that uses an installed s7commplus; CI's install job builds it.
cmake_minimum_required(VERSION 3.21)
project(s7commplus-consumer LANGUAGES C CXX)
find_package(s7commplus 0.2 REQUIRED)
add_executable(consumer-c main.c)
target_link_libraries(consumer-c PRIVATE s7commplus::s7commplus)
add_executable(consumer-cpp main.cpp)
target_link_libraries(consumer-cpp PRIVATE s7commplus::cpp)
