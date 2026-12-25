cmake_minimum_required(VERSION 3.20)

if(POLICY CMP0091)
    cmake_policy(SET CMP0091 NEW)
endif()

project(achievement_unlock VERSION 0.1.0 LANGUAGES CXX)

# Raw game reads and compare-exchange rely on MSVC's structured exception
# handling. There is deliberately no MinGW/clang/GCC build of this plugin.
if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR
   NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
    message(FATAL_ERROR "achievement-unlock requires MSVC x64 (cl.exe). "
                        "Non-MSVC builds lack the required SEH guards.")
endif()

# Every configuration uses the static MSVC runtime (/MT, or /MTd for Debug).
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(achievement_unlock SHARED
    src/dllmain.cpp
    src/plugin.cpp
    src/config.cpp
    src/patch.cpp
    src/log.cpp
)

target_include_directories(achievement_unlock PRIVATE src)

target_compile_definitions(achievement_unlock PRIVATE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _CRT_SECURE_NO_WARNINGS
    _WIN32_WINNT=0x0601
)

target_compile_options(achievement_unlock PRIVATE /W4 /permissive- /utf-8)
set_property(TARGET achievement_unlock PROPERTY MSVC_RUNTIME_LIBRARY
    "MultiThreaded$<$<CONFIG:Debug>:Debug>")

set_target_properties(achievement_unlock PROPERTIES
    OUTPUT_NAME "achievement_unlock"
    PREFIX ""
)

# A directly usable plugin folder for local installs:
#   build\plugin\achievement-unlock
set(PLUGIN_DIR "${CMAKE_BINARY_DIR}/plugin/achievement-unlock")
add_custom_target(achievement_unlock_plugin ALL
    COMMAND ${CMAKE_COMMAND} -E make_directory "${PLUGIN_DIR}/defaults"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${PLUGIN_DIR}/docs"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "$<TARGET_FILE:achievement_unlock>" "${PLUGIN_DIR}/"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/plugin/stl-plugin.json" "${PLUGIN_DIR}/"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/plugin/defaults/achievement_unlock.ini" "${PLUGIN_DIR}/defaults/"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/README.md" "${PLUGIN_DIR}/"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/LICENSE" "${PLUGIN_DIR}/"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_SOURCE_DIR}/docs/IMPLEMENTATION.md" "${PLUGIN_DIR}/docs/"
    DEPENDS achievement_unlock
    COMMENT "Assembling ${PLUGIN_DIR}"
)
