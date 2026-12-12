# SPDX-FileCopyrightText: Copyright (c) 2024 Cisco Systems
# SPDX-License-Identifier: BSD-2-Clause

cmake_minimum_required(VERSION 3.16)

set(CMAKE_POLICY_VERSION_MINIMUM 3.5)

# Official major.minor.bug. `make release` increments the bug number and tags vMajor.Minor.Bug.
# A checkout of that tag embeds this value. Every other commit embeds dev-<git commit>.
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" MOQ_FABRIC_OFFICIAL_VERSION)
string(STRIP "${MOQ_FABRIC_OFFICIAL_VERSION}" MOQ_FABRIC_OFFICIAL_VERSION)
if(NOT MOQ_FABRIC_OFFICIAL_VERSION MATCHES "^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$")
    message(FATAL_ERROR "VERSION must be major.minor.bug, found '${MOQ_FABRIC_OFFICIAL_VERSION}'")
endif()

project(moq-fabric
        VERSION ${MOQ_FABRIC_OFFICIAL_VERSION}
        DESCRIPTION "C++ library for a Media Over QUIC (MoQ) relay fabric"
        LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(CMAKE_PROJECT_NAME STREQUAL PROJECT_NAME)
    set(MOQ_FABRIC_IS_TOP_LEVEL ON)
endif()

# Off when LAPS (or another parent) adds this project. On for a standalone build.
# A parent can still turn either one on.
if(MOQ_FABRIC_IS_TOP_LEVEL)
    set(_moq_fabric_build_extra_default ON)
else()
    set(_moq_fabric_build_extra_default OFF)
endif()
option(MOQ_FABRIC_BUILD_TESTS "Build moq-fabric tests" ${_moq_fabric_build_extra_default})
option(MOQ_FABRIC_BUILD_EXAMPLES "Build moq-fabric examples" ${_moq_fabric_build_extra_default})

list(PREPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(CPM)

# QUIC is picoquic. A parent that already built it, such as LAPS via libquicr, keeps that target.
# Picoquic's TLS is picotls. A standalone build has no picotls on the search path, so picoquic
# fetches it. Homebrew OpenSSL is not on the default search path.
if(NOT TARGET picoquic-core)
    if(APPLE AND NOT OPENSSL_ROOT_DIR AND EXISTS "/opt/homebrew/opt/openssl@3")
        set(OPENSSL_ROOT_DIR "/opt/homebrew/opt/openssl@3" CACHE PATH "Homebrew OpenSSL" FORCE)
    endif()
    set(BUILD_DEMO OFF CACHE BOOL "" FORCE)
    set(BUILD_HTTP OFF CACHE BOOL "" FORCE)
    set(BUILD_LOGLIB OFF CACHE BOOL "" FORCE)
    set(BUILD_LOGREADER OFF CACHE BOOL "" FORCE)
    set(BUILD_PQBENCH OFF CACHE BOOL "" FORCE)
    set(PICOQUIC_FETCH_PTLS ON CACHE BOOL "Fetch PicoTLS during configuration" FORCE)
    set(picotls_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    CPMAddPackage(
        NAME picoquic
        GITHUB_REPOSITORY private-octopus/picoquic
        GIT_TAG v2026.11.16.e71ab16
        OPTIONS
            "BUILD_DEMO OFF"
            "BUILD_HTTP OFF"
            "BUILD_LOGLIB OFF"
            "BUILD_LOGREADER OFF"
            "BUILD_PQBENCH OFF"
            "PICOQUIC_FETCH_PTLS ON"
    )
    if(WIN32 AND TARGET picoquic-core)
        get_target_property(_picoquic_src picoquic-core SOURCE_DIR)
        if(_picoquic_src)
            set(_picoquic_sockloop "${_picoquic_src}/picoquic/sockloop.c")
            execute_process(
                COMMAND ${CMAKE_COMMAND}
                    -DSOURCE=${_picoquic_sockloop}
                    -P ${CMAKE_CURRENT_LIST_DIR}/cmake/PatchPicoquicWindows.cmake
                RESULT_VARIABLE _picoquic_patch_result
            )
            if(NOT _picoquic_patch_result EQUAL 0)
                message(FATAL_ERROR "Failed to patch picoquic Windows receive handling")
            endif()
        endif()
    endif()
    # picotls.h includes wincompat.h. That header lives in the Visual Studio
    # tree, which the CMake build does not put on the include path. gettimeofday
    # is implemented next to it. The picotls test programs are not part of this
    # library and fail the same way, so leave them out of the default build.
    if(WIN32 AND TARGET picotls-core)
        get_target_property(_picotls_src picotls-core SOURCE_DIR)
        set(_picotls_win "${_picotls_src}/picotlsvs/picotls")
        if(EXISTS "${_picotls_win}/wincompat.h")
            get_property(_picotls_targets DIRECTORY "${_picotls_src}" PROPERTY BUILDSYSTEM_TARGETS)
            foreach(_picotls_tgt IN LISTS _picotls_targets)
                get_target_property(_picotls_type ${_picotls_tgt} TYPE)
                # picotls adds a custom target named check. Include directories apply only to libraries and programs.
                if(_picotls_type STREQUAL "UTILITY" OR _picotls_type STREQUAL "INTERFACE_LIBRARY")
                    continue()
                endif()
                # The compat headers live under the build tree. BUILD_INTERFACE keeps
                # them on the compile line without exporting that path.
                target_include_directories(${_picotls_tgt} PUBLIC "$<BUILD_INTERFACE:${_picotls_win}>")
                if(_picotls_type STREQUAL "EXECUTABLE")
                    set_target_properties(${_picotls_tgt} PROPERTIES EXCLUDE_FROM_ALL TRUE)
                endif()
            endforeach()
            target_sources(picotls-core PRIVATE "${_picotls_win}/wintimeofday.c")
            if(TARGET picotls-minicrypto)
                # picotls already linked this target with the plain signature.
                target_link_libraries(picotls-minicrypto bcrypt)
            endif()
        endif()
    endif()
endif()

if(NOT TARGET spdlog::spdlog)
    if(TARGET fmt::fmt)
        set(SPDLOG_FMT_EXTERNAL ON CACHE BOOL "Use the fmt already present in the build" FORCE)
    endif()
    CPMAddPackage("gh:gabime/spdlog@1.17.0")
endif()

add_library(moq-fabric STATIC
    src/peer_manager.cc
    src/fabric/engine.cc
    src/fabric/engine_requests.cc
    src/fabric/peer_session.cc
    src/fabric/quic_transport.cc
    src/fabric/forwarding_base.cc
    src/fabric/messages/connect.cc
    src/fabric/messages/connect_response.cc
    src/fabric/messages/info_base.cc
    src/fabric/messages/node_info.cc
    src/fabric/messages/request.cc
    src/fabric/messages/subscribe_node_set.cc
    src/fabric/messages/data_header.cc
)
add_library(moq::fabric ALIAS moq-fabric)

# `make release` exports MOQ_FABRIC_RELEASE=1 before the tag exists.
# A commit that carries the tag v<VERSION> also embeds the official version, including when a
# parent project such as LAPS configures this tree. Every other commit embeds dev-<commit>.
# `make build` configures on every run, so the hash tracks HEAD. The request file is
# rewritten only when the string changes, and that file is the source of the generated unit.
set(MOQ_FABRIC_VERSION_STRING "")
if("$ENV{MOQ_FABRIC_RELEASE}" STREQUAL "1")
    set(MOQ_FABRIC_VERSION_STRING "${MOQ_FABRIC_OFFICIAL_VERSION}")
else()
    execute_process(
        COMMAND git -C "${CMAKE_CURRENT_SOURCE_DIR}" tag --points-at HEAD
        OUTPUT_VARIABLE _moq_fabric_git_tags
        OUTPUT_STRIP_TRAILING_WHITESPACE
        RESULT_VARIABLE _moq_fabric_git_tag_result
        ERROR_QUIET
    )
    if(_moq_fabric_git_tag_result EQUAL 0)
        string(REPLACE "\n" ";" _moq_fabric_git_tags "${_moq_fabric_git_tags}")
        if("v${MOQ_FABRIC_OFFICIAL_VERSION}" IN_LIST _moq_fabric_git_tags)
            set(MOQ_FABRIC_VERSION_STRING "${MOQ_FABRIC_OFFICIAL_VERSION}")
        endif()
    endif()
endif()

if(NOT MOQ_FABRIC_VERSION_STRING)
    execute_process(
        COMMAND git -C "${CMAKE_CURRENT_SOURCE_DIR}" rev-parse HEAD
        OUTPUT_VARIABLE _moq_fabric_git_hash
        OUTPUT_STRIP_TRAILING_WHITESPACE
        RESULT_VARIABLE _moq_fabric_git_result
        ERROR_QUIET
    )
    if(NOT _moq_fabric_git_result EQUAL 0 OR NOT _moq_fabric_git_hash MATCHES "^[0-9a-fA-F]+$")
        set(MOQ_FABRIC_VERSION_STRING "dev-unknown")
    else()
        string(TOLOWER "${_moq_fabric_git_hash}" _moq_fabric_git_hash)
        set(MOQ_FABRIC_VERSION_STRING "dev-${_moq_fabric_git_hash}")
    endif()
endif()

set(_moq_fabric_version_request "${CMAKE_CURRENT_BINARY_DIR}/generated/moq-fabric-version.txt")
set(_moq_fabric_version_write TRUE)
if(EXISTS "${_moq_fabric_version_request}")
    file(READ "${_moq_fabric_version_request}" _moq_fabric_version_current)
    string(STRIP "${_moq_fabric_version_current}" _moq_fabric_version_current)
    if(_moq_fabric_version_current STREQUAL "${MOQ_FABRIC_VERSION_STRING}")
        set(_moq_fabric_version_write FALSE)
    endif()
endif()
if(_moq_fabric_version_write)
    file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/generated")
    file(WRITE "${_moq_fabric_version_request}" "${MOQ_FABRIC_VERSION_STRING}\n")
endif()

set(MOQ_FABRIC_VERSION_SOURCE "${CMAKE_CURRENT_BINARY_DIR}/generated/moq_fabric_version.cc")
add_custom_command(
    OUTPUT "${MOQ_FABRIC_VERSION_SOURCE}"
    COMMAND ${CMAKE_COMMAND}
        "-DREQUEST=${_moq_fabric_version_request}"
        "-DTMP=${MOQ_FABRIC_VERSION_SOURCE}.tmp"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/WriteVersion.cmake"
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${MOQ_FABRIC_VERSION_SOURCE}.tmp"
        "${MOQ_FABRIC_VERSION_SOURCE}"
    DEPENDS
        "${_moq_fabric_version_request}"
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/WriteVersion.cmake"
    VERBATIM
)
set_source_files_properties("${MOQ_FABRIC_VERSION_SOURCE}" PROPERTIES GENERATED TRUE)
target_sources(moq-fabric PRIVATE "${MOQ_FABRIC_VERSION_SOURCE}")

target_include_directories(moq-fabric
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_link_libraries(moq-fabric PUBLIC picoquic-core spdlog::spdlog)

# Static picoquic calls Winsock and IP Helper. Those imports are resolved when
# the final executable is linked, so they have to travel with this library.
if(WIN32)
    target_link_libraries(moq-fabric PUBLIC ws2_32 iphlpapi crypt32 bcrypt)
endif()

target_compile_options(moq-fabric
    PRIVATE
    $<$<OR:$<CXX_COMPILER_ID:Clang>,$<CXX_COMPILER_ID:AppleClang>,$<CXX_COMPILER_ID:GNU>>:-Wall -Wextra -Wpedantic>
)

set_target_properties(moq-fabric PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED YES
    CXX_EXTENSIONS OFF
)

if(MOQ_FABRIC_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

if(MOQ_FABRIC_BUILD_TESTS)
    enable_testing()
    add_subdirectory(test)
endif()
