cmake_minimum_required(VERSION 3.5...3.29)
option(DUCKDB_WASM_EXTENSION "Whether compiling for Wasm target" OFF)

if(NOT DEFINED EXTENSION_NAME)
    message(FATAL_ERROR "DuckDB extension name is required")
endif()
foreach(part MAJOR MINOR PATCH)
    if(DEFINED TARGET_DUCKDB_VERSION_${part})
        add_definitions(-DDUCKDB_EXTENSION_API_VERSION_${part}=${TARGET_DUCKDB_VERSION_${part}})
    endif()
endforeach()
add_definitions(-DDUCKDB_EXTENSION_NAME=${EXTENSION_NAME})

project(${EXTENSION_NAME} LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(EXTENSION_SOURCES
    src/address.cpp
    src/checks.cpp
    src/mail.cpp
    src/parser.cpp
    src/zonefile.cpp
)
if(DUCKDB_WASM_EXTENSION)
    add_library(${EXTENSION_NAME} STATIC ${EXTENSION_SOURCES})
else()
    add_library(${EXTENSION_NAME} SHARED ${EXTENSION_SOURCES})
endif()

set_target_properties(${EXTENSION_NAME} PROPERTIES CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
target_include_directories(${EXTENSION_NAME} PRIVATE src/include duckdb_capi)

# The file has to work on a machine without the C++ library of this compiler
if(MINGW)
    target_link_options(${EXTENSION_NAME} PRIVATE -static -s)
elseif(UNIX AND NOT APPLE AND NOT DUCKDB_WASM_EXTENSION)
    target_link_options(${EXTENSION_NAME} PRIVATE -static-libstdc++ -static-libgcc -Wl,--exclude-libs,ALL -s)
endif()
