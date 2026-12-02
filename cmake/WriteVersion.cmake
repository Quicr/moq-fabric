# Writes the C++ source that defines moq::fabric::LibraryVersion().
# REQUEST is a one-line version string. It is allow-listed before it is placed in a string literal.

if(NOT DEFINED REQUEST OR NOT DEFINED TMP)
    message(FATAL_ERROR "WriteVersion requires REQUEST and TMP")
endif()
if(NOT EXISTS "${REQUEST}")
    message(FATAL_ERROR "Version request file is missing: ${REQUEST}")
endif()

file(READ "${REQUEST}" version)
string(STRIP "${version}" version)
if(NOT version MATCHES "^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$"
   AND NOT version MATCHES "^dev-[0-9a-f]+$"
   AND NOT version STREQUAL "dev-unknown")
    message(FATAL_ERROR "Refusing to embed version '${version}'")
endif()

get_filename_component(out_dir "${TMP}" DIRECTORY)
file(MAKE_DIRECTORY "${out_dir}")
file(WRITE "${TMP}"
"#include \"fabric/version.h\"

namespace moq::fabric {
    const char* LibraryVersion()
    {
        return \"${version}\";
    }
}
")
