#include "bytes.hpp"

// Shared C++ histogram for the Python LIEF adapter. Avoid a Python byte loop.
extern "C" double section_entropy(const uint8_t* src, size_t offset, size_t size) {
    return entropy(src + offset, size);
}
