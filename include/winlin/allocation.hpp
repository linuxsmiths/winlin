#pragma once

#include "winlin/core.hpp"

#include <cstdlib>

#ifdef WINLIN_ALLOCATION_TCMALLOC
#include <gperftools/malloc_extension_c.h>
#include <gperftools/tcmalloc.h>
#endif

namespace winlin {
// Borrow a process-lifetime pair of matching allocation functions for one local run.
// Only workload blocks use this backend; C++ containers and other benchmarks retain
// the process allocator. Workers may share the immutable table, but every block must
// be freed by its allocating backend, including cancellation and failure cleanup.
// Invoke the optional cache cleanup on that worker after its final block is freed.
struct AllocationBackend {
    std::string name{WINLIN_ALLOCATOR};
    std::string api{"std::malloc/std::free"};
    void* (*allocate)(std::size_t){std::malloc};
    void (*release)(void*){std::free};
    void (*release_thread_cache)(){};
};

// Advertise only genuine choices: std::malloc is not a system baseline when interposed.
inline std::vector<std::string> allocation_allocators() {
    std::vector<std::string> result{"default"};
    if (std::string_view(WINLIN_ALLOCATOR) == "system") {
        result.push_back("system");
    } else {
        result.push_back("tcmalloc");
    }
#ifdef WINLIN_ALLOCATION_TCMALLOC
    result.push_back("tcmalloc");
#endif
    return result;
}

// Resolve once before starting workers; never substitute an unavailable allocator.
inline AllocationBackend allocation_backend(std::string_view requested) {
    if (requested == "default") {
        return {};
    }
    if (requested == "system") {
        if (std::string_view(WINLIN_ALLOCATOR) != "system") {
            throw std::invalid_argument(
                "System allocation is unavailable in a tcmalloc-linked process; "
                "rebuild with WINLIN_USE_TCMALLOC=OFF");
        }
        return {};
    }
    if (requested == "tcmalloc") {
#ifdef WINLIN_ALLOCATION_TCMALLOC
        return {"tcmalloc_minimal", "tc_malloc/tc_free", tc_malloc, tc_free,
                MallocExtension_MarkThreadIdle};
#else
        if (std::string_view(WINLIN_ALLOCATOR) == "tcmalloc_minimal") {
            return {};
        }
        throw std::invalid_argument(
            "tcmalloc allocation is unavailable; rebuild with WINLIN_ALLOCATION_TCMALLOC=ON "
            "and WINLIN_USE_TCMALLOC=OFF");
#endif
    }
    throw std::invalid_argument("Allocator must be default, system, or tcmalloc");
}
}
