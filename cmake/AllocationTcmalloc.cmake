# Build the explicit tc_malloc/tc_free API without replacing process-wide allocation.
# Function scope keeps the dependency's build options out of Winlin's tests and defaults.
function(winlin_add_allocation_tcmalloc)
  set(BUILD_TESTING OFF)
  set(BUILD_SHARED_LIBS OFF)
  set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
  set(gperftools_build_minimal ON)
  set(gperftools_build_benchmark OFF)
  set(gperftools_enable_libunwind OFF)
  set(gperftools_enable_aw_backtrace OFF)
  set(gperftools_enable_stacktrace_via_backtrace OFF)
  # Independent glibc and tcmalloc heaps cannot coordinate the process-wide break.
  # Shadow even an older cached probe result so startup and fallback use mmap only.
  if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(HAVE_SBRK 0)
  endif()
  FetchContent_Declare(winlin_tcmalloc
    URL https://codeload.github.com/gperftools/gperftools/tar.gz/f21715726a385adba7ce3a9db2df6e18b5b6bc5c
    URL_HASH SHA256=609bc5bc5d5f82858aec684bda441ef779bca594aa0fbac738e5d555e2e644af
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
  FetchContent_MakeAvailable(winlin_tcmalloc)

  # Windows normally compiles a CRT patcher which includes tcmalloc.cc. Compile the
  # allocator itself instead; the upstream skip-override guard disables all replacements.
  if(WIN32)
    get_target_property(allocator_sources tcmalloc_minimal SOURCES)
    list(REMOVE_ITEM allocator_sources src/windows/patch_functions.cc)
    list(APPEND allocator_sources "${winlin_tcmalloc_SOURCE_DIR}/src/tcmalloc.cc")
    set_property(TARGET tcmalloc_minimal PROPERTY SOURCES "${allocator_sources}")
  endif()
  target_compile_definitions(tcmalloc_minimal PRIVATE TCMALLOC_SKIP_OVERRIDE)
  # The CRT patcher's force-link symbol does not exist in this explicit-API build.
  set_property(TARGET tcmalloc_minimal PROPERTY INTERFACE_LINK_OPTIONS "")
  set(winlin_tcmalloc_include "${winlin_tcmalloc_SOURCE_DIR}/src" PARENT_SCOPE)
endfunction()
