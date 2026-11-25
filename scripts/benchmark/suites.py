"""Define the existing comparison matrices without any deployment-specific state."""

import re

DEFAULT_SIZES = (
    ("256B", 256),
    ("4KiB", 4096),
    ("64KiB", 65536),
    ("256KiB", 262144),
    ("1MiB", 1048576),
    ("4MiB", 4194304),
)
SUITES = {
    "network": ("https", "plot_sweep"),
    "handoff": ("context-switch", "plot_local_context"),
    "mutex": ("lock-contention", "plot_local_lock"),
    "thread": ("thread-create", "plot_local_thread"),
    "kernel-query": ("syscall", "plot_local_syscall"),
    "first-touch": ("page-fault", "plot_local_page"),
    "allocation": ("allocation", "plot_local_allocation"),
}
DEFAULT_COUNTS = {"handoff": [2, 8, 32, 128, 1024], "mutex": [1, 2, 8, 32, 64]}
PINNED_SUITES = ("handoff", "kernel-query", "first-touch")
NETWORK_ORDER = (
    ("get", "off", "linux"),
    ("get", "off", "windows"),
    ("get", "on", "windows"),
    ("get", "on", "linux"),
    ("put", "off", "windows"),
    ("put", "off", "linux"),
    ("put", "on", "linux"),
    ("put", "on", "windows"),
)


# Accept explicit binary size units while keeping filenames canonical and unambiguous.
def parse_size(text):
    match = re.fullmatch(r"([1-9][0-9]*)(B|KiB|MiB|GiB)?", text)
    if not match:
        raise ValueError(f"Invalid size {text!r}; use e.g. 256B, 4KiB or 1MiB")
    multiplier = {None: 1, "B": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3}
    return int(match[1]) * multiplier[match[2]]


# Use the largest exact binary unit, with decimal bytes for smaller or unaligned values.
def size_label(size):
    for label, divisor in (("GiB", 1024**3), ("MiB", 1024**2), ("KiB", 1024)):
        if size % divisor == 0:
            return f"{size // divisor}{label}"
    return f"{size}B"


# Retain the prototype's alternating network OS order within each object size.
def network_configurations(options):
    entries = []
    for label, size in options["sizes"]:
        for method, tls, system in NETWORK_ORDER:
            transport = "https" if tls == "on" else "http"
            settings = {
                "benchmark": "https",
                "repetitions": options["repetitions"],
                "duration": options["duration_seconds"],
                "method": method,
                "tls": tls,
                "connections": 1024,
                "workers": 32,
                "server_workers": 32,
                "get_size": size,
                "put_size": size,
                "get_response_data": "copy",
                "requests": 0,
                "timeout": 10,
            }
            if tls == "on":
                settings["cipher"] = "TLS_AES_128_GCM_SHA256"
            entries.append(
                {
                    "name": f"{label}/raw/{system}-{method}-{transport}",
                    "system": system,
                    "settings": settings,
                }
            )
    return entries


# Resolve each local suite into serial invocations, alternating OS order between axis values.
def configurations(options):
    suite = options["suite"]
    if suite == "network":
        return network_configurations(options)
    if suite == "allocation":
        values = [
            (mode, label, size)
            for mode in ("none", "pages")
            for label, size in options["sizes"]
        ]
    elif suite == "first-touch":
        values = options["region_sizes_mib"]
    else:
        values = options["counts"]

    configurations = []
    for index, value in enumerate(values):
        systems = ("linux", "windows") if index % 2 == 0 else ("windows", "linux")
        for system in systems:
            settings = {
                "benchmark": SUITES[suite][0],
                "repetitions": options["repetitions"],
            }
            if suite != "first-touch":
                settings["duration"] = options["duration_seconds"]
            if suite in PINNED_SUITES:
                cpu = options["cpus"].get(system)
                if cpu is not None:
                    settings["server_cpu"] = cpu
            if suite == "handoff":
                settings["threads"] = value
                name = f"{system}-{value}-threads"
            elif suite == "mutex":
                settings.update(server_workers=value, latency_sample_every=1024)
                name = f"{system}-{value}-workers"
            elif suite == "thread":
                name = f"{system}-1-creator"
            elif suite == "kernel-query":
                settings["operation"] = "minimal-query"
                name = f"{system}-1-query-worker"
            elif suite == "first-touch":
                settings["region_size"] = value * 1024**2
                name = f"{system}-{value}-MiB-region"
            else:
                mode, label, size = value
                settings.update(
                    allocation_size=size,
                    live_allocations=16,
                    memory_touch=mode,
                    server_workers=1,
                )
                name = f"{system}-{mode}-{label}"
            configurations.append(
                {"name": f"raw/{name}", "system": system, "settings": settings}
            )
    return configurations
