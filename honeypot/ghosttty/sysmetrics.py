"""Per-session system metrics (load average, memory usage, uptime).

These are derived once per session from a seed (the session's boot time) so that
every tool that reports them -- ``uptime``, ``top``, ``free``, ``w``, ``vmstat``
and the ``/proc/loadavg`` / ``/proc/uptime`` files -- shows the *same* numbers
within a session, while different sessions (different connect times) see
different values. That defeats the "these figures are byte-for-byte identical on
every honeypot" fingerprint without ever running anything.

Nothing here executes attacker input; it's pure arithmetic over a seed.
"""
from __future__ import annotations

import hashlib


def _unit(seed: int, key: str) -> float:
    """A stable pseudo-random float in [0, 1) from (seed, key)."""
    h = hashlib.sha256(f"{seed}:{key}".encode()).digest()
    return int.from_bytes(h[:7], "big") / float(1 << 56)


def load_average(seed: int) -> tuple[float, float, float]:
    """A plausible, mostly-idle load average for a large multi-core box."""
    base = 0.05 + _unit(seed, "base") * 1.10
    l1 = base + (_unit(seed, "l1") - 0.45) * 0.60
    l5 = base * 0.85 + (_unit(seed, "l5") - 0.45) * 0.35
    l15 = base * 0.65 + (_unit(seed, "l15") - 0.45) * 0.22
    return (round(max(0.0, l1), 2), round(max(0.0, l5), 2), round(max(0.0, l15), 2))


def mem_usage(total_kb: int, seed: int) -> dict:
    """Break a memory total into a believable used/free/cache split (in kB)."""
    used_frac = 0.07 + _unit(seed, "mem") * 0.16      # 7 .. 23 % used
    bc_frac = 0.03 + _unit(seed, "bc") * 0.06         # 3 .. 9 % buff/cache
    used = int(total_kb * used_frac)
    buffcache = int(total_kb * bc_frac)
    shared = int(total_kb * 0.0008)
    free = max(0, total_kb - used - buffcache)
    available = max(0, total_kb - used - int(buffcache * 0.15))
    return {
        "total": total_kb,
        "used": used,
        "free": free,
        "shared": shared,
        "buffcache": buffcache,
        "available": available,
    }


def meminfo_text(mem: dict) -> str:
    """Render /proc/meminfo from a `mem_usage` dict so that `cat /proc/meminfo`
    agrees exactly with `free`/`top` (which parse it on a real system).

    `free` reports buff/cache as Buffers + Cached + SReclaimable, so we split the
    dict's buffcache across those three fields and the arithmetic lines up.
    """
    total = mem["total"]
    free = mem["free"]
    available = mem["available"]
    buffcache = mem["buffcache"]
    shmem = mem["shared"]
    buffers = int(buffcache * 0.02)
    sreclaim = int(buffcache * 0.34)
    cached = buffcache - buffers - sreclaim
    sunreclaim = int(total * 0.004)
    slab = sreclaim + sunreclaim
    used = max(0, total - free - buffcache)
    anon = int(used * 0.86)
    return (
        f"MemTotal:       {total:>10} kB\n"
        f"MemFree:        {free:>10} kB\n"
        f"MemAvailable:   {available:>10} kB\n"
        f"Buffers:        {buffers:>10} kB\n"
        f"Cached:         {cached:>10} kB\n"
        "SwapCached:              0 kB\n"
        f"Active:         {int(used * 0.62):>10} kB\n"
        f"Inactive:       {int(cached * 0.7):>10} kB\n"
        "SwapTotal:               0 kB\n"
        "SwapFree:                0 kB\n"
        "Dirty:                 512 kB\n"
        "Writeback:               0 kB\n"
        f"AnonPages:      {anon:>10} kB\n"
        f"Mapped:         {int(total * 0.006):>10} kB\n"
        f"Shmem:          {shmem:>10} kB\n"
        f"Slab:           {slab:>10} kB\n"
        f"SReclaimable:   {sreclaim:>10} kB\n"
        f"SUnreclaim:     {sunreclaim:>10} kB\n"
        "KernelStack:         28160 kB\n"
        f"PageTables:     {int(total * 0.001):>10} kB\n"
        f"CommitLimit:    {int(total * 0.5):>10} kB\n"
        f"Committed_AS:   {int(used * 1.1):>10} kB\n"
        "VmallocTotal:   34359738367 kB\n"
        "HugePages_Total:         0\n"
        "HugePages_Free:          0\n"
        "Hugepagesize:         2048 kB\n"
        f"DirectMap4k:    {int(total * 0.001):>10} kB\n"
        f"DirectMap2M:    {int(total * 0.02):>10} kB\n"
        f"DirectMap1G:    {int(total * 0.97):>10} kB\n"
    )


def cpu_util(seed: int) -> dict:
    """A plausible instantaneous CPU utilisation breakdown (percentages)."""
    us = round(_unit(seed, "us") * 3.0, 1)
    sy = round(_unit(seed, "sy") * 1.2, 1)
    wa = round(_unit(seed, "wa") * 0.4, 1)
    idle = round(100.0 - us - sy - wa, 1)
    return {"us": us, "sy": sy, "ni": 0.0, "id": idle, "wa": wa,
            "hi": 0.0, "si": 0.0, "st": 0.0}
