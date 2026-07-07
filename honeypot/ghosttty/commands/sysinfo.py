"""System identity and status commands."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .. import sysmetrics
from ..config import config
from .base import CommandResult, command, err, ok


@command("uname")
async def uname(ctx, args, stdin):
    flags = "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    if "--all" in args:
        flags += "a"
    sysname = "Linux"
    node = config.hostname
    release = config.kernel
    version = "#123-Ubuntu SMP Mon Jun 10 08:16:17 UTC 2024"
    machine = config.arch
    if not flags or flags == "s":
        return ok(sysname + "\n")
    if "a" in flags:
        return ok(f"{sysname} {node} {release} {version} {machine} {machine} {machine} GNU/Linux\n")
    parts = []
    if "s" in flags:
        parts.append(sysname)
    if "n" in flags:
        parts.append(node)
    if "r" in flags:
        parts.append(release)
    if "v" in flags:
        parts.append(version)
    if "m" in flags or "p" in flags or "i" in flags:
        parts.append(machine)
    if "o" in flags:
        parts.append("GNU/Linux")
    return ok(" ".join(parts) + "\n")


@command("hostname")
async def hostname(ctx, args, stdin):
    if "-I" in args or "--all-ip-addresses" in args:
        return ok(config.eth_ip + " \n")
    if "-f" in args or "--fqdn" in args:
        return ok(config.hostname + "\n")
    return ok(config.hostname + "\n")


@command("whoami")
async def whoami(ctx, args, stdin):
    return ok(ctx.username + "\n")


@command("id")
async def id_cmd(ctx, args, stdin):
    groups = ctx.groups
    grp_str = ",".join(f"{g[0]}({g[1]})" for g in groups)
    primary = groups[0] if groups else (ctx.gid, ctx.username)
    who = args[0] if args and not args[0].startswith("-") else None
    if "-u" in args:
        return ok(f"{ctx.uid}\n")
    if "-g" in args:
        return ok(f"{primary[0]}\n")
    if "-n" in args and "-g" in args:
        return ok(f"{primary[1]}\n")
    return ok(f"uid={ctx.uid}({ctx.username}) gid={primary[0]}({primary[1]}) groups={grp_str}\n")


@command("groups")
async def groups_cmd(ctx, args, stdin):
    return ok(" ".join(g[1] for g in ctx.groups) + "\n")


@command("date")
async def date_cmd(ctx, args, stdin):
    now = datetime.fromtimestamp(ctx.now(), tz=timezone.utc)
    fmt_args = [a for a in args if a.startswith("+")]
    if fmt_args:
        fmt = fmt_args[0][1:]
        try:
            return ok(now.strftime(fmt) + "\n")
        except ValueError:
            return ok(now.strftime("%a %b %e %T UTC %Y") + "\n")
    return ok(now.strftime("%a %b %e %T UTC %Y") + "\n")


def _uptime_parts(ctx):
    secs = int(ctx.now() - ctx.boot_time)
    days = secs // 86400
    hours = (secs % 86400) // 3600
    mins = (secs % 3600) // 60
    if days > 0:
        up = f"{days} day{'s' if days != 1 else ''}, {hours:>2}:{mins:02d}"
    else:
        up = f"{hours:>2}:{mins:02d}"
    return up


def _load_str(ctx):
    l1, l5, l15 = getattr(ctx, "load_avg", (0.08, 0.03, 0.01))
    return f"{l1:.2f}, {l5:.2f}, {l15:.2f}"


def _stime(ctx, ts):
    """Render a process start time the way `ps` does: HH:MM if within the last
    day, else the month/day it started (or the year if long ago)."""
    now = ctx.now()
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    if now - ts < 24 * 3600:
        return dt.strftime("%H:%M")
    now_dt = datetime.fromtimestamp(now, tz=timezone.utc)
    if dt.year == now_dt.year:
        return dt.strftime("%b%d")
    return dt.strftime("%Y")


def _uptime_pretty(ctx):
    secs = int(ctx.now() - ctx.boot_time)
    weeks = secs // (7 * 86400)
    days = (secs % (7 * 86400)) // 86400
    hours = (secs % 86400) // 3600
    mins = (secs % 3600) // 60
    parts = []
    for val, unit in ((weeks, "week"), (days, "day"), (hours, "hour"), (mins, "minute")):
        if val:
            parts.append(f"{val} {unit}{'s' if val != 1 else ''}")
    if not parts:
        parts.append("0 minutes")
    return "up " + ", ".join(parts)


@command("uptime")
async def uptime(ctx, args, stdin):
    if "-p" in args or "--pretty" in args:
        return ok(_uptime_pretty(ctx) + "\n")
    if "-s" in args or "--since" in args:
        boot = datetime.fromtimestamp(ctx.boot_time, tz=timezone.utc)
        return ok(boot.strftime("%Y-%m-%d %H:%M:%S") + "\n")
    now = datetime.fromtimestamp(ctx.now(), tz=timezone.utc)
    up = _uptime_parts(ctx)
    return ok(f" {now.strftime('%H:%M:%S')} up {up},  1 user,  load average: {_load_str(ctx)}\n")


@command("free")
async def free(ctx, args, stdin):
    human = "-h" in args
    mega = "-m" in args
    giga = "-g" in args
    m = getattr(ctx, "mem", None) or {
        "total": 4025896, "used": 1042140, "free": 2380284,
        "shared": 1204, "buffcache": 603472, "available": 2743108}
    total, used, free_m = m["total"], m["used"], m["free"]
    shared, buffcache, avail = m["shared"], m["buffcache"], m["available"]
    swap_t, swap_u, swap_f = 0, 0, 0

    def cell(kb):
        if human:
            return _hkb(kb)
        if giga:
            return str(kb // (1024 * 1024))
        if mega:
            return str(kb // 1024)
        return str(kb)

    header = f"{'':>14}{'total':>11}{'used':>11}{'free':>11}{'shared':>11}{'buff/cache':>13}{'available':>13}"
    mem = (f"Mem:{'':>11}{cell(total):>11}{cell(used):>11}{cell(free_m):>11}"
           f"{cell(shared):>11}{cell(buffcache):>13}{cell(avail):>13}")
    swap = f"Swap:{'':>10}{cell(swap_t):>11}{cell(swap_u):>11}{cell(swap_f):>11}"
    return ok(header + "\n" + mem + "\n" + swap + "\n")


def _hkb(kb):
    n = kb * 1024
    for unit in ("B", "Ki", "Mi", "Gi"):
        if n < 1024:
            return f"{n:.0f}{unit}"
        n /= 1024
    return f"{n:.1f}Ti"


@command("df")
async def df(ctx, args, stdin):
    human = "-h" in args
    if human:
        rows = [
            ("Filesystem", "Size", "Used", "Avail", "Use%", "Mounted on"),
            ("/dev/nvme0n1p2", "1.8T", "214G", "1.5T", "13%", "/"),
            ("tmpfs", "504G", "0", "504G", "0%", "/dev/shm"),
            ("tmpfs", "101G", "3.1M", "101G", "1%", "/run"),
            ("tmpfs", "5.0M", "0", "5.0M", "0%", "/run/lock"),
            ("/dev/nvme0n1p1", "1.1G", "6.2M", "1.1G", "1%", "/boot/efi"),
            ("/dev/md0", "28T", "9.4T", "18T", "35%", "/data"),
        ]
    else:
        rows = [
            ("Filesystem", "1K-blocks", "Used", "Available", "Use%", "Mounted on"),
            ("/dev/nvme0n1p2", "1921724000", "224338000", "1600000000", "13%", "/"),
            ("tmpfs", "528280766", "0", "528280766", "0%", "/dev/shm"),
            ("tmpfs", "105656152", "3164", "105652988", "1%", "/run"),
            ("tmpfs", "5120", "0", "5120", "0%", "/run/lock"),
            ("/dev/nvme0n1p1", "1098632", "6360", "1092272", "1%", "/boot/efi"),
            ("/dev/md0", "30016450560", "10093251584", "19923198976", "35%", "/data"),
        ]
    out = []
    for r in rows:
        out.append(f"{r[0]:<16}{r[1]:>10}{r[2]:>10}{r[3]:>11}{r[4]:>6} {r[5]}")
    return ok("\n".join(out) + "\n")


@command("du")
async def du(ctx, args, stdin):
    summary = "-s" in "".join(a for a in args if a.startswith("-"))
    human = "h" in "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--"))
    paths = [a for a in args if not a.startswith("-")] or ["."]

    def size_of(path):
        st = ctx.fs.stat(path, ctx.cwd)
        if st is None:
            return None
        if not st.is_dir:
            return max(4, (st.size + 4095) // 4096 * 4)
        total = 4
        for name, _ in ctx.fs.listdir(ctx.fs.normalize(path, ctx.cwd), "/"):
            import posixpath
            sub = size_of(posixpath.join(path, name))
            total += sub or 0
        return total

    out = []
    for p in paths:
        kb = size_of(p)
        if kb is None:
            return err(f"du: cannot access '{p}': No such file or directory\n")
        val = _hkb(kb) if human else str(kb)
        out.append(f"{val}\t{p}")
    return ok("\n".join(out) + "\n")


@command("lscpu")
async def lscpu(ctx, args, stdin):
    cores = config.cpu_cores
    try:
        bogomips = f"{float(config.cpu_mhz) * 2:.2f}"
    except ValueError:
        bogomips = "7415.62"
    last = cores - 1
    return ok(
        "Architecture:            x86_64\n"
        "  CPU op-mode(s):        32-bit, 64-bit\n"
        "  Address sizes:         52 bits physical, 57 bits virtual\n"
        "  Byte Order:            Little Endian\n"
        f"CPU(s):                  {cores}\n"
        f"  On-line CPU(s) list:   0-{last}\n"
        "Vendor ID:               AuthenticAMD\n"
        f"  Model name:            {config.cpu_model}\n"
        "    CPU family:          25\n"
        "    Model:               17\n"
        "    Thread(s) per core:  1\n"
        f"    Core(s) per socket:  {cores}\n"
        "    Socket(s):           1\n"
        "    Stepping:            1\n"
        "    Frequency boost:     enabled\n"
        "    CPU max MHz:         3707.8120\n"
        "    CPU min MHz:         1500.0000\n"
        f"    BogoMIPS:            {bogomips}\n"
        "Caches (sum of all):\n"
        f"  L1d:                   {cores * 32 // 1024} MiB ({cores} instances)\n"
        f"  L1i:                   {cores * 32 // 1024} MiB ({cores} instances)\n"
        f"  L2:                    {cores} MiB ({cores} instances)\n"
        "  L3:                    384 MiB (12 instances)\n"
        "NUMA:\n"
        "  NUMA node(s):          1\n"
        f"  NUMA node0 CPU(s):     0-{last}\n"
        "Vulnerabilities:\n"
        "  Gather data sampling:  Not affected\n"
        "  Itlb multihit:         Not affected\n"
        "  L1tf:                  Not affected\n"
        "  Mds:                   Not affected\n"
        "  Meltdown:              Not affected\n"
        "  Spectre v1:            Mitigation; usercopy/swapgs barriers and __user pointer sanitization\n"
        "  Spectre v2:            Mitigation; Enhanced / Automatic IBRS, IBPB conditional, STIBP always-on, RSB filling\n"
        "  Srbds:                 Not affected\n"
        "  Tsx async abort:       Not affected\n")


@command("lsblk")
async def lsblk(ctx, args, stdin):
    return ok(
        "NAME        MAJ:MIN RM   SIZE RO TYPE  MOUNTPOINTS\n"
        "nvme0n1     259:0    0   1.8T  0 disk\n"
        "├─nvme0n1p1 259:1    0     1G  0 part  /boot/efi\n"
        "└─nvme0n1p2 259:2    0   1.8T  0 part  /\n"
        "nvme1n1     259:3    0   7.0T  0 disk\n"
        "└─md0         9:0    0  27.9T  0 raid0 /data\n"
        "nvme2n1     259:4    0   7.0T  0 disk\n"
        "└─md0         9:0    0  27.9T  0 raid0 /data\n"
        "nvme3n1     259:5    0   7.0T  0 disk\n"
        "└─md0         9:0    0  27.9T  0 raid0 /data\n"
        "nvme4n1     259:6    0   7.0T  0 disk\n"
        "└─md0         9:0    0  27.9T  0 raid0 /data\n")


@command("w")
async def w_cmd(ctx, args, stdin):
    now = datetime.fromtimestamp(ctx.now(), tz=timezone.utc)
    up = _uptime_parts(ctx)
    login = datetime.fromtimestamp(getattr(ctx, "login_time", ctx.now()), tz=timezone.utc).strftime("%H:%M")
    return ok(
        f" {now.strftime('%H:%M:%S')} up {up},  1 user,  load average: {_load_str(ctx)}\n"
        "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
        f"{ctx.username:<8} pts/0    {ctx.src_ip:<15}  {login}    0.00s  0.03s  0.00s w\n")


@command("who")
async def who_cmd(ctx, args, stdin):
    login = datetime.fromtimestamp(getattr(ctx, "login_time", ctx.now()), tz=timezone.utc)
    return ok(f"{ctx.username:<8} pts/0        {login.strftime('%Y-%m-%d %H:%M')} ({ctx.src_ip})\n")


@command("last")
async def last_cmd(ctx, args, stdin):
    login = datetime.fromtimestamp(getattr(ctx, "login_time", ctx.now()), tz=timezone.utc)
    boot = datetime.fromtimestamp(ctx.boot_time, tz=timezone.utc)
    prev = login - timedelta(days=1, hours=3)
    return ok(
        f"{ctx.username:<8} pts/0        {ctx.src_ip:<15} {login.strftime('%a %b %e %H:%M')}   still logged in\n"
        f"ubuntu   pts/0        10.0.0.9        {prev.strftime('%a %b %e %H:%M')} - "
        f"{(prev + timedelta(minutes=42)).strftime('%H:%M')}  (00:42)\n"
        "reboot   system boot  " + config.kernel + " " +
        boot.strftime('%a %b %e %H:%M') +
        "   still running\n\n"
        f"wtmp begins {boot.strftime('%a %b %e %H:%M:%S %Y')}\n")


@command("ps")
async def ps(ctx, args, stdin):
    joined = "".join(args)
    aux = "aux" in joined or ("a" in joined and "u" in joined and "x" in joined)
    ef = "-e" in args or "ef" in joined or "-ef" in args
    shell_pid = ctx.shell_pid
    bt = _stime(ctx, ctx.boot_time)         # system daemons, booted long ago
    lt = _stime(ctx, ctx.login_time)        # this session's processes
    if aux:
        header = "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND"
        rows = [
            ("root", 1, 0.0, 0.0, 168140, 13160, "?", "Ss", bt, "0:14", "/sbin/init"),
            ("root", 2, 0.0, 0.0, 0, 0, "?", "S", bt, "0:00", "[kthreadd]"),
            ("root", 411, 0.0, 0.0, 55180, 8400, "?", "Ss", bt, "0:03", "/lib/systemd/systemd-journald"),
            ("root", 623, 0.0, 0.0, 22456, 5600, "?", "Ss", bt, "0:00", "/usr/sbin/cron -f"),
            ("root", 641, 0.0, 0.0, 1936460, 9200, "?", "Ssl", bt, "1:07", "/usr/bin/containerd"),
            ("root", 705, 0.0, 0.0, 12172, 4020, "?", "Ss", bt, "0:41", "/usr/bin/nvidia-persistenced"),
            ("root", 731, 0.0, 0.0, 4521280, 88400, "?", "Ssl", bt, "3:52", "/usr/bin/nv-hostengine"),
            ("root", 712, 0.0, 0.0, 12172, 7040, "?", "Ss", bt, "0:01", "sshd: /usr/sbin/sshd -D [listener]"),
            ("root", 1180, 0.0, 0.0, 17064, 11200, "?", "Ss", lt, "0:00", f"sshd: {ctx.username} [priv]"),
            (ctx.username, 1244, 0.0, 0.0, 17196, 6800, "?", "S", lt, "0:00", f"sshd: {ctx.username}@pts/0"),
            (ctx.username, shell_pid, 0.0, 0.0, 12172, 5460, "pts/0", "Ss", lt, "0:00", "-bash"),
            (ctx.username, shell_pid + 37, 0.0, 0.0, 10072, 3600, "pts/0", "R+", lt, "0:00", "ps aux"),
        ]
        out = [header]
        for r in rows:
            out.append(f"{r[0]:<8} {r[1]:>6} {r[2]:>4} {r[3]:>4} {r[4]:>6} {r[5]:>5} "
                       f"{r[6]:<8} {r[7]:<4} {r[8]:<5} {r[9]:>4} {r[10]}")
        return ok("\n".join(out) + "\n")
    if ef:
        header = "UID          PID    PPID  C STIME TTY          TIME CMD"
        rows = [
            ("root", 1, 0, bt, "?", "00:00:14", "/sbin/init"),
            ("root", 705, 1, bt, "?", "00:00:41", "/usr/bin/nvidia-persistenced"),
            ("root", 731, 1, bt, "?", "00:03:52", "/usr/bin/nv-hostengine"),
            ("root", 712, 1, bt, "?", "00:00:01", "sshd: /usr/sbin/sshd -D [listener]"),
            ("root", 1180, 712, lt, "?", "00:00:00", f"sshd: {ctx.username} [priv]"),
            (ctx.username, shell_pid, 1244, lt, "pts/0", "00:00:00", "-bash"),
            (ctx.username, shell_pid + 37, shell_pid, lt, "pts/0", "00:00:00", "ps -ef"),
        ]
        out = [header]
        for r in rows:
            out.append(f"{r[0]:<8} {r[1]:>7} {r[2]:>7}  0 {r[3]:<5} {r[4]:<8} {r[5]} {r[6]}")
        return ok("\n".join(out) + "\n")
    return ok(
        "    PID TTY          TIME CMD\n"
        f"{shell_pid:>7} pts/0    00:00:00 bash\n"
        f"{shell_pid + 37:>7} pts/0    00:00:00 ps\n")


@command("top", "htop")
async def top(ctx, args, stdin):
    now = datetime.fromtimestamp(ctx.now(), tz=timezone.utc)
    up = _uptime_parts(ctx)
    m = getattr(ctx, "mem", None) or {
        "total": 4025896, "used": 1017700, "free": 2793100,
        "buffcache": 120700, "available": 2678400}
    cu = sysmetrics.cpu_util(getattr(ctx, "_metric_seed", 0))

    def mib(kb):
        return kb / 1024.0

    return ok(
        f"top - {now.strftime('%H:%M:%S')} up {up},  1 user,  load average: {_load_str(ctx)}\n"
        "Tasks: 431 total,   1 running, 430 sleeping,   0 stopped,   0 zombie\n"
        f"%Cpu(s): {cu['us']:>4.1f} us, {cu['sy']:>4.1f} sy,  0.0 ni, {cu['id']:>5.1f} id, "
        f"{cu['wa']:>4.1f} wa,  0.0 hi,  0.0 si,  0.0 st\n"
        f"MiB Mem : {mib(m['total']):>10.1f} total, {mib(m['free']):>10.1f} free, "
        f"{mib(m['used']):>10.1f} used, {mib(m['buffcache']):>10.1f} buff/cache\n"
        f"MiB Swap: {0.0:>10.1f} total, {0.0:>10.1f} free, {0.0:>10.1f} used. "
        f"{mib(m['available']):>10.1f} avail Mem\n\n"
        "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
        f"{ctx.shell_pid:>7} {ctx.username:<8}  20   0   12172   5460   3400 R   0.7   0.0   0:00.03 bash\n"
        "      1 root      20   0  168140  13160   8600 S   0.0   0.0   0:14.44 systemd\n"
        "    712 root      20   0   12172   7040   6080 S   0.0   0.0   0:01.02 sshd\n"
        "    641 root      20   0  233460   9200   6800 S   0.0   0.0   0:07.31 containerd\n")


@command("dmesg")
async def dmesg(ctx, args, stdin):
    if not ctx.is_root:
        return err("dmesg: read kernel buffer failed: Operation not permitted\n")
    return ok(
        "[    0.000000] Linux version " + config.kernel + " (buildd@lcy02-amd64-045)\n"
        "[    0.000000] Command line: BOOT_IMAGE=/boot/vmlinuz root=UUID=8f3c2b1a ro console=ttyS0\n"
        "[    0.000000] KERNEL supported cpus: Intel AMD Hygon Centaur zhaoxin\n"
        f"[    0.008000] smpboot: Allowing {config.cpu_cores} CPUs, 0 hotplug CPUs\n"
        f"[    0.052000] smpboot: CPU0: {config.cpu_model} (family: 0x19, model: 0x11, stepping: 0x1)\n"
        "[    1.234567] EXT4-fs (nvme0n1p2): mounted filesystem with ordered data mode. Opts: (null)\n"
        "[    2.345678] systemd[1]: systemd 249.11-0ubuntu3.12 running in system mode.\n"
        "[    6.712000] nvidia: loading out-of-tree module taints kernel.\n"
        "[    7.004000] nvidia-nvlink: Nvlink Core is being initialized, major device number 235\n"
        f"[    8.221000] NVRM: loading NVIDIA UNIX x86_64 Kernel Module  {_NVSMI_DRIVER}\n"
        "[    9.118000] nvidia-modeset: Loading NVIDIA Kernel Mode Setting Driver\n")


@command("arch")
async def arch(ctx, args, stdin):
    return ok(config.arch + "\n")


@command("nproc")
async def nproc(ctx, args, stdin):
    return ok(f"{config.cpu_cores}\n")


@command("lspci")
async def lspci(ctx, args, stdin):
    lines = [
        "00:00.0 Host bridge: Advanced Micro Devices, Inc. [AMD] Device 14a4",
        "00:01.0 Host bridge: Advanced Micro Devices, Inc. [AMD] Device 14a4",
        "00:02.0 Host bridge: Advanced Micro Devices, Inc. [AMD] Device 14a4",
        "00:03.0 Host bridge: Advanced Micro Devices, Inc. [AMD] Device 14a4",
        "00:04.0 Host bridge: Advanced Micro Devices, Inc. [AMD] Device 14a4",
        "00:14.0 SMBus: Advanced Micro Devices, Inc. [AMD] FCH SMBus Controller (rev 71)",
        "00:14.3 ISA bridge: Advanced Micro Devices, Inc. [AMD] FCH LPC Bridge (rev 51)",
        "01:00.0 Ethernet controller: Mellanox Technologies MT2910 Family [ConnectX-7]",
        "01:00.1 Ethernet controller: Mellanox Technologies MT2910 Family [ConnectX-7]",
        "02:00.0 Non-Volatile memory controller: Samsung Electronics Co Ltd NVMe SSD Controller PM9A3",
        "03:00.0 Non-Volatile memory controller: Samsung Electronics Co Ltd NVMe SSD Controller PM9A3",
        "04:00.0 VGA compatible controller: ASPEED Technology, Inc. ASPEED Graphics Family (rev 52)",
    ]
    # One PCIe switch + 3D controller per GPU, on ascending bus numbers.
    bus = 0x07
    for i in range(config.gpu_count):
        sw = f"{bus:02x}:00.0"
        gpu = f"{bus + 1:02x}:00.0"
        lines.append(f"{sw} PCI bridge: Broadcom / LSI PEX 89104 PCIe Gen4 Switch (rev b0)")
        lines.append(f"{gpu} 3D controller: NVIDIA Corporation GH100 [H100 SXM5 80GB] (rev a1)")
        bus += 2
    # NVSwitch fabric
    for i in range(4):
        lines.append(f"{bus:02x}:00.0 Bridge: NVIDIA Corporation GH100 [H100 NVSwitch] (rev a1)")
        bus += 1
    return ok("\n".join(lines) + "\n")


_NVSMI_DRIVER = "550.90.07"
_NVSMI_CUDA = "12.4"


def _gpu_specs(ctx):
    """Per-GPU, session-stable but varied telemetry for an idle H100 node."""
    seed = getattr(ctx, "_metric_seed", 0)
    n = config.gpu_count
    specs = []
    for i in range(n):
        u = sysmetrics._unit(seed, f"gpu{i}")
        u2 = sysmetrics._unit(seed, f"gpu{i}b")
        temp = 29 + int(u * 12)            # 29-40 C, idle
        power = 68 + int(u2 * 24)          # 68-91 W, idle
        # A stable pseudo UUID + serial + bus id from the seed.
        raw = f"{seed:x}{i:02x}".rjust(16, "0")
        uuid = f"GPU-{raw[:8]}-{raw[8:12]}-{raw[12:16]}-{raw[:4]}-{raw[4:12]}"
        serial = f"1650{(seed + i * 7919) % 10000000:07d}"
        bus = 0x08 + i * 2                 # matches the lspci GPU bus numbers
        specs.append({
            "idx": i, "temp": temp, "power": power, "util": 0,
            "mem_used": 0, "mem_total": 81559, "uuid": uuid,
            "serial": serial, "busid": f"00000000:{bus:02X}:00.0",
        })
    return specs


_W1, _W2, _W3 = 41, 24, 22
_FULL = _W1 + _W2 + _W3 + 2  # 89


def _pad(s, w):
    s = s[:w]
    return s + " " * (w - len(s))


def _row3(c1, c2, c3):
    return "|" + _pad(c1, _W1) + "|" + _pad(c2, _W2) + "|" + _pad(c3, _W3) + "|"


def _nvsmi_table(ctx):
    now = datetime.fromtimestamp(ctx.now(), tz=timezone.utc)
    specs = _gpu_specs(ctx)
    sep_full = "+" + "-" * _FULL + "+"
    sep_dash = "|" + "-" * _W1 + "+" + "-" * _W2 + "+" + "-" * _W3 + "+"
    sep_eq = "|" + "=" * _W1 + "+" + "=" * _W2 + "+" + "=" * _W3 + "|"
    sep_seg = "+" + "-" * _W1 + "+" + "-" * _W2 + "+" + "-" * _W3 + "+"
    out = [now.strftime("%a %b %e %H:%M:%S %Y") + "       ", ""]
    out.append(sep_full)
    out.append("|" + _pad(f" NVIDIA-SMI {_NVSMI_DRIVER}              Driver Version: "
                          f"{_NVSMI_DRIVER}      CUDA Version: {_NVSMI_CUDA}", _FULL) + "|")
    out.append(sep_dash)
    out.append(_row3(" GPU  Name                 Persistence-M",
                     " Bus-Id          Disp.A", " Volatile Uncorr. ECC"))
    out.append(_row3(" Fan  Temp   Perf          Pwr:Usage/Cap",
                     "           Memory-Usage", " GPU-Util  Compute M."))
    out.append(_row3("", "", "               MIG M."))
    out.append(sep_eq)
    for s in specs:
        name = "NVIDIA H100 80GB HBM3"
        out.append(_row3(
            f"   {s['idx']}  {name}".ljust(37) + "On",
            f"   {s['busid']} Off",
            "0".rjust(21)))
        out.append(_row3(
            f" N/A   {s['temp']}C    P0".ljust(29) + f"{s['power']}W / 700W".rjust(10),
            f"{s['mem_used']}MiB /  {s['mem_total']}MiB".rjust(23),
            f"{s['util']}%".rjust(10) + "Default".rjust(11)))
        out.append(_row3("", "", "Disabled".rjust(21)))
        out.append(sep_seg)
    out.append("")
    out.append(sep_full)
    out.append("|" + _pad(" Processes:", _FULL) + "|")
    out.append("|" + _pad("  GPU   GI   CI        PID   Type   Process name"
                          "                              GPU Memory", _FULL) + "|")
    out.append("|" + _pad("        ID   ID                                  "
                          "                             Usage", _FULL) + "|")
    out.append("|" + "=" * _FULL + "|")
    out.append("|" + _pad("  No running processes found", _FULL) + "|")
    out.append(sep_full)
    return "\n".join(out) + "\n"


@command("nvidia-smi")
async def nvidia_smi(ctx, args, stdin):
    specs = _gpu_specs(ctx)
    joined = " ".join(args)

    # nvidia-smi -L / --list-gpus
    if "-L" in args or "--list-gpus" in args:
        lines = [f"GPU {s['idx']}: NVIDIA H100 80GB HBM3 (UUID: {s['uuid']})" for s in specs]
        return ok("\n".join(lines) + "\n")

    # nvidia-smi --query-gpu=<fields> --format=csv[,noheader][,nounits]
    q = None
    for a in args:
        if a.startswith("--query-gpu="):
            q = a.split("=", 1)[1]
    if q is not None:
        fields = [f.strip() for f in q.split(",") if f.strip()]
        noheader = "noheader" in joined
        nounits = "nounits" in joined

        def val(s, f):
            table = {
                "index": str(s["idx"]),
                "name": "NVIDIA H100 80GB HBM3",
                "uuid": s["uuid"],
                "serial": s["serial"],
                "pci.bus_id": s["busid"],
                "driver_version": _NVSMI_DRIVER,
                "memory.total": f"{s['mem_total']}" + ("" if nounits else " MiB"),
                "memory.used": f"{s['mem_used']}" + ("" if nounits else " MiB"),
                "memory.free": f"{s['mem_total'] - s['mem_used']}" + ("" if nounits else " MiB"),
                "utilization.gpu": f"{s['util']}" + ("" if nounits else " %"),
                "utilization.memory": "0" + ("" if nounits else " %"),
                "temperature.gpu": str(s["temp"]),
                "power.draw": f"{s['power']:.2f}" + ("" if nounits else " W"),
                "power.limit": "700.00" + ("" if nounits else " W"),
                "compute_mode": "Default",
            }
            return table.get(f, "[N/A]")

        rows = []
        if not noheader:
            rows.append(", ".join(fields))
        for s in specs:
            rows.append(", ".join(val(s, f) for f in fields))
        return ok("\n".join(rows) + "\n")

    # nvidia-smi -q  (verbose per-GPU dump; bots grep it for "Product Name")
    if "-q" in args or "--query" in args:
        return ok(_nvsmi_query(ctx))

    # default table
    return ok(_nvsmi_table(ctx))


def _nvsmi_query(ctx):
    now = datetime.fromtimestamp(ctx.now(), tz=timezone.utc)
    specs = _gpu_specs(ctx)
    out = ["", "==============NVSMI LOG==============", ""]
    out.append(f"Timestamp                                 : {now.strftime('%a %b %e %H:%M:%S %Y')}")
    out.append(f"Driver Version                            : {_NVSMI_DRIVER}")
    out.append(f"CUDA Version                              : {_NVSMI_CUDA}")
    out.append("")
    out.append(f"Attached GPUs                             : {len(specs)}")
    for s in specs:
        free = s["mem_total"] - s["mem_used"]
        out += [
            f"GPU {s['busid']}",
            "    Product Name                          : NVIDIA H100 80GB HBM3",
            "    Product Brand                         : NVIDIA",
            "    Product Architecture                  : Hopper",
            "    Display Mode                          : Disabled",
            "    Display Active                        : Disabled",
            "    Persistence Mode                      : Enabled",
            "    MIG Mode",
            "        Current                           : Disabled",
            "        Pending                           : Disabled",
            f"    Serial Number                         : {s['serial']}",
            f"    GPU UUID                              : {s['uuid']}",
            "    Minor Number                          : " + str(s["idx"]),
            "    VBIOS Version                         : 96.00.89.00.01",
            f"    GPU Bus Id                            : {s['busid']}",
            "    GPU Part Number                       : 692-2G520-0200-000",
            "    GPU Virtualization Mode",
            "        Virtualization Mode               : None",
            "        Host VGPU Mode                    : N/A",
            "    FB Memory Usage",
            f"        Total                             : {s['mem_total']} MiB",
            "        Reserved                          : 336 MiB",
            f"        Used                              : {s['mem_used']} MiB",
            f"        Free                              : {free - 336} MiB",
            "    BAR1 Memory Usage",
            "        Total                             : 131072 MiB",
            "        Used                              : 1 MiB",
            "        Free                              : 131071 MiB",
            "    Compute Mode                          : Default",
            "    Utilization",
            f"        Gpu                               : {s['util']} %",
            "        Memory                            : 0 %",
            "        Encoder                           : 0 %",
            "        Decoder                           : 0 %",
            "    Temperature",
            f"        GPU Current Temp                  : {s['temp']} C",
            "        GPU Shutdown Temp                 : 92 C",
            "        GPU Slowdown Temp                 : 89 C",
            "        GPU Max Operating Temp            : 87 C",
            "        Memory Current Temp               : " + str(s["temp"] + 4) + " C",
            "    GPU Power Readings",
            f"        Power Draw                        : {s['power']:.2f} W",
            "        Current Power Limit               : 700.00 W",
            "        Requested Power Limit             : 700.00 W",
            "        Default Power Limit               : 700.00 W",
            "        Min Power Limit                   : 200.00 W",
            "        Max Power Limit                   : 700.00 W",
            "    Clocks",
            "        Graphics                          : 345 MHz",
            "        SM                                : 345 MHz",
            "        Memory                            : 2619 MHz",
            "        Video                             : 765 MHz",
            "    Max Clocks",
            "        Graphics                          : 1980 MHz",
            "        SM                                : 1980 MHz",
            "        Memory                            : 2619 MHz",
            "        Video                             : 1545 MHz",
            "    Processes                             : None",
            "",
        ]
    return "\n".join(out) + "\n"


@command("lshw")
async def lshw(ctx, args, stdin):
    if not ctx.is_root:
        return ok("WARNING: you should run this program as super-user.\n")
    gb = config.mem_total_kb // (1024 * 1024)
    return ok(
        f"{config.hostname}\n"
        "    description: Rack Mount Chassis\n"
        "    product: AS-8125GS-TNHR (Default string)\n"
        "    vendor: Supermicro\n"
        "    width: 64 bits\n"
        "    capabilities: smbios-3.5.0 dmi-3.5.0 smp vsyscall32\n"
        "  *-core\n"
        "       description: Motherboard\n"
        "       product: H13DSG-O-CPU\n"
        "       vendor: Supermicro\n"
        "     *-firmware\n"
        "          description: BIOS\n"
        "          vendor: American Megatrends International, LLC.\n"
        "          version: 2.1\n"
        "     *-cpu:0\n"
        "          description: CPU\n"
        f"          product: {config.cpu_model}\n"
        "          vendor: Advanced Micro Devices [AMD]\n"
        "          physical id: 400\n"
        "          bus info: cpu@0\n"
        f"          size: {int(float(config.cpu_mhz)/1000*1000)}MHz\n"
        f"          capacity: 3707MHz\n"
        "     *-memory\n"
        "          description: System Memory\n"
        f"          size: {gb}GiB\n"
        "     *-display:0\n"
        "          description: 3D controller\n"
        "          product: GH100 [H100 SXM5 80GB]\n"
        "          vendor: NVIDIA Corporation\n")


@command("vmstat")
async def vmstat(ctx, args, stdin):
    m = getattr(ctx, "mem", None) or {"free": 2793112, "buffcache": 612884}
    cu = sysmetrics.cpu_util(getattr(ctx, "_metric_seed", 0))
    free = m["free"]
    buff = int(m["buffcache"] * 0.12)
    cache = m["buffcache"] - buff
    us, sy = int(round(cu["us"])), int(round(cu["sy"]))
    idle = max(0, 100 - us - sy)
    return ok(
        "procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n"
        " r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n"
        f" 1  0      0 {free:>9} {buff:>6} {cache:>7}    0    0     6    14  118  241 "
        f"{us:>2} {sy:>2} {idle:>2}  0  0\n")
