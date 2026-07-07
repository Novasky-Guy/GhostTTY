"""Builds the initial Ubuntu 22.04 filesystem tree.

``build_root()`` returns a fresh tree every call, so each session starts from a
pristine copy. Content here is static, plausible-looking data -- none of it is
executed; the "binaries" under /usr/bin are empty files that merely exist so
directory listings and ``which`` look right.
"""
from __future__ import annotations

from .config import config
from .filesystem import DIR, dir_node, file_node, link_node

# A base timestamp so an ``ls -l`` shows a consistent "installed a while ago"
# date rather than everything being dated now.
_INSTALL = 1700000000.0  # 2023-11-14 UTC


def _execfiles(names, mtime=_INSTALL) -> dict:
    return {n: file_node(content="", mode=0o755, mtime=mtime, size=_fake_size(n)) for n in names}


def _fake_size(name: str) -> int:
    # Deterministic pseudo-size so listings look varied but stable.
    return 14000 + (sum(bytearray(name.encode())) * 137) % 900000


def _cpuinfo(cores: int | None = None) -> str:
    if cores is None:
        cores = config.cpu_cores
    mhz = config.cpu_mhz
    model = config.cpu_model
    # AMD EPYC 9004 "Genoa" (family 25, model 17) style block. bogomips is
    # roughly 2x the base clock, as the kernel reports it.
    try:
        bogomips = f"{float(mhz) * 2:.2f}"
    except ValueError:
        bogomips = "7415.62"
    block = (
        "processor\t: {i}\n"
        "vendor_id\t: AuthenticAMD\n"
        "cpu family\t: 25\n"
        "model\t\t: 17\n"
        "model name\t: {model}\n"
        "stepping\t: 1\n"
        "microcode\t: 0xa101144\n"
        "cpu MHz\t\t: {mhz}\n"
        "cache size\t: 1024 KB\n"
        "physical id\t: {phys}\n"
        "siblings\t: {sib}\n"
        "core id\t\t: {core}\n"
        "cpu cores\t: {phys_cores}\n"
        "apicid\t\t: {i}\n"
        "initial apicid\t: {i}\n"
        "fpu\t\t: yes\n"
        "fpu_exception\t: yes\n"
        "cpuid level\t: 16\n"
        "wp\t\t: yes\n"
        "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov "
        "pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm "
        "constant_tsc rep_good nopl nonstop_tsc cpuid extd_apicid aperfmperf rapl pni pclmulqdq "
        "monitor ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand "
        "lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw ibs "
        "skinit wdt tce topoext perfctr_core perfctr_nb bpext perfctr_llc mwaitx cpb cat_l3 cdp_l3 "
        "invpcid_single hw_pstate ssbd mba perfmon_v2 ibrs ibpb stibp ibrs_enhanced vmmcall fsgsbase "
        "bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a avx512f avx512dq rdseed adx smap avx512ifma "
        "clflushopt clwb avx512cd sha_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves cqm_llc "
        "cqm_occup_llc cqm_mbm_total cqm_mbm_local avx512_bf16 clzero irperf xsaveerptr rdpru wbnoinvd "
        "amd_ppin cppc arat npt lbrv svm_lock nrip_save tsc_scale vmcb_clean flushbyasid decodeassists "
        "pausefilter pfthreshold avic v_vmsave_vmload vgif x2avic v_spec_ctrl vnmi avx512vbmi umip pku "
        "ospke avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg avx512_vpopcntdq la57 rdpid "
        "overflow_recov succor smca fsrm flush_l1d\n"
        "bugs\t\t: sysret_ss_attrs spectre_v1 spectre_v2 spec_store_bypass srso\n"
        "bogomips\t: {bogomips}\n"
        "TLB size\t: 3584 4K pages\n"
        "clflush size\t: 64\n"
        "cache_alignment\t: 64\n"
        "address sizes\t: 52 bits physical, 57 bits virtual\n"
        "power management: ts ttp tm hwpstate cpb eff_freq_ro [13] [14]\n\n"
    )
    # Single-socket, SMT disabled: `cores` physical cores == `cores` logical
    # CPUs, which matches the "96-Core" in the model name and what lscpu/nproc
    # report. (Many GPU compute nodes run with SMT off.)
    out = []
    for i in range(cores):
        out.append(block.format(
            i=i, model=model, mhz=mhz, bogomips=bogomips,
            phys=0, sib=cores, core=i, phys_cores=cores,
        ))
    return "".join(out)


def _meminfo(total_kb: int | None = None) -> str:
    if total_kb is None:
        total_kb = config.mem_total_kb
    # Derive a plausible free/available breakdown from the total.
    free = int(total_kb * 0.71)
    available = int(total_kb * 0.86)
    cached = int(total_kb * 0.18)
    buffers = int(total_kb * 0.004)
    active = int(total_kb * 0.12)
    inactive = int(total_kb * 0.09)
    anon = int(total_kb * 0.07)
    slab = int(total_kb * 0.011)
    sreclaim = int(slab * 0.55)
    sunreclaim = slab - sreclaim
    commit_limit = int(total_kb * 0.5)
    committed = int(total_kb * 0.08)
    huge_total = int(total_kb / (2 * 1024))  # nr of 2M hugepages worth
    return (
        f"MemTotal:       {total_kb:>10} kB\n"
        f"MemFree:        {free:>10} kB\n"
        f"MemAvailable:   {available:>10} kB\n"
        f"Buffers:        {buffers:>10} kB\n"
        f"Cached:         {cached:>10} kB\n"
        "SwapCached:              0 kB\n"
        f"Active:         {active:>10} kB\n"
        f"Inactive:       {inactive:>10} kB\n"
        "SwapTotal:               0 kB\n"
        "SwapFree:                0 kB\n"
        "Dirty:                 512 kB\n"
        "Writeback:               0 kB\n"
        f"AnonPages:      {anon:>10} kB\n"
        f"Mapped:         {int(total_kb * 0.006):>10} kB\n"
        "Shmem:                4096 kB\n"
        f"Slab:           {slab:>10} kB\n"
        f"SReclaimable:   {sreclaim:>10} kB\n"
        f"SUnreclaim:     {sunreclaim:>10} kB\n"
        "KernelStack:         28160 kB\n"
        f"PageTables:     {int(total_kb * 0.001):>10} kB\n"
        f"CommitLimit:    {commit_limit:>10} kB\n"
        f"Committed_AS:   {committed:>10} kB\n"
        "VmallocTotal:   34359738367 kB\n"
        "HugePages_Total:         0\n"
        "HugePages_Free:          0\n"
        "Hugepagesize:         2048 kB\n"
        f"DirectMap4k:    {int(total_kb * 0.001):>10} kB\n"
        f"DirectMap2M:    {int(total_kb * 0.02):>10} kB\n"
        f"DirectMap1G:    {int(total_kb * 0.97):>10} kB\n"
    )


def _passwd() -> str:
    return (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
        "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
        "sync:x:4:65534:sync:/bin:/bin/sync\n"
        "games:x:5:60:games:/usr/games:/usr/sbin/nologin\n"
        "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n"
        "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n"
        "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n"
        "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
        "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\n"
        "irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
        "systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin\n"
        "systemd-resolve:x:101:103:systemd Resolver,,,:/run/systemd:/usr/sbin/nologin\n"
        "messagebus:x:102:105::/nonexistent:/usr/sbin/nologin\n"
        "sshd:x:103:65534::/run/sshd:/usr/sbin/nologin\n"
        "syslog:x:104:111::/home/syslog:/usr/sbin/nologin\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
    )


def _group() -> str:
    return (
        "root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:syslog,ubuntu\n"
        "tty:x:5:\ndisk:x:6:\nlp:x:7:\nmail:x:8:\nnews:x:9:\nsudo:x:27:ubuntu\n"
        "www-data:x:33:\nbackup:x:34:\nssh:x:114:\nubuntu:x:1000:\n"
    )


def _shadow() -> str:
    # Fake hashes; only readable as root, enforced by the cat command.
    return (
        "root:$6$Qm9x1cF2$5N0kQZ0h.dO2mZ9k3vJ0aB1cD2eF3gH4iJ5kL6mN7oP8qR9sT0uV1wX2yZ3:19700:0:99999:7:::\n"
        "daemon:*:19430:0:99999:7:::\n"
        "bin:*:19430:0:99999:7:::\n"
        "sys:*:19430:0:99999:7:::\n"
        "sshd:*:19430:0:99999:7:::\n"
        "ubuntu:$6$aB3dE5fG$h1J2k3L4m5N6o7P8q9R0sT1uV2wX3yZ4aB5cD6eF7gH8iJ9kL0mN1oP2:19710:0:99999:7:::\n"
    )


def _sshd_config() -> str:
    return (
        "Include /etc/ssh/sshd_config.d/*.conf\n\n"
        "X11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\n"
        "Subsystem\tsftp\t/usr/lib/openssh/sftp-server\n"
        "PasswordAuthentication yes\nUsePAM yes\n"
    )


def _bashrc() -> str:
    return (
        "# ~/.bashrc: executed by bash(1) for non-login shells.\n"
        "case $- in\n    *i*) ;;\n      *) return;;\nesac\n\n"
        "HISTCONTROL=ignoreboth\nshopt -s histappend\nHISTSIZE=1000\nHISTFILESIZE=2000\n"
        "shopt -s checkwinsize\n\n"
        "if [ -x /usr/bin/dircolors ]; then\n"
        "    alias ls='ls --color=auto'\n    alias grep='grep --color=auto'\nfi\n\n"
        "alias ll='ls -alF'\nalias la='ls -A'\nalias l='ls -CF'\n"
    )


def _hosts() -> str:
    return (
        "127.0.0.1 localhost\n"
        f"127.0.1.1 {config.hostname}\n\n"
        "# The following lines are desirable for IPv6 capable hosts\n"
        "::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\n"
        "ff00::0 ip6-mcastprefix\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n"
    )


def _os_release() -> str:
    return (
        f'PRETTY_NAME="{config.os_pretty}"\n'
        'NAME="Ubuntu"\n'
        f'VERSION_ID="{config.os_version_id}"\n'
        f'VERSION="{config.os_version_id}.4 LTS ({config.os_codename.capitalize()} Jellyfish)"\n'
        f'VERSION_CODENAME={config.os_codename}\n'
        "ID=ubuntu\nID_LIKE=debian\n"
        'HOME_URL="https://www.ubuntu.com/"\n'
        'SUPPORT_URL="https://help.ubuntu.com/"\n'
        'BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\n'
        'PRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"\n'
        f"UBUNTU_CODENAME={config.os_codename}\n"
    )


def _auth_log() -> str:
    h = config.hostname
    return (
        f"Jun 10 06:25:01 {h} CRON[1123]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)\n"
        f"Jun 10 06:25:01 {h} CRON[1123]: pam_unix(cron:session): session closed for user root\n"
        f"Jun 10 06:39:12 {h} sshd[1201]: Accepted password for ubuntu from 10.0.0.9 port 51244 ssh2\n"
        f"Jun 10 06:39:12 {h} sshd[1201]: pam_unix(sshd:session): session opened for user ubuntu(uid=1000) by (uid=0)\n"
        f"Jun 10 06:41:55 {h} sudo:   ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/apt update\n"
    )


_BIN_NAMES = [
    "arch", "awk", "base64", "basename", "bash", "cat", "chgrp", "chmod", "chown",
    "cp", "cut", "date", "dd", "df", "dir", "dmesg", "dnsdomainname", "echo", "egrep",
    "env", "false", "fgrep", "find", "grep", "gzip", "head", "hostname", "id", "kill",
    "less", "ln", "login", "ls", "mkdir", "mktemp", "more", "mount", "mv", "nano",
    "netstat", "nice", "nisdomainname", "pidof", "ping", "ps", "pwd", "readlink", "rm",
    "rmdir", "sed", "sh", "sleep", "sort", "ss", "stty", "su", "sync", "tail", "tar",
    "touch", "true", "umount", "uname", "uniq", "vdir", "wc", "which", "whoami",
    "apt", "apt-get", "apt-cache", "curl", "wget", "dpkg", "systemctl", "service",
    "top", "htop", "free", "vmstat", "uptime", "w", "who", "last", "lscpu", "lsblk",
    "lsof", "ip", "ifconfig", "route", "traceroute", "nc", "ncat", "scp", "sftp", "ssh",
    "python3", "python3.10", "perl", "gcc", "make", "git", "vi", "vim", "crontab",
    "passwd", "sudo", "useradd", "userdel", "usermod", "groupadd", "adduser", "chsh",
    "md5sum", "sha1sum", "sha256sum", "xargs", "tr", "tee", "diff", "file", "stat",
    "du", "clear", "reset", "tput", "locale", "dircolors", "getent", "journalctl",
]


def build_root() -> dict:
    """Return a fresh Ubuntu 22.04-style root directory node."""
    home_ubuntu = dir_node(mode=0o755, uid=1000, gid=1000, children={
        ".bashrc": file_node(_bashrc(), mode=0o644, uid=1000, gid=1000),
        ".profile": file_node(
            "# ~/.profile\nif [ -n \"$BASH_VERSION\" ]; then\n"
            "    if [ -f \"$HOME/.bashrc\" ]; then\n\t. \"$HOME/.bashrc\"\n    fi\nfi\n"
            'PATH="$HOME/.local/bin:$PATH"\n', mode=0o644, uid=1000, gid=1000),
        ".bash_logout": file_node("# ~/.bash_logout\n", mode=0o644, uid=1000, gid=1000),
        ".bash_history": file_node(
            "ls -la\nsudo apt update\ncat /etc/passwd\nhtop\ndf -h\nexit\n",
            mode=0o600, uid=1000, gid=1000),
        ".cache": dir_node(mode=0o700, uid=1000, gid=1000, children={
            "motd.legal-displayed": file_node("", mode=0o644, uid=1000, gid=1000),
        }),
        ".ssh": dir_node(mode=0o700, uid=1000, gid=1000, children={
            "authorized_keys": file_node(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ8Q2kf0example+ubuntu@laptop\n",
                mode=0o600, uid=1000, gid=1000),
            "known_hosts": file_node("", mode=0o644, uid=1000, gid=1000),
        }),
    })

    skel = dir_node(children={
        ".bashrc": file_node(_bashrc(), mode=0o644),
        ".profile": file_node("# ~/.profile\n", mode=0o644),
        ".bash_logout": file_node("# ~/.bash_logout\n", mode=0o644),
    })

    etc = dir_node(children={
        "os-release": file_node(_os_release()),
        "lsb-release": file_node(
            f"DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={config.os_version_id}\n"
            f"DISTRIB_CODENAME={config.os_codename}\n"
            f'DISTRIB_DESCRIPTION="{config.os_pretty}"\n'),
        "hostname": file_node(config.hostname + "\n"),
        "hosts": file_node(_hosts()),
        "passwd": file_node(_passwd()),
        "group": file_node(_group()),
        "shadow": file_node(_shadow(), mode=0o640, uid=0, gid=42),
        "gshadow": file_node("root:*::\nsudo:!::ubuntu\n", mode=0o640, uid=0, gid=42),
        "machine-id": file_node("d9f8a6b0c1e24f3a9b7c5d6e8f012345\n"),
        "timezone": file_node("Etc/UTC\n"),
        "resolv.conf": file_node("nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n"),
        "issue": file_node(f"{config.os_pretty} \\n \\l\n\n"),
        "issue.net": file_node(f"{config.os_pretty}\n"),
        "motd": file_node(""),
        "fstab": file_node(
            "# /etc/fstab\nLABEL=cloudimg-rootfs\t/\text4\tdiscard,errors=remount-ro\t0 1\n"
            "LABEL=UEFI\t/boot/efi\tvfat\tumask=0077\t0 1\n"),
        "crontab": file_node(
            "# /etc/crontab\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
            "17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n"),
        "sudoers": file_node(
            "Defaults\tenv_reset\nDefaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n"
            "root\tALL=(ALL:ALL) ALL\n%admin ALL=(ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n",
            mode=0o440),
        "ssh": dir_node(children={
            "sshd_config": file_node(_sshd_config()),
            "ssh_host_ed25519_key.pub": file_node(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleHostKeyPub root@" + config.hostname + "\n"),
        }),
        "apt": dir_node(children={
            "sources.list": file_node(
                f"deb http://archive.ubuntu.com/ubuntu {config.os_codename} main restricted universe multiverse\n"
                f"deb http://archive.ubuntu.com/ubuntu {config.os_codename}-updates main restricted universe multiverse\n"
                f"deb http://security.ubuntu.com/ubuntu {config.os_codename}-security main restricted universe multiverse\n"),
        }),
        "skel": skel,
    })

    proc = dir_node(children={
        "cpuinfo": file_node(_cpuinfo()),
        "meminfo": file_node(_meminfo()),
        "version": file_node(
            f"Linux version {config.kernel} (buildd@lcy02-amd64-045) "
            "(gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) "
            "#123-Ubuntu SMP Mon Jun 10 08:16:17 UTC 2024\n"),
        "uptime": file_node("184029.42 361284.91\n"),
        "loadavg": file_node("0.08 0.03 0.01 1/142 20481\n"),
        "mounts": file_node(
            "/dev/root / ext4 rw,relatime,discard,errors=remount-ro 0 0\n"
            "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
            "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
            "tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=402588k,mode=755 0 0\n"),
        "filesystems": file_node("nodev\tsysfs\nnodev\tproc\nnodev\ttmpfs\n\text4\n"),
    })

    var = dir_node(children={
        "log": dir_node(children={
            "auth.log": file_node(_auth_log(), mode=0o640, uid=104, gid=4),
            "syslog": file_node(
                f"Jun 10 06:39:01 {config.hostname} systemd[1]: Started Daily apt download activities.\n",
                mode=0o640, uid=104, gid=4),
            "dpkg.log": file_node("2024-06-10 06:41:55 status installed libc6:amd64 2.35-0ubuntu3.7\n"),
            "wtmp": file_node("", mode=0o664, uid=0, gid=43),
            "btmp": file_node("", mode=0o660, uid=0, gid=43),
            "lastlog": file_node("", mode=0o664, uid=0, gid=43),
        }),
        "www": dir_node(children={
            "html": dir_node(mode=0o755, uid=33, gid=33, children={
                "index.html": file_node(
                    "<!DOCTYPE html>\n<html><head><title>Welcome to nginx!</title></head>\n"
                    "<body><h1>Welcome to nginx!</h1></body></html>\n", uid=33, gid=33),
            }),
        }),
        "backups": dir_node(),
        "cache": dir_node(children={"apt": dir_node()}),
        "spool": dir_node(children={"cron": dir_node()}),
        "tmp": dir_node(mode=0o1777),
        "lib": dir_node(children={"dpkg": dir_node()}),
    })

    root_home = dir_node(mode=0o700, uid=0, gid=0, children={
        ".bashrc": file_node(_bashrc(), mode=0o644),
        ".profile": file_node("# ~/.profile\n", mode=0o644),
        ".bash_history": file_node("apt update\nreboot\n", mode=0o600),
        ".ssh": dir_node(mode=0o700, children={}),
    })

    usr = dir_node(children={
        "bin": dir_node(children=_execfiles(_BIN_NAMES)),
        "sbin": dir_node(children=_execfiles([
            "sshd", "init", "cron", "rsyslogd", "iptables", "reboot", "shutdown",
            "halt", "useradd", "userdel", "groupadd", "visudo", "ufw", "nologin"])),
        "lib": dir_node(children={
            "openssh": dir_node(children=_execfiles(["sftp-server", "ssh-keysign"])),
            "os-release": link_node("/etc/os-release"),
        }),
        "local": dir_node(children={"bin": dir_node(), "sbin": dir_node(), "lib": dir_node()}),
        "share": dir_node(children={"man": dir_node()}),
        "games": dir_node(),
    })

    dev = dir_node(children={
        "null": file_node("", mode=0o666), "zero": file_node("", mode=0o666),
        "random": file_node("", mode=0o666), "urandom": file_node("", mode=0o666),
        "tty": file_node("", mode=0o666), "console": file_node("", mode=0o600),
        "pts": dir_node(children={"0": file_node("", mode=0o620)}),
        "shm": dir_node(mode=0o1777),
    })

    root = dir_node(mode=0o755, children={
        "bin": link_node("usr/bin"),
        "sbin": link_node("usr/sbin"),
        "lib": link_node("usr/lib"),
        "lib64": link_node("usr/lib"),
        "boot": dir_node(children={
            f"vmlinuz-{config.kernel}": file_node("", mode=0o600, size=11500000),
            f"initrd.img-{config.kernel}": file_node("", mode=0o600, size=45000000),
            "vmlinuz": link_node(f"boot/vmlinuz-{config.kernel}"),
        }),
        "dev": dev,
        "etc": etc,
        "home": dir_node(children={"ubuntu": home_ubuntu}),
        "media": dir_node(),
        "mnt": dir_node(),
        "opt": dir_node(),
        "proc": proc,
        "root": root_home,
        "run": dir_node(children={"sshd": dir_node(mode=0o755)}),
        "srv": dir_node(),
        "sys": dir_node(),
        "tmp": dir_node(mode=0o1777),
        "usr": usr,
        "var": var,
    })
    return root
