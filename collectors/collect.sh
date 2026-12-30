#!/bin/sh
# Universal live-response collector: Linux, macOS, VMware ESXi, FreeBSD/OpenBSD/NetBSD, Solaris, AIX.
# POSIX sh only. Installs nothing, changes no setting, uses no network.
# Usage: sudo sh collect.sh [-o DIR] [-d DAYS] [-m MAX_MB] [-M] [-n]
#   -o output parent dir   -d days of logs / changed files (30)   -m per-file size cap in MB (512)
#   -M also capture RAM (Linux, needs tools/avml)                 -n do not create the .tar.gz
umask 077
LC_ALL=C; export LC_ALL
PATH=$PATH:/sbin:/usr/sbin:/usr/local/sbin:/usr/local/bin; export PATH
HERE=$(cd "$(dirname "$0")" 2>/dev/null && pwd)
OUTP=. DAYS=30 MAXMB=512 MEM=0 PACK=1 RAMNOTE=
usage() { sed -n '2,8p' "$0"; }
while getopts "o:d:m:Mnh" a; do case $a in
  o) OUTP=$OPTARG;; d) DAYS=$OPTARG;; m) MAXMB=$OPTARG;; M) MEM=1;; n) PACK=0;; h) usage; exit 0;; *) usage; exit 2;;
esac; done
case "$DAYS$MAXMB" in *[!0-9]*) echo "-d and -m must be numbers" >&2; exit 2;; esac

case $(uname -s) in
  Linux) OS=linux;; Darwin) OS=macos;; VMkernel) OS=esxi;; FreeBSD|OpenBSD|NetBSD|DragonFly) OS=bsd;;
  SunOS) OS=solaris;; AIX) OS=aix;; *) OS=unix;;
esac
HOST=$(hostname 2>/dev/null || uname -n); HOST=$(echo "$HOST" | tr -c 'A-Za-z0-9._\n-' '_')
TS=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$OUTP" || exit 1
OUTP=$(cd "$OUTP" && pwd)
NAME="${HOST}_${OS}_${TS}"; D="$OUTP/$NAME"
mkdir "$D" || exit 1
LOG="$D/collection.log"
ROOT=no; [ "$(id -u 2>/dev/null)" = 0 ] && ROOT=yes
[ $ROOT = no ] && echo "WARNING: not root. Many logs and process details will be missing." >&2
have() { command -v "$1" >/dev/null 2>&1; }
TMO=""; if have timeout && timeout 5 true 2>/dev/null; then TMO=1; fi
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# run SECONDS OUTFILE 'command'   -> every command and its result is logged (tab separated)
run() {
  t=$1; f=$2; c=$3; mkdir -p "$D/$(dirname "$f")"; s=$(now)
  if [ -n "$TMO" ]; then timeout "$t" sh -c "$c" >"$D/$f" 2>"$D/.err"; else sh -c "$c" >"$D/$f" 2>"$D/.err"; fi
  rc=$?; e=$(head -n 1 "$D/.err" 2>/dev/null | tr '\t' ' ')
  [ -s "$D/$f" ] || rm -f "$D/$f"
  printf '%s\tRUN\trc=%s\t%s\t%s\t%s\n' "$s" "$rc" "$f" "$c" "$e" >>"$LOG"
}
# keep SRC : copy one file to files/<original path>, keeping timestamps, honouring the size cap
keep() {
  [ -f "$1" ] || return 0
  kb=$(du -k "$1" 2>/dev/null | awk '{print $1}')
  if [ "${kb:-0}" -gt $((MAXMB * 1024)) ]; then
    d="$D/files$1.TAIL"; mkdir -p "$(dirname "$d")"
    tail -c $((MAXMB * 1048576)) "$1" >"$d" 2>/dev/null
    printf '%s\tCOPY\tTRUNCATED\tfiles%s.TAIL\t%s\tlast %s MB only\n' "$(now)" "$1" "$1" "$MAXMB" >>"$LOG"; return 0
  fi
  mkdir -p "$D/files$(dirname "$1")"
  if cp -p "$1" "$D/files$1" 2>"$D/.err"; then r=ok; else r=FAILED; fi
  printf '%s\tCOPY\t%s\tfiles%s\t%s\t%s\n' "$(now)" "$r" "$1" "$1" "$(head -n 1 "$D/.err")" >>"$LOG"
}
# tree DIR [find tests] : keep every matching file below DIR
tree() {
  [ -d "$1" ] || return 0
  r=$1; shift
  find "$r/" -type f "$@" -print 2>/dev/null | while IFS= read -r p; do
    p=$(echo "$p" | sed 's#//*#/#g')
    case $p in "$D"/*) ;; *) keep "$p";; esac   # never copy our own output
  done
}
step() { echo "[$(date +%H:%M:%S)] $1"; }

printf '#utc\taction\tresult\toutput\tcommand_or_source\tnote\n' >"$LOG"
OFF=$(date +%z 2>/dev/null); case $OFF in [+-][0-9][0-9][0-9][0-9]) ;; *) OFF="";; esac
REL=$( (. /etc/os-release && echo "$PRETTY_NAME") 2>/dev/null)
[ $OS = macos ] && REL="macOS $(sw_vers -productVersion 2>/dev/null)"
[ $OS = esxi ] && REL=$(vmware -vl 2>/dev/null | tr '\n' ' ')
[ -n "$REL" ] || REL=$(uname -sr)
REL=$(echo "$REL" | tr -d '"\\')
cat >"$D/meta.json" <<J
{"tool":"ufir","collector":"collect.sh 1.0","host":"$HOST","os":"$OS","release":"$REL","kernel":"$(uname -r)",
"collected_utc":"$(now)","tz_offset":"$OFF","root":"$ROOT","days":$DAYS,"collector_pid":$$}
J

# ---------- 1. volatile data first ----------
if [ $MEM = 1 ]; then
  if [ $OS = linux ] && [ -f "$HERE/tools/avml" ]; then
    fs=$(stat -f -c %T "$D" 2>/dev/null); kb=$(awk '/^MemTotal/{print $2}' /proc/meminfo)
    if [ "$fs" = msdos ] && [ "${kb:-0}" -gt 3600000 ]; then
      RAMNOTE="RAM NOT CAPTURED: this drive is FAT32, which cannot hold a file over 4 GB. Format it as exFAT (this erases it) or use -o with another external drive."
      echo "WARNING: $RAMNOTE" >&2; echo "$RAMNOTE" >"$D/memory_skipped.txt"
    else
    step "RAM image"; mkdir -p "$D/memory"; [ -x "$HERE/tools/avml" ] || chmod +x "$HERE/tools/avml"
    run 3600 memory/avml.txt "'$HERE/tools/avml' '$D/memory/memory.lime' && echo done"
    fi
  else echo "RAM capture skipped: Linux + tools/avml only. For a VM on ESXi use a snapshot with memory." | tee "$D/memory_skipped.txt"; fi
fi
step "Processes and network"
case $OS in
  esxi)
    run 60 process/ps.txt 'ps -c -T 2>/dev/null || ps -c'
    run 60 process/vm_processes.txt 'esxcli vm process list'
    run 60 network/connections.txt 'esxcli network ip connection list'
    run 60 network/interfaces.txt 'esxcli network ip interface ipv4 get'
    run 60 network/neighbors.txt 'esxcli network ip neighbor list'
    run 60 network/firewall.txt 'esxcli network firewall get; esxcli network firewall ruleset list';;
  linux)
    run 60 process/ps.txt 'ps -eo pid,ppid,user,lstart,args -ww || ps -ef || ps w'
    run 90 process/proc_exe.txt 'for p in /proc/[0-9]*; do e=$(readlink "$p/exe" 2>/dev/null) || continue; printf "%s\t%s\t%s\n" "${p#/proc/}" "$e" "$(readlink "$p/cwd")"; done'
    run 60 process/ld_preload_env.txt 'grep -aHoz "LD_PRELOAD=[^[:cntrl:]]*" /proc/[0-9]*/environ | tr "\0" "\n"'
    run 60 network/connections.txt 'ss -tunap || netstat -tunap || netstat -an'
    run 30 network/interfaces.txt 'ip addr || ifconfig -a'
    run 30 network/routes.txt 'ip route || netstat -rn'
    run 30 network/neighbors.txt 'ip neigh || arp -an'
    run 30 network/firewall.txt 'iptables-save; nft list ruleset'
    run 30 process/modules.txt 'lsmod'
    run 60 system/containers.txt 'docker ps -a --no-trunc; podman ps -a --no-trunc; crictl ps -a';;
  *)
    run 60 process/ps.txt 'ps axww -o pid,ppid,user,lstart,command || ps -eo pid,ppid,user,stime,args || ps -ef'
    run 90 network/connections.txt 'lsof -nP -i || sockstat || netstat -an'
    run 30 network/netstat.txt 'netstat -an'
    run 30 network/interfaces.txt 'ifconfig -a'
    run 30 network/routes.txt 'netstat -rn'
    run 30 network/neighbors.txt 'arp -an'
    run 30 process/modules.txt 'kmutil showloaded || kextstat || kldstat || modinfo';;
esac
run 30 users/logged_in.txt 'w || who'
run 60 users/last.txt 'last -Faiw || last -i || last'
run 60 users/lastb.txt 'lastb -Faiw | head -n 20000'

# ---------- 2. system ----------
step "System, users and persistence"
run 10 system/uname.txt 'uname -a'
run 10 system/date.txt 'date; date -u; uptime'
run 30 system/mounts.txt 'mount; df -k'
keep /etc/os-release; keep /etc/hosts; keep /etc/resolv.conf; keep /etc/passwd; keep /etc/group
# password hashes are deliberately masked
run 10 users/shadow_masked.txt 'awk -F: -v OFS=: "{ if (length(\$2)>3) \$2=\"[HASH]\"; print }" /etc/shadow 2>/dev/null || awk -F: -v OFS=: "{ if (length(\$2)>3) \$2=\"[HASH]\"; print }" /etc/master.passwd'
keep /etc/sudoers; tree /etc/sudoers.d
for f in /etc/ssh/sshd_config /etc/ld.so.preload /etc/rc.local /etc/crontab /etc/profile /etc/bash.bashrc /etc/bashrc /etc/environment /etc/hosts.allow /etc/hosts.deny; do keep $f; done
tree /etc/ssh/sshd_config.d; tree /etc/profile.d
for d in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /var/spool/cron /var/cron/tabs /usr/lib/cron/tabs /var/at/tabs; do tree $d; done

HOMES=$(awk -F: '$6 ~ /^\// && $6 != "/" {print $6}' /etc/passwd 2>/dev/null; ls -d /home/* /Users/* /root /var/root 2>/dev/null)
echo "$HOMES" | sort -u | while IFS= read -r h; do
  [ -d "$h" ] || continue
  for f in .bash_history .zsh_history .sh_history .ash_history .history .python_history .mysql_history .local/share/fish/fish_history \
           .ssh/authorized_keys .ssh/authorized_keys2 .ssh/known_hosts .bashrc .bash_profile .profile .zshrc .zprofile .bash_login .wget-hsts; do keep "$h/$f"; done
  tree "$h/.config/autostart"; tree "$h/.config/systemd/user"
  if [ $OS = macos ]; then
    tree "$h/Library/LaunchAgents"
    keep "$h/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
    keep "$h/Library/Application Support/com.apple.TCC/TCC.db"
    tree "$h/.zsh_sessions"
  fi
done

case $OS in
linux)
  tree /etc/systemd/system; tree /etc/init.d; tree /etc/xdg/autostart; tree /etc/udev/rules.d
  run 60 persistence/systemd_timers.txt 'systemctl list-timers --all --no-pager'
  run 60 persistence/systemd_services.txt 'systemctl list-units --type=service --all --no-pager'
  run 120 system/packages.txt 'dpkg-query -W -f "\${Package} \${Version}\n" || rpm -qa --last || apk info -v || pacman -Q'
  run 300 system/package_verify.txt 'if command -v debsums >/dev/null; then debsums -c; elif command -v rpm >/dev/null && [ -d /var/lib/rpm ]; then rpm -Va --nomtime | grep -v " c "; fi';;
macos)
  tree /Library/LaunchAgents; tree /Library/LaunchDaemons; tree /Library/StartupItems
  keep "/Library/Application Support/com.apple.TCC/TCC.db"; keep /Library/Receipts/InstallHistory.plist
  run 60 persistence/launchctl.txt 'launchctl list'
  run 60 persistence/system_extensions.txt 'systemextensionsctl list'
  run 60 persistence/profiles.txt 'profiles list -all'
  run 120 persistence/login_items.txt 'sfltool dumpbtm'
  run 30 system/security_state.txt 'csrutil status; spctl --status; fdesetup status; /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate';;
esxi)
  run 60 system/version.txt 'vmware -vl; esxcli system version get; esxcli system time get'
  run 60 system/vib_list.txt 'esxcli software vib list'
  run 60 system/acceptance.txt 'esxcli software acceptance get'
  run 60 system/vib_signature.txt 'esxcli software vib signature verify'
  run 60 system/advanced_security.txt 'for o in /User/execInstalledOnly /UserVars/ESXiShellInteractiveTimeOut /UserVars/SuppressShellWarning /Security/AccountLockFailures /Config/HostAgent/plugins/hostsvc/esxAdminsGroup /Syslog/global/logHost; do esxcli system settings advanced list -o $o; done; esxcli system settings kernel list -o execinstalledonly'
  run 60 users/accounts.txt 'esxcli system account list; esxcli system permission list'
  run 60 system/syslog_config.txt 'esxcli system syslog config get'
  run 60 system/vms.txt 'vim-cmd vmsvc/getallvms'
  run 60 system/storage.txt 'esxcli storage filesystem list'
  run 60 system/services.txt 'vim-cmd hostsvc/hostsummary | grep -i -E "lockdown|maintenance|bootTime"; chkconfig --list'
  keep /etc/rc.local.d/local.sh; tree /etc/ssh/keys-root; keep /etc/vmware/esx.conf; tree /etc/init.d
  tree /var/run/log -mtime -"$DAYS"; tree /scratch/log -mtime -"$DAYS"
  run 300 files/datastore_files.tsv 'find -L /vmfs/volumes -maxdepth 4 -type f -print 2>/dev/null | head -n 200000 | while IFS= read -r p; do s=$(stat -c "%Y	%s	%U	%a" "$p" 2>/dev/null) && printf "%s\t%s\n" "$s" "$p"; done';;
bsd) keep /etc/rc.conf; tree /usr/local/etc/rc.d; tree /etc/periodic; keep /etc/pf.conf;;
solaris) run 60 persistence/svcs.txt 'svcs -a'; tree /var/svc/manifest/site; tree /var/adm -mtime -"$DAYS";;
aix) run 60 persistence/inittab.txt 'cat /etc/inittab'; tree /var/adm -mtime -"$DAYS"; run 60 persistence/lssrc.txt 'lssrc -a';;
esac

# ---------- 3. logs ----------
step "Logs (last $DAYS days)"
if [ $OS != esxi ]; then
  tree /var/log -mtime -"$DAYS" ! -path '*/journal/*' ! -name '*.journal' ! -name 'lastlog'
  if [ $OS = linux ] && have journalctl; then
    run 600 logs/journal_auth.txt "journalctl --no-pager -o short-iso --since '-$DAYS days' _COMM=sshd + _COMM=sshd-session + _COMM=sudo + _COMM=su + _COMM=useradd + _COMM=usermod + _COMM=passwd + _COMM=cron + _COMM=crond"
    run 600 logs/journal_warn.txt "journalctl --no-pager -o short-iso --since '-$DAYS days' -p warning | tail -n 200000"
  fi
  if [ $OS = macos ]; then
    u=$DAYS; [ "$u" -gt 7 ] && u=7
    run 1200 logs/unified_auth.txt "log show --last ${u}d --style syslog --predicate 'process == \"sshd\" OR process == \"sshd-session\" OR process == \"sudo\" OR process == \"loginwindow\" OR process == \"screensharingd\" OR subsystem == \"com.apple.opendirectoryd\" OR subsystem == \"com.apple.XProtectFramework\" OR process == \"XProtectRemediator\"' | tail -n 400000"
  fi
  # web server logs kept outside /var/log
  for d in /opt/*/logs /opt/*/log /usr/local/*/logs /usr/share/tomcat*/logs /srv/*/logs; do
    case $d in *'*'*) ;; *) tree "$d" -mtime -"$DAYS" \( -name '*access*' -o -name '*error*' -o -name 'catalina*' \);; esac; done
fi

# ---------- 4. file system ----------
step "Changed files, SUID and web scripts"
if find / -maxdepth 0 -printf '' 2>/dev/null; then LIST="-printf '%T@\t%s\t%u\t%m\t%p\n'"
elif stat -f %m / >/dev/null 2>&1; then LIST="-exec stat -f '%m%t%z%t%Su%t%Lp%t%N' {} +"
elif stat -c %Y / >/dev/null 2>&1; then LIST="-exec stat -c '%Y	%s	%U	%a	%n' {} +"
else LIST="-print"; fi
if [ $OS = esxi ]; then W="/tmp /var/tmp /etc /bin /opt /productLocker /store"; else
  W="/tmp /var/tmp /dev/shm /etc /bin /sbin /usr /opt /srv /var/www /home /root /Users /Applications /Library /private/tmp /private/etc /private/var/tmp /var/spool /var/lib"; fi
R=""; for d in $W; do [ -d "$d" ] && [ ! -L "$d" ] && R="$R $d"; done
run 900 files/changed_files.tsv "find $R -xdev \\( -path '$D' -o -name node_modules -o -name .cache -o -path /var/lib/docker -o -path /var/lib/containerd \\) -prune -o -type f -mtime -$DAYS $LIST | head -n 1000000"
[ $OS = esxi ] || run 600 files/suid.tsv "find $R -xdev -type f \\( -perm -4000 -o -perm -2000 \\) $LIST"
run 300 files/temp_hashes.txt "find /tmp /var/tmp /dev/shm -xdev \\( -path '$D' \\) -prune -o -type f \\( -perm -100 -o -name '*.sh' -o -name '*.py' -o -name '*.elf' -o -name '*.so' \\) -size -40000 -print 2>/dev/null | head -n 2000 | while IFS= read -r p; do sha256sum \"\$p\" 2>/dev/null || shasum -a 256 \"\$p\" 2>/dev/null || sha256 -r \"\$p\"; done"
run 300 files/webshell_grep.txt "for d in /var/www /srv /usr/share/nginx /opt/lampp/htdocs /usr/local/www; do [ -d \"\$d\" ] && grep -rlE --include='*.php' --include='*.jsp' --include='*.jspx' --include='*.aspx' '(eval|assert|system|shell_exec|passthru|popen)[[:space:]]*[(][^;]{0,80}(_POST|_GET|_REQUEST|_COOKIE|base64_decode)|getRuntime[(][)][.]exec[(][^)]{0,60}getParameter' \"\$d\"; done"

# ---------- 5. seal ----------
step "Hashing"
rm -f "$D/.err"
if have sha256sum; then H="sha256sum"; elif have shasum; then H="shasum -a 256"; elif have sha256; then H="sha256 -r"; elif have openssl; then H="openssl dgst -sha256 -r"; else H=""; fi
if [ -n "$H" ]; then (cd "$D" && find . -type f ! -name MANIFEST.sha256 -exec $H {} \; >MANIFEST.sha256); else echo "no sha256 tool on this host" >"$D/MANIFEST.missing"; fi
RESULT=$D
if [ $PACK = 1 ]; then
  if (cd "$OUTP" && tar cf - "$NAME" | gzip -c >"$NAME.tar.gz") && gzip -t "$D.tar.gz" 2>/dev/null; then
    [ -n "$H" ] && (cd "$OUTP" && $H "$NAME.tar.gz" >"$NAME.tar.gz.sha256")
    RESULT="$D.tar.gz"
  else echo "WARNING: archive could not be created (disk full?). The folder is still complete." >&2; fi
fi
if [ -n "$SUDO_UID" ]; then chown -R "$SUDO_UID:${SUDO_GID:-$SUDO_UID}" "$D" "$D.tar.gz" "$D.tar.gz.sha256" 2>/dev/null; fi
step "Done"
[ -z "$RAMNOTE" ] || echo "WARNING: $RAMNOTE Everything else was collected." >&2
echo "EVIDENCE=$RESULT"
