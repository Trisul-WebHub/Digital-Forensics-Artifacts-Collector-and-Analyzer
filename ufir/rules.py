"""Detection rules. Edit this file to add your own; every rule is (id, severity, category, ATT&CK, title, regex)."""
import re

INFO, LOW, MEDIUM, HIGH, CRITICAL = range(5)
SEV = ["Info", "Low", "Medium", "High", "Critical"]

def _c(rows):
    return [(i, s, c, m, t, re.compile(rx, re.I)) for i, s, c, m, t, rx in rows]

TMP = r"(?:/tmp/|/var/tmp/|/dev/shm/|/private/tmp/|\\windows\\temp\\|\\users\\public\\|\\perflogs\\|\\appdata\\local\\temp\\|%temp%\\)"

# Applied only to things that are commands: histories, process lists, tasks, services, 4688, 4104, sudo, auditd, cron.
CMD = _c([
 # Windows
 ("ps-encoded", MEDIUM, "execution", "T1059.001", "PowerShell run with an encoded command", r"powershell[^|]{0,200}\s[-/]e(?:nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{40,}"),
 ("ps-download", HIGH, "execution", "T1059.001", "PowerShell download-and-run", r"(?:\biex\b|invoke-expression).{0,200}(?:downloadstring|invoke-webrequest|\biwr\b|net\.webclient|frombase64string)|(?:downloadstring|\biwr\b|invoke-webrequest).{0,200}\|\s*(?:iex|invoke-expression)"),
 ("lolbin-download", HIGH, "execution", "T1105", "Built-in Windows tool used to download a file", r"certutil(?:\.exe)?\b.{0,80}(?:-|/)(?:urlcache|verifyctl)|bitsadmin(?:\.exe)?\b.{0,120}/transfer|desktopimgdownldr.{0,80}/lockscreenurl:http"),
 ("lolbin-proxy", HIGH, "defense-evasion", "T1218", "Code run through a trusted Windows binary", r"mshta(?:\.exe)?\W.{0,40}(?:https?:|javascript:|vbscript:)|rundll32(?:\.exe)?\W.{0,40}javascript:|regsvr32(?:\.exe)?\b.{0,80}(?:scrobj|/i:http)|(?:msbuild|installutil|regasm|regsvcs)(?:\.exe)?\W{1,3}.{0,200}(?:\\programdata\\|\\temp\\|\\users\\public\\|\\perflogs\\)"),
 ("shadow-delete", CRITICAL, "impact", "T1490", "Backups or shadow copies deleted", r"vssadmin(?:\.exe)?\W.{0,20}(?:delete\s+shadows|resize\s+shadowstorage)|wmic(?:\.exe)?\W.{0,20}shadowcopy.{0,40}delete|win32_shadowcopy.{0,120}(?:delete|remove-)|wbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup|backup)"),
 ("recovery-off", HIGH, "impact", "T1490", "Windows recovery disabled", r"bcdedit(?:\.exe)?\b.{0,80}(?:recoveryenabled\s+no|bootstatuspolicy\s+ignoreallfailures|safeboot)"),
 ("log-clear-win", HIGH, "defense-evasion", "T1070.001", "Event logs cleared by command", r"wevtutil(?:\.exe)?\s+(?:cl|clear-log)\s|\bclear-eventlog\b|remove-eventlog\b"),
 ("defender-off", HIGH, "defense-evasion", "T1562.001", "Microsoft Defender weakened by command", r"set-mppreference.{0,200}-disable\w+\s+(?:\$true|1)|add-mppreference.{0,60}-exclusion|sc(?:\.exe)?\s+(?:stop|delete|config)\s+(?:windefend|sense|mpssvc)|uninstall-windowsfeature.{0,40}defender"),
 ("cred-dump", CRITICAL, "credential", "T1003", "Credential dumping", r"\bmimikatz\b|sekurlsa::|lsadump::|comsvcs(?:\.dll)?\W.{0,30}(?:minidump|#?24)|procdump(?:64)?(?:\.exe)?\W.{0,60}lsass|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security)|ntdsutil.{0,120}\bifm\b|\\ntds\.dit"),
 ("ad-recon", MEDIUM, "discovery", "T1087.002", "Active Directory reconnaissance tool", r"\bsharphound\b|\bbloodhound\b|\badfind(?:\.exe)?\b|get-domaincomputer|invoke-sharefinder|nltest(?:\.exe)?\s+/(?:dclist|domain_trusts)"),
 ("lateral-tool", HIGH, "lateral", "T1021", "Remote execution tool", r"\bpsexe(?:c|svc)(?:64)?\b|\bpaexec\b|wmic(?:\.exe)?\W.{0,20}/node:.{0,120}process\s+call\s+create|\\\\127\.0\.0\.1\\admin\$|cmd\.exe\s+/q\s+/c\s.{0,300}\\\\127\.0\.0\.1|\bwmiexec\b|\bsmbexec\b|\bcrackmapexec\b|\bnetexec\b"),
 ("user-add-win", MEDIUM, "persistence", "T1136", "Account created or made administrator by command", r"\bnet1?(?:\.exe)?\s+(?:user\s+\S+\s+\S+.{0,40}/add|(?:local)?group\s+.{0,60}/add)"),
 # Any OS
 ("exfil-tool", MEDIUM, "exfil", "T1567", "File-transfer tool often used for data theft", r"\brclone(?:\.exe)?\s+(?:copy|sync|config|move)\b|\bmegasync\b|\bmegacmd\b|curl\b.{0,120}(?:-T|--upload-file)\s"),
 ("tunnel", HIGH, "c2", "T1572", "Tunnelling or proxy tool", r"\bngrok(?:\.exe)?\s+(?:tcp|http|start)|\bchisel(?:\.exe)?\s+(?:client|server)|\bligolo\b|\bfrpc(?:\.exe)?\b|ssh\s.{0,80}-[NfT]*R\s*\d+:"),
 ("cloudflared", LOW, "c2", "T1572", "Cloudflare tunnel in use (check that it is authorised)", r"\bcloudflared\b.{0,60}\btunnel\b"),
 ("miner", HIGH, "impact", "T1496", "Cryptocurrency miner", r"\bxmrig\b|stratum\+(?:tcp|ssl)://|\bkinsing\b|\bkdevtmpfsi\b|--donate-level"),
 ("reverse-shell", CRITICAL, "c2", "T1059", "Reverse shell", r"/dev/(?:tcp|udp)/[\w.-]+/\d+|\b(?:nc|ncat|netcat)\b[^|;\n]{0,80}\s-(?:e|c)\s*\S*(?:sh|cmd)|\bsocat\b.{0,120}exec:.{0,40}sh|mkfifo\b.{0,120}\|\s*(?:nc|ncat|openssl)\b|socket\.socket.{0,300}(?:dup2|pty\.spawn)|new-object\s+(?:system\.)?net\.sockets\.tcpclient"),
 # Unix
 ("pipe-shell", MEDIUM, "execution", "T1059.004", "Script downloaded and run directly", r"\b(?:curl|wget|fetch)\b[^|\n]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"),
 ("b64-shell", HIGH, "execution", "T1140", "Hidden (base64) script run in a shell", r"base64\s+(?:-d|-D|--decode)[^|\n]{0,80}\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|python\d?|perl)\b"),
 ("tmp-exec", MEDIUM, "execution", "T1059.004", "Program made executable or started from a temporary folder", r"chmod\s+(?:\+x|[0-7]*7[0-7]*)\s+(?:/tmp/|/var/tmp/|/dev/shm/)|(?:^|[;&|]\s*|nohup\s+|sudo\s+)(?:/tmp/|/var/tmp/|/dev/shm/)\.?\S+"),
 ("history-off", HIGH, "defense-evasion", "T1070.003", "Shell history deleted or disabled", r"\bunset\s+HISTFILE\b|HISTFILE=/dev/null|HISTSIZE=0\b|history\s+-c\b|(?:rm|shred|ln\s+-sf?\s+/dev/null)\s.{0,40}\.(?:bash|zsh|ash|sh)_history"),
 ("log-wipe", HIGH, "defense-evasion", "T1070.002", "System logs deleted", r"\b(?:rm|shred|truncate)\b.{0,40}\s(?:/var/log(?:/|\s|$)|/var/run/log|/scratch/log)|>\s*/var/log/(?:auth|secure|wtmp|messages|syslog)|\bjournalctl\b.{0,40}--vacuum-(?:time|size)=(?:1s|1K?\b)"),
 ("preload", HIGH, "persistence", "T1574.006", "Library injection through ld.so.preload", r"(?:>|tee|echo|cp|mv).{0,80}/etc/ld\.so\.preload"),
 ("sec-off-unix", MEDIUM, "defense-evasion", "T1562", "Security control switched off", r"\bsetenforce\s+0\b|\bufw\s+disable\b|systemctl\s+(?:stop|disable|mask)\s+(?:--now\s+)?(?:auditd|firewalld|apparmor|falcon-sensor|mdatp|clamav\S*|wazuh-agent|rsyslog)|iptables\s+-F\b|chattr\s+\+i\s"),
 ("uid0-add", CRITICAL, "persistence", "T1136.001", "Second root-level account created", r"useradd\b.{0,80}(?:-o\b.{0,20}-u\s*0\b|-u\s*0\b.{0,20}-o\b)"),
 ("key-add", MEDIUM, "persistence", "T1098.004", "SSH key added by command", r">>\s*\S*authorized_keys"),
 ("shadow-read", MEDIUM, "credential", "T1003.008", "Password hash file read", r"\b(?:cat|cp|scp|less|unshadow)\b[^|;\n]{0,60}/etc/shadow\b"),
 # ESXi
 ("esxi-kill-vm", HIGH, "impact", "T1489", "Virtual machines stopped from the command line", r"esxcli\s.{0,40}vm\s+process\s+kill|vim-cmd\s+vmsvc/power\.off"),
 ("esxi-snap-del", CRITICAL, "impact", "T1490", "VM snapshots removed", r"vim-cmd\s+vmsvc/snapshot\.removeall"),
 ("esxi-exec-policy", HIGH, "defense-evasion", "T1562", "ESXi execution policy or firewall weakened", r"execInstalledOnly.{0,30}(?:false|\b0\b)|esxcli\s+network\s+firewall\s+set.{0,40}(?:false|\b0\b)|esxcli\s+software\s+acceptance\s+set.{0,40}community"),
 ("esxi-vib", HIGH, "persistence", "T1505.006", "Unsigned or forced VIB installation", r"esxcli\s+software\s+vib\s+(?:install|update).{0,200}(?:--force|--no-sig-check|\s-f\b)"),
 ("esxi-syslog", MEDIUM, "defense-evasion", "T1562.006", "ESXi remote logging changed", r"esxcli\s+system\s+syslog\s+config\s+set"),
 # macOS
 ("mac-prompt", HIGH, "credential", "T1056.002", "Fake password prompt through AppleScript", r"osascript\b.{0,300}(?:hidden\s+answer|password)"),
 ("mac-gatekeeper", MEDIUM, "defense-evasion", "T1553.001", "macOS download protection bypassed", r"xattr\s+-[rcd]{1,3}\s.{0,40}com\.apple\.quarantine|spctl\s+--(?:master|global)-disable|csrutil\s+disable"),
 ("mac-keychain", HIGH, "credential", "T1555.001", "Keychain dumped", r"security\s+(?:dump-keychain|find-(?:generic|internet)-password\s.{0,60}-w)"),
])

# Applied to URL-decoded web requests.
WEB = _c([
 ("web-aspnet-inject", HIGH, "initial-access", "T1190", "ASP.NET code injected through the URL", r"(?:end\s*sub|sub\s+new|#const|<%|unloadappdomain).{0,600}(?:httpcontext|system\.|response|reflection)|reflection\.assembly.{0,20}\.load|system\.diagnostics\.process"),
 ("web-log4shell", HIGH, "initial-access", "T1190", "Log4Shell attempt", r"\$\{(?:jndi|\$\{|lower:|upper:|::-)"),
 ("web-shellshock", HIGH, "initial-access", "T1190", "Shellshock attempt", r"\(\)\s*\{\s*:?;?\s*\}\s*;"),
 ("web-rce", HIGH, "initial-access", "T1190", "Command injection attempt", r"[;|`&]\s*(?:wget|curl|bash|sh|nc|powershell|cmd(?:\.exe)?)\s|\$\((?:wget|curl|id|bash)\b|\bcmd(?:\.exe)?\s*/c\b|call_user_func_array|php://(?:input|filter)|allow_url_include|/bin/(?:ba)?sh\b"),
 ("web-proxyshell", HIGH, "initial-access", "T1190", "Exchange ProxyShell/ProxyLogon pattern", r"autodiscover\.json\?.{0,80}(?:@|powershell|mapi)|/ecp/\S{1,20}\.js\b.{0,60}x-beresource|/ecp/proxylogon"),
 ("web-shell", HIGH, "persistence", "T1505.003", "Possible web shell call", r"/(?:c99|r57|wso|b374k|alfa|chopper|cmdasp|aspxspy|shell|webshell)\d?\.(?:php|aspx?|jspx?)\b|\.(?:php|aspx?|ashx|jspx?)\?(?:[^ ]*&)?(?:cmd|exec|command)=\S"),
 ("web-traversal", MEDIUM, "initial-access", "T1190", "Path traversal attempt", r"(?:\.\.[/\\]){2,}|/etc/passwd|win\.ini|boot\.ini"),
 ("web-sqli", MEDIUM, "initial-access", "T1190", "SQL injection attempt", r"\bunion\b.{1,30}\bselect\b|'\s*or\s+'?\d+'?\s*=\s*'?\d|\bsleep\(\d+\)|waitfor\s+delay|information_schema|\bxp_cmdshell\b"),
 ("web-probe", LOW, "discovery", "T1595", "Scan for exposed files", r"/\.(?:env|git/|aws/|svn/)|/wp-config|/phpmyadmin|/actuator/|/\.well-known/\.\."),
])
SCANNER_UA = re.compile(r"sqlmap|nikto|nuclei|masscan|zgrab|dirbuster|gobuster|feroxbuster|wpscan|acunetix|nessus|hydra|ffuf|httpx", re.I)

# File suffixes that are normal after another extension, so are not ransomware markers.
OK_SUFFIX = set("""gz bz2 xz zst lz4 br zip bak old orig new tmp temp lock swp part crdownload download asc sig sha1 sha256 sha512 md5 json txt log
map mui dll exe config cat manifest xml yaml yml ini conf py pyc pyi js ts tsx css html htm md rst csv db wal shm journal idx pack template tmpl
sample example dist default disabled enabled save rpmnew rpmsave local link lnk url cache dat bin so gpg enc pem crt key pub list state status
metadata meta info typed flow j2 erb in ejs snap test spec min deps includes make evtx pf dir tail 7z rar tar""".split())
DATA_EXT = set("""doc docx xls xlsx ppt pptx pdf txt log csv jpg jpeg png gif bmp zip rar 7z tar gz sql mdb accdb db bak pst ost msg eml vmdk vmx vmsn vmsd
vhd vhdx iso cer crt pfx key pem csr xml json html aspx php js config ini conf dwg psd mp3 mp4 avi mov evtx ps1 bat dit""".split())
NOTE = re.compile(r"(?:^|[/\\])(?:[^/\\]*(?:how[_\- ]?to[_\- ]?(?:decrypt|restore|recover|back)|(?:decrypt|restore|recover)[_\-]?(?:my|your|all)?[_\-]?(?:files|data|instructions?)|files?[_\-]encrypted|ransom[_\-]?note)[^/\\]*|readme[_\-](?:decrypt|restore|unlock|to_)[^/\\]*|!+readme!*|akira_readme|_readme)\.(?:txt|html?|hta|rtf|md)$", re.I)
EXEC_EXT = re.compile(r"\.(?:exe|dll|ps1|bat|cmd|vbs|hta|scr|elf|so|sh|aspx|ashx|jsp|php)$", re.I)

ADVICE = {
 "initial-access": "Close the entry route: patch or take offline the service named in the findings, then review its logs for every source address, not only the one flagged.",
 "execution": "Isolate the host from the network but keep it powered on. Capture memory before any restart, then remove the scripts or programs listed.",
 "persistence": "Check every account, service, task and key listed. Remove the ones nobody can account for only after they have been recorded.",
 "credential": "Treat all passwords used on this host as exposed. Reset them from a clean machine; for a domain controller also reset krbtgt twice.",
 "lateral": "Collect and analyse the other systems named as source or destination with the same collector.",
 "c2": "Block the listed addresses at the firewall and search firewall, proxy and DNS logs for any other host that contacted them.",
 "exfil": "Check firewall and proxy volume logs for the period to establish whether data left the network.",
 "impact": "Confirm that offline backups exist and are intact before any recovery. Do not delete encrypted files or notes. Rebuild rather than clean the host.",
 "defense-evasion": "Assume local logs are incomplete. Use central logs (SIEM, firewall, domain controllers) to fill the gap and switch protection back on.",
 "discovery": "Restrict who can reach the service from the network and watch the sources listed.",
 "weakness": "Correct the configuration weaknesses listed. They are not evidence of an attack but make one easier.",
}
