#!/bin/bash

# hunt_script.sh - Security Artifact & Log Hunter
# Usage examples:
#   ./hunt_script.sh -a -file "system_config.txt"
#   ./hunt_script.sh -l -user "admin"
#   ./hunt_script.sh -a -service "*"
#   ./hunt_script.sh -l -file ""
#   ./hunt_script.sh -a -history "*"
#   ./hunt_script.sh -a -process "python"
#   ./hunt_script.sh -a -suid "*"

# --- Colors ---
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No color

# --- Usage Info ---
show_usage() {
    echo "Usage: $0 [-a|-l] -<artifact> \"search_term\""
    echo ""
    echo "Artifacts:"
    echo "  file, user, group, port, dir, service, cron, perm, history, process, suid"
    echo ""
    echo "Examples:"
    echo "  $0 -a -file \"system_config.txt\""
    echo "  $0 -l -user \"admin\""
    echo "  $0 -a -service \"*\""
    echo "  $0 -l -file \"\""
    echo "  $0 -a -history \"sudo\""
    echo "  $0 -a -process \"python\""
    echo "  $0 -a -suid \"*\""
    echo ""
    echo "Note: use * or \"\" as search term to search everything."
    exit 1
}

# --- Argument Parsing ---
mode=""
artifact=""
search_term=""

args=("$@")
if [[ ${#args[@]} -lt 2 ]]; then
    show_usage
fi

for ((i=0; i<$#; i++)); do
    case "${args[$i]}" in
        -a) mode="artifact" ;;
        -l) mode="log" ;;
        -file|-user|-group|-port|-dir|-service|-cron|-perm|-history|-process|-suid)
            artifact="${args[$i]#-}"
            next_index=$((i+1))
            if [[ -n "${args[$next_index]}" && "${args[$next_index]}" != -* ]]; then
                search_term="${args[$next_index]}"
            else
                search_term="*"
            fi
            ;;
    esac
done

if [[ -z "$search_term" || "$search_term" =~ ^[[:space:]]*$ ]]; then
    search_term="*"
fi

# --- Header ---
echo -e "${GREEN}======================================${NC}"
echo -e "${GREEN}     SECURITY ARTIFACT HUNTER${NC}"
echo -e "${GREEN}======================================${NC}"
echo -e "${YELLOW}Mode:${NC} $mode"
echo -e "${YELLOW}Artifact:${NC} $artifact"
echo -e "${YELLOW}Search Term:${NC} \"$search_term\""
echo -e "${GREEN}--------------------------------------${NC}"

# --- Artifact Search ---
artifact_search() {
    local artifact="$1"
    local term="$2"

    case "$artifact" in
        file)
            echo "[*] Searching filesystem for files..."
            if [[ "$term" == "*" ]]; then
                find / -type f 2>/dev/null | head -100
            else
                find / -type f -iname "*$term*" 2>/dev/null | head -100
            fi
            ;;
        user)
            echo "[*] Searching users..."
            if [[ "$term" == "*" ]]; then
                awk -F: '{print $1":"$3":"$6}' /etc/passwd
            else
                grep -i "$term" /etc/passwd
            fi
            ;;
        group)
            echo "[*] Searching groups..."
            if [[ "$term" == "*" ]]; then
                cat /etc/group
            else
                grep -i "$term" /etc/group
            fi
            ;;
        port)
            echo "[*] Searching ports..."
            if [[ "$term" == "*" ]]; then
                ss -tulpen 2>/dev/null || netstat -tulpen 2>/dev/null
            else
                ss -tulpen 2>/dev/null | grep -i "$term" || netstat -tulpen 2>/dev/null | grep -i "$term"
            fi
            ;;
        dir)
            echo "[*] Searching directories..."
            if [[ "$term" == "*" ]]; then
                find / -type d 2>/dev/null | head -100
            else
                find / -type d -iname "*$term*" 2>/dev/null | head -100
            fi
            ;;
        service)
            echo "[*] Searching services..."
            if [[ "$term" == "*" ]]; then
                systemctl list-unit-files --type=service 2>/dev/null
                systemctl list-units --type=service --state=running 2>/dev/null
            else
                systemctl list-unit-files --type=service 2>/dev/null | grep -i "$term"
                systemctl list-units --type=service --state=running 2>/dev/null | grep -i "$term"
            fi
            ;;
        cron)
            echo "[*] Searching cron jobs..."
            if [[ "$term" == "*" ]]; then
                grep -r . /etc/cron* /var/spool/cron* 2>/dev/null
            else
                grep -ri "$term" /etc/cron* /var/spool/cron* 2>/dev/null
            fi
            ;;
        perm)
            echo "[*] Searching permission anomalies..."
            if [[ "$term" == "*" ]]; then
                find / -type f -perm /002 2>/dev/null | head -100
            else
                find / -type f -iname "*$term*" -perm /002 2>/dev/null | head -100
            fi
            ;;
        history)
            echo "[*] Searching command history files..."
            hist_files=($(find /home /root -type f \( -name ".*_history" -o -name ".bash_history" -o -name ".zsh_history" -o -name ".sh_history" \) 2>/dev/null))
            if [[ "$term" == "*" ]]; then
                for f in "${hist_files[@]}"; do
                    echo "--- $f ---"
                    tail -20 "$f" 2>/dev/null
                done
            else
                for f in "${hist_files[@]}"; do
                    echo "--- $f ---"
                    grep -i "$term" "$f" 2>/dev/null
                done
            fi
            ;;
        process)
            echo "[*] Searching processes..."
            if [[ "$term" == "*" ]]; then
                echo "=== Process Tree ==="
                ps aux --forest
                echo ""
                echo "=== Process Executables ==="
                ls -la /proc/*/exe 2>/dev/null | head -50
                echo ""
                echo "=== Process Command Lines ==="
                for pid in $(ls /proc | grep -E '^[0-9]+$' | head -20); do
                    cmdline=$(cat /proc/$pid/cmdline 2>/dev/null | tr '\0' ' ')
                    if [[ -n "$cmdline" ]]; then
                        echo "PID $pid: $cmdline"
                    fi
                done
            else
                ps aux | grep -i "$term"
                ls -la /proc/*/exe 2>/dev/null | grep -i "$term"
                for pid in $(ls /proc | grep -E '^[0-9]+$'); do
                    cmdline=$(cat /proc/$pid/cmdline 2>/dev/null | tr '\0' ' ')
                    if echo "$cmdline" | grep -qi "$term"; then
                        echo "PID $pid: $cmdline"
                    fi
                done
            fi
            ;;
        suid)
            echo "[*] Searching SUID/SGID binaries..."
            if [[ "$term" == "*" ]]; then
                echo "=== SUID Binaries ==="
                find / -type f -perm -4000 2>/dev/null
                echo ""
                echo "=== SGID Binaries ==="
                find / -type f -perm -2000 2>/dev/null
            else
                echo "=== SUID Binaries matching '$term' ==="
                find / -type f -perm -4000 -iname "*$term*" 2>/dev/null
                echo ""
                echo "=== SGID Binaries matching '$term' ==="
                find / -type f -perm -2000 -iname "*$term*" 2>/dev/null
            fi
            ;;
        *)
            echo "${RED}Unknown artifact type.${NC}" ;;
    esac
}

# --- Log Search ---
log_search() {
    local artifact="$1"
    local term="$2"

    echo "[*] Searching logs from last 5 minutes..."
    case "$artifact" in
        file|dir|perm)
            if [[ "$term" == "*" ]]; then
                journalctl --since "5 minutes ago" 2>/dev/null | grep -E "CREATE|WRITE|open|chmod|chown"
            else
                journalctl --since "5 minutes ago" 2>/dev/null | grep -i "$term" | grep -E "CREATE|WRITE|open|chmod|chown"
            fi
            ;;
        user|group)
            if [[ "$term" == "*" ]]; then
                grep -E "useradd|groupadd|adduser|addgroup" /var/log/auth.log 2>/dev/null | tail -20
            else
                grep -i "$term" /var/log/auth.log 2>/dev/null | grep -E "useradd|groupadd|adduser|addgroup"
            fi
            ;;
        port)
            if [[ "$term" == "*" ]]; then
                grep -E "ACCEPT|bind|listen" /var/log/syslog 2>/dev/null | tail -20
            else
                grep -i "$term" /var/log/syslog 2>/dev/null | grep -E "ACCEPT|bind|listen"
            fi
            ;;
        service)
            if [[ "$term" == "*" ]]; then
                grep -E "systemd|service|Started|Starting|Created" /var/log/syslog 2>/dev/null | tail -20
            else
                grep -i "$term" /var/log/syslog 2>/dev/null | grep -E "systemd|service|Started|Starting|Created"
            fi
            ;;
        cron)
            if [[ "$term" == "*" ]]; then
                grep CRON /var/log/syslog 2>/dev/null | tail -20
            else
                grep -i "$term" /var/log/syslog 2>/dev/null | grep CRON
            fi
            ;;
        history)
            echo "[*] Searching recent shell and sudo activity..."
            if [[ "$term" == "*" ]]; then
                journalctl --since "5 minutes ago" 2>/dev/null | grep -E "TTY|sudo|bash"
                grep "COMMAND=" /var/log/sudo.log 2>/dev/null | tail -20
            else
                journalctl --since "5 minutes ago" 2>/dev/null | grep -i "$term" | grep -E "TTY|sudo|bash"
                grep -i "$term" /var/log/sudo.log 2>/dev/null
            fi
            ;;
        process)
            echo "[*] Searching process-related logs..."
            if [[ "$term" == "*" ]]; then
                journalctl --since "5 minutes ago" 2>/dev/null | grep -E "execve|fork|clone|Started|Stopping"
                grep -E "execve|fork" /var/log/audit/audit.log 2>/dev/null | tail -20
            else
                journalctl --since "5 minutes ago" 2>/dev/null | grep -i "$term" | grep -E "execve|fork|clone|Started|Stopping"
                grep -i "$term" /var/log/audit/audit.log 2>/dev/null | grep -E "execve|fork"
            fi
            ;;
        suid)
            echo "[*] Searching SUID/SGID execution logs..."
            if [[ "$term" == "*" ]]; then
                grep -E "setuid|setgid|capability" /var/log/audit/audit.log 2>/dev/null | tail -20
                journalctl --since "5 minutes ago" 2>/dev/null | grep -E "setuid|setgid"
            else
                grep -i "$term" /var/log/audit/audit.log 2>/dev/null | grep -E "setuid|setgid|capability"
                journalctl --since "5 minutes ago" 2>/dev/null | grep -i "$term" | grep -E "setuid|setgid"
            fi
            ;;
        *)
            if [[ "$term" == "*" ]]; then
                journalctl --since "5 minutes ago" 2>/dev/null
            else
                journalctl --since "5 minutes ago" 2>/dev/null | grep -i "$term"
            fi
            ;;
    esac
}

# --- Execute ---
if [[ "$mode" == "artifact" ]]; then
    artifact_search "$artifact" "$search_term"
elif [[ "$mode" == "log" ]]; then
    log_search "$artifact" "$search_term"
else
    show_usage
fi

echo -e "${GREEN}--------------------------------------${NC}"
echo -e "${GREEN} Hunt Complete${NC}"
echo -e "${GREEN}======================================${NC}"