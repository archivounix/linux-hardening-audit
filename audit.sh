#!/usr/bin/env bash
# linux-hardening-audit — comprobación rápida del endurecimiento de un host Linux.
# Solo lectura: no modifica la configuración del sistema.
# Autor: Pablo Segovia Alcoceba · Licencia: MIT
set -uo pipefail

PASS=0
WARN=0
FAIL=0
QUIET=0
[[ "${1:-}" == "--quiet" ]] && QUIET=1

if [[ -t 1 && $QUIET -eq 0 ]]; then
    C_OK=$'\033[32m'; C_WARN=$'\033[33m'; C_FAIL=$'\033[31m'; C_OFF=$'\033[0m'
else
    C_OK=""; C_WARN=""; C_FAIL=""; C_OFF=""
fi

ok()   { PASS=$((PASS + 1)); printf '%s[ OK ]%s %s\n' "$C_OK" "$C_OFF" "$1"; }
warn() { WARN=$((WARN + 1)); printf '%s[WARN]%s %s\n' "$C_WARN" "$C_OFF" "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '%s[FAIL]%s %s\n' "$C_FAIL" "$C_OFF" "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }
# Busca primero en PATH y luego en /usr/sbin (fuera del PATH de usuario en Debian).
sbin() {
    command -v "$1" 2>/dev/null || {
        [[ -x "/usr/sbin/$1" ]] && echo "/usr/sbin/$1"
    }
}
section() { [[ $QUIET -eq 1 ]] || printf '\n== %s ==\n' "$1"; }

is_root=0
[[ $EUID -eq 0 ]] && is_root=1

[[ $QUIET -eq 1 ]] || echo "linux-hardening-audit · $(date -u +%Y-%m-%dT%H:%M:%SZ)"
if [[ -r /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    [[ $QUIET -eq 1 ]] || echo "Host: ${PRETTY_NAME:-desconocido} · kernel $(uname -r)"
fi

section "Cifrado"
if have lsblk; then
    luks=$(lsblk -o NAME,FSTYPE -rn 2>/dev/null | awk '$2=="crypto_LUKS"{print $1}')
    if [[ -n "$luks" ]]; then
        ok "Volúmenes LUKS: $(printf '%s' "$luks" | tr '\n' ' ')"
    else
        warn "No se detectan volúmenes LUKS"
    fi
else
    warn "lsblk no disponible; no se puede comprobar LUKS"
fi

section "Control de acceso y auditoría"
if [[ -d /sys/kernel/security/apparmor ]]; then
    ok "AppArmor activo"
else
    warn "AppArmor no activo"
fi

if systemctl is-active --quiet auditd 2>/dev/null; then
    ok "auditd activo"
else
    fail "auditd no está activo"
fi

if have aide; then
    if [[ $is_root -eq 1 ]]; then
        if compgen -G "/var/lib/aide/aide.db*" >/dev/null; then
            ok "AIDE con base de datos"
        else
            warn "AIDE instalado sin base de datos"
        fi
    else
        warn "AIDE: se necesita root para comprobar la base de datos"
    fi
else
    warn "AIDE no instalado"
fi

if systemctl is-active --quiet fail2ban 2>/dev/null; then
    ok "fail2ban activo"
else
    warn "fail2ban no activo"
fi

section "Red y cortafuegos"
NFT=$(sbin nft)
if [[ -n "$NFT" ]]; then
    if [[ $is_root -eq 1 ]]; then
        rules=$("$NFT" list ruleset 2>/dev/null || true)
        if [[ -n "$rules" ]]; then
            ok "nftables con reglas cargadas"
        else
            warn "nftables sin reglas cargadas"
        fi
    else
        warn "nftables: se necesita root para leer las reglas"
    fi
else
    warn "nft no disponible"
fi

SSHD=$(sbin sshd)
if [[ -n "$SSHD" ]]; then
    if [[ $is_root -eq 1 ]]; then
        cfg=$("$SSHD" -T 2>/dev/null || true)
        prl=$(awk '/^permitrootlogin /{print $2}' <<<"$cfg")
        pwa=$(awk '/^passwordauthentication /{print $2}' <<<"$cfg")
        if [[ "$prl" == "no" || "$prl" == "prohibit-password" ]]; then
            ok "SSH: PermitRootLogin=$prl"
        else
            warn "SSH: PermitRootLogin=${prl:-desconocido}"
        fi
        if [[ "$pwa" == "no" ]]; then
            ok "SSH: PasswordAuthentication=no"
        else
            warn "SSH: PasswordAuthentication=${pwa:-desconocido}"
        fi
    else
        warn "SSH: se necesita root para ejecutar sshd -T"
    fi
fi

section "Actualizaciones"
if systemctl is-enabled --quiet unattended-upgrades 2>/dev/null; then
    ok "unattended-upgrades habilitado"
else
    warn "unattended-upgrades no habilitado"
fi

if [[ -r /etc/apt/apt.conf.d/20auto-upgrades ]]; then
    if awk '/Update-Package-Lists/ && /"1"/{f=1} END{exit !f}' /etc/apt/apt.conf.d/20auto-upgrades; then
        ok "Actualización automática de listas activa"
    else
        warn "Actualización automática de listas desactivada"
    fi
fi

section "Kernel (sysctl)"
check_sysctl() {
    local key=$1 want=$2 value
    value=$(cat "/proc/sys/${1//./\/}" 2>/dev/null || echo "?")
    # Un valor igual o más restrictivo que el recomendado se considera correcto.
    if [[ "$value" =~ ^[0-9]+$ ]] && (( value >= want )); then
        ok "$key=$value"
    else
        warn "$key=$value (recomendado $want o superior)"
    fi
}
check_sysctl kernel.randomize_va_space 2
check_sysctl net.ipv4.tcp_syncookies 1
check_sysctl kernel.kptr_restrict 1
check_sysctl kernel.dmesg_restrict 1

section "Cuentas"
extra=$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd)
if [[ -z "$extra" ]]; then
    ok "Solo root tiene UID 0"
else
    fail "Usuarios con UID 0: $extra"
fi

if [[ $is_root -eq 1 && -r /etc/shadow ]]; then
    empt=$(awk -F: '$2==""{print $1}' /etc/shadow)
    if [[ -z "$empt" ]]; then
        ok "Sin contraseñas vacías"
    else
        fail "Cuentas sin contraseña: $empt"
    fi
else
    warn "Contraseñas vacías: se necesita root"
fi

section "Puertos en escucha"
if have ss; then
    if [[ $is_root -eq 1 ]]; then
        ss -tulpnH 2>/dev/null | awk '{print "       " $1 " " $5 " " $7}' | sort -u
    else
        ss -tulnH 2>/dev/null | awk '{print "       " $1 " " $5}' | sort -u
    fi
else
    warn "ss no disponible"
fi

printf '\nResumen: %d OK · %d avisos · %d fallos\n' "$PASS" "$WARN" "$FAIL"
[[ $FAIL -gt 0 ]] && exit 1
exit 0
