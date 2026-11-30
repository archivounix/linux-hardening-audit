# linux-hardening-audit

Script en Bash para revisar el estado de endurecimiento de un host Linux (probado en
Debian). Es **solo lectura**: no cambia ninguna configuración.

## Qué comprueba

| Bloque | Comprobaciones |
|---|---|
| Cifrado | Volúmenes LUKS presentes |
| Acceso y auditoría | AppArmor, auditd, AIDE, fail2ban |
| Red | nftables con reglas, configuración efectiva de SSH |
| Actualizaciones | `unattended-upgrades` y actualización automática de listas |
| Kernel | ASLR, SYN cookies, `kptr_restrict`, `dmesg_restrict` |
| Cuentas | Usuarios con UID 0 y cuentas sin contraseña |
| Puertos | Servicios en escucha |

## Uso

```bash
chmod +x audit.sh
./audit.sh            # informe con colores
./audit.sh --quiet    # sin cabeceras ni color
sudo ./audit.sh       # comprobaciones que requieren root (nftables, sshd, /etc/shadow)
```

Código de salida: `0` si no hay fallos, `1` si hay algún `FAIL`.

## Salida de ejemplo

```
[ OK ] Volúmenes LUKS: nvme0n1p3
[ OK ] AppArmor activo
[ OK ] auditd activo
[WARN] nftables: se necesita root para leer las reglas
...
Resumen: 9 OK · 4 avisos · 0 fallos
```

## Requisitos

Bash 4+, `systemctl`, `awk`, `lsblk` y, si están instalados, `nft`, `sshd`, `ss`, `aide`.
Las comprobaciones que necesitan privilegios se marcan como aviso si no se ejecuta como root.

## Licencia

MIT.
