# linux-hardening-audit

Script en Bash para revisar el estado de endurecimiento de un host Linux (probado en
Debian). Es **solo lectura**: no cambia ninguna configuración.

> Pensado para entregar evidencia en una revisión de configuración, no para explotar nada.

## Qué demuestra

- Que sé revisar un host Linux sin modificarlo y separar OK, aviso y fallo.
- Que conozco los controles reales: LUKS, AppArmor, auditd, AIDE, fail2ban, nftables y SSH.
- Que documento con evidencia y código de salida, no con impresiones.
- Que el script se puede ejecutar en un cliente sin riesgo: es de solo lectura.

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

## Estado

Probado en **Debian 13 (trixie)** en 2026. No sustituye una auditoría completa: es una primera
pasada de configuración.

## Límites

- No comprueba vulnerabilidades de aplicaciones ni parches de terceros.
- Las comprobaciones que requieren root se marcan como aviso si no se ejecuta con `sudo`.
- No modifica nada: la remediación se hace aparte y con autorización.

## Licencia

MIT.
