# Escenario 3: File Integrity Monitoring (FIM)

## Objetivo
Usar el módulo **syscheck** de Wazuh para detectar en tiempo real la creación, modificación y borrado de un archivo en un directorio vigilado, y ver qué evidencia queda en la alerta (hashes, permisos, diff).

## Entorno
- **Endpoint vigilado**: Kali, `192.168.56.20`, agente Wazuh (id 001).
- **Manager**: servidor Wazuh, `192.168.56.10`.
- **Directorio de prueba**: `/srv/fim-lab`.

## Configuración
En el agente (Kali) se hizo una copia de respaldo de `/var/ossec/etc/ossec.conf` y se agregó una línea dentro del bloque `<syscheck>`:

```xml
<directories realtime="yes" report_changes="yes" check_all="yes">/srv/fim-lab</directories>
```

| Atributo | Significado |
|---|---|
| `realtime="yes"` | Alerta al instante. Por defecto `syscheck` escanea cada 12 horas |
| `report_changes="yes"` | Guarda el diff de los archivos de texto |
| `check_all="yes"` | Controla hashes, tamaño, permisos, dueño y fecha de modificación |

Después se reinició el agente (`systemctl restart wazuh-agent`).

![Configuración de syscheck y agente activo](../docs/img/31-config-syscheck.png)

> Un primer `grep` sin `sudo` dio "Permiso denegado": `ossec.conf` solo lo lee root.

## Ataque simulado
Un atacante con acceso al sistema altera un archivo de configuración: se crea, se modifica el contenido y se borra.

```bash
echo "usuario=admin" | sudo tee /srv/fim-lab/config.txt
echo "usuario=admin_hackeado" | sudo tee /srv/fim-lab/config.txt
sudo rm /srv/fim-lab/config.txt
```

![Comandos ejecutados en Kali](../docs/img/32-comandos-fim.png)

## Resultados en el dashboard
En *Threat Hunting > Events*, con el filtro `rule.groups: syscheck`:

| Hora | Regla | Nivel | Descripción |
|---|---|---|---|
| 17:37:10 | 554 | 5 | File added to the system |
| 17:37:28 | 550 | 7 | Integrity checksum changed |
| 17:37:40 | 553 | 7 | File deleted |

Cada alerta llegó en el mismo instante de la acción, gracias al modo `realtime`.

![Alertas de FIM](../docs/img/33-alertas-fim.png)

### Detalle de la alerta 550 (modificación)
Campos clave del documento:

| Campo | Valor |
|---|---|
| `syscheck.path` | `/srv/fim-lab/config.txt` |
| `syscheck.event` | `modified` |
| `syscheck.mode` | `realtime` |
| `syscheck.changed_attributes` | size, mtime, md5, sha1, sha256 |
| `syscheck.size_before` / `after` | 14 / 23 bytes |
| `syscheck.md5_before` / `after` | `9403ffbc...` / `da397346...` |
| `syscheck.diff` | `< usuario=admin` / `> usuario=admin_hackeado` |
| `syscheck.uname_after` | `root` |
| `rule.mitre.id` | T1565.001 (Stored Data Manipulation), táctica Impact |

![Detalle de la alerta 550](../docs/img/34-detalle-modificacion.png)

## Mapeo MITRE ATT&CK
- **T1565.001 (Stored Data Manipulation)**, táctica Impact, asociada a la regla 550.

## Análisis y lecciones
- El FIM permite saber **qué** cambió, **cuándo**, **dónde** y **quién** (usuario `root`, vía `sudo`). Con `report_changes` se ve incluso el contenido exacto que se modificó.
- Los **hashes antes y después** sirven como evidencia forense de que el archivo fue alterado.
- Sin `realtime`, la detección tardaría hasta 12 horas: demasiado para un incidente real.
- En producción conviene vigilar rutas críticas (`/etc/passwd`, `/etc/shadow`, `/etc/ssh/sshd_config`, binarios en `/usr/bin`) y **excluir** rutas ruidosas (logs, temporales) para evitar falsos positivos.
- Un cambio detectado no es siempre un ataque: hay que contrastarlo con un cambio planificado (mantenimiento, actualizaciones) antes de escalar.

## Capturas
Todas en [`docs/img/`](../docs/img/): `31`, `32`, `33`, `34`.
