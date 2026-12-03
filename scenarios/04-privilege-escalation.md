# Escenario 4: escalada de privilegios (usuario nuevo y sudo)

## Objetivo
Simular una persistencia típica tras comprometer un equipo Linux: crear una cuenta local, agregarla al grupo `sudo` y usarla para ejecutar comandos como root. Comprobar qué detecta Wazuh y qué **no** detecta.

## Entorno
- **Endpoint**: Kali, `192.168.56.20`, agente Wazuh (id 001). Los logs llegan desde `journald`.
- **Manager**: servidor Wazuh, `192.168.56.10`.
- Se usó una cuenta de prueba con contraseña descartable (omitida en la documentación y tapada en la captura), borrada al final.

## Ataque simulado
```bash
sudo useradd -m -s /bin/bash soporte2
echo 'soporte2:<contraseña-de-prueba>' | sudo chpasswd
sudo usermod -aG sudo soporte2
su - soporte2
sudo id
sudo head -n 1 /etc/shadow
```

![Creación del usuario y su alta en el grupo sudo](../docs/img/41-comandos-escalada.png)

> En la captura, las líneas `sudo id`, `sudo head` y `exit` aparecen sin salida: se pegaron junto con `su` y quedaron como texto del prompt de contraseña. Se repitieron de a una, ya dentro de la sesión de `soporte2`.

La cuenta nueva ejecutó `sudo id` (`uid=0(root)`) y leyó `/etc/shadow`, con lo que la escalada quedó demostrada.

![soporte2 usando sudo como root](../docs/img/41b-sudo-soporte2.png)

## Resultados en el dashboard
En *Threat Hunting > Events*, con `rule.id: (5901 OR 5902 OR 5403)`:

| Hora | Regla | Nivel | Descripción |
|---|---|---|---|
| 17:43:01 | 5901 | 8 | New group added to the system |
| 17:43:01 | 5902 | 8 | New user added to the system |
| 17:45:16 | 5403 | 4 | First time user executed sudo |

Además, cada `sudo` generó una alerta **5402** (*Successful sudo to ROOT executed*, nivel 3).

![Alertas del escenario](../docs/img/42-alertas-escalada.png)

### Detalle de la alerta 5902
| Campo | Valor |
|---|---|
| `data.dstuser` | `soporte2` |
| `data.uid` / `data.gid` | 1001 / 1001 |
| `data.home` / `data.shell` | `/home/soporte2` / `/bin/bash` |
| `decoder.name` | `useradd` |
| `location` | `journald` |
| `rule.mitre.id` | T1136 (Create Account), táctica Persistence |

![Detalle de la alerta 5902](../docs/img/43-detalle-alerta.png)

> El `full_log` está en UTC (20:42:58) y el dashboard muestra hora local, UTC-3 (17:43).

## Hallazgo: una brecha de detección
El comando `usermod -aG sudo soporte2` (el paso que otorga los privilegios) **no generó ninguna alerta propia**. Wazuh avisó de que se creó el usuario y del primer uso de `sudo`, pero no de que la cuenta fue agregada al grupo `sudo`.

Cómo se podría cubrir:
- Una regla personalizada sobre los logs de `usermod`/`gpasswd` con el grupo `sudo`.
- Un FIM en `/etc/group` y `/etc/sudoers` (como en el [escenario 3](03-file-integrity-monitoring.md)).

## Limpieza
```bash
sudo userdel -r soporte2
getent passwd soporte2; echo "codigo: $?"   # 2 = el usuario ya no existe
```

`userdel` falla si el usuario tiene una sesión abierta: hay que salir primero. El aviso `mail spool not found` es inofensivo.

![Usuario eliminado](../docs/img/44-limpieza-usuario.png)

## Mapeo MITRE ATT&CK
- **T1136.001 (Create Account: Local Account)**, táctica Persistence (la alerta 5902 lo etiqueta como T1136).
- **T1548.003 (Sudo and Sudo Caching)**, táctica Privilege Escalation: uso de `sudo` desde la cuenta creada.
- **T1003.008 (/etc/passwd and /etc/shadow)**, Credential Access: lectura de `/etc/shadow`.

## Análisis y lecciones
- La creación de cuentas es una señal de **nivel 8**: en un SOC se verifica siempre contra un cambio autorizado (ticket, alta de personal).
- El primer `sudo` de un usuario (5403) es un indicador útil: una cuenta recién creada que ya pide privilegios merece revisión.
- Las alertas 5402 son de nivel bajo y muy frecuentes: sirven como contexto, no como alerta principal.
- **Detectar no es cubrir todo**: la ausencia de alerta al agregar un usuario a `sudo` es una brecha real y se documenta como mejora.
- Los eventos de la cuenta comprometida (qué comandos ejecutó) quedaron en los logs, lo que permite reconstruir la línea de tiempo del incidente.

## Capturas
Todas en [`docs/img/`](../docs/img/): `41`, `41b`, `42`, `43`, `44`.
