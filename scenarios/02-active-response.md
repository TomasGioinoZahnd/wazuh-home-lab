# Escenario 2: Active Response (bloqueo automático de IP)

## Objetivo
Configurar **Active Response** en Wazuh para que bloquee automáticamente, con `iptables`, la IP que realiza fuerza bruta contra SSH, y comprobar que el bloqueo se levanta solo pasado un tiempo.

## Entorno
- **Atacante**: host Windows, `192.168.56.1` (PowerShell con el cliente OpenSSH).
- **Víctima**: Kali, `192.168.56.20`, con `sshd` activo y agente Wazuh (id 001).
- **Manager**: servidor Wazuh, `192.168.56.10`.

Se atacó desde el host y no desde el servidor Wazuh a propósito: el bloqueo se aplica en el agente (Kali) y, si hubiera bloqueado `192.168.56.10`, se habría cortado la comunicación entre el agente y el manager.

## Configuración
En el manager se agregó, al final de `/var/ossec/etc/ossec.conf` (previa copia de respaldo), este bloque:

```xml
<ossec_config>
  <active-response>
    <disabled>no</disabled>
    <command>firewall-drop</command>
    <location>local</location>
    <rules_id>5763,5712,2502</rules_id>
    <timeout>180</timeout>
  </active-response>
</ossec_config>
```

| Parámetro | Significado |
|---|---|
| `command` | `firewall-drop`: agrega una regla DROP en `iptables` para la IP de origen |
| `location` | `local`: se ejecuta en el agente que generó la alerta (Kali) |
| `rules_id` | Reglas que disparan la respuesta (fuerza bruta SSH) |
| `timeout` | 180 s: el bloqueo se retira solo |

Después se reinició el manager (`systemctl restart wazuh-manager`).

![Bloque de Active Response en ossec.conf](../docs/img/21-config-active-response.png)

![Manager activo tras el reinicio](../docs/img/21b-manager-active.png)

> El archivo trae un bloque `<active-response>` de ejemplo vacío (`active-response options here`), por eso `grep -c` cuenta dos. Solo el nuestro tiene efecto.

## Primer intento: sin bloqueo
Estado previo: `INPUT` sin reglas.

![iptables antes del ataque](../docs/img/22-iptables-antes.png)

Se lanzaron 12 intentos con un usuario inexistente:

```powershell
1..12 | ForEach-Object { ssh -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL usuarioinexistente@192.168.56.20 "exit" }
```

Resultado: 4 `Permission denied` y después `Connection reset`. **Wazuh no bloqueó nada**: `iptables` seguía vacío y `active-responses.log` no tenía entradas de `firewall-drop`.

![Primer intento: cortes de sshd, sin respuesta de Wazuh](../docs/img/23a-ataque-sin-bloqueo.png)

### Diagnóstico
1. **Regla equivocada.** Con un usuario inexistente, la regla que detecta la ráfaga es la **5712** ("sshd: brute force trying to get access to the system. Non existent user", nivel 10, 8 eventos en 120 s desde la misma IP). No estaba en `rules_id`; solo estaba la 5763, que cubre fallos de contraseña con usuario válido. Se agregó la 5712.
2. **sshd se protegía solo.** OpenSSH 10.x penaliza a la IP con varios fallos (`PerSourcePenalties`) y le resetea las conexiones antes de llegar al umbral de 8 eventos de Wazuh. En este laboratorio se desactivó con `PerSourcePenalties no` (**solo para el laboratorio: no hacerlo en producción**, porque es una protección útil contra fuerza bruta) en `/etc/ssh/sshd_config.d/99-lab.conf`, validando antes con `sshd -t`.

![rules_id corregido](../docs/img/21c-regla-5712.png)

## Segundo intento: bloqueo correcto
Se repitió el ataque con 20 intentos.

![Ataque: Permission denied y luego timeout](../docs/img/23-ataque-powershell.png)

Los intentos llegan a `sshd` (`Permission denied`) hasta que se supera el umbral; después la conexión da **timeout**, porque Kali descarta los paquetes de `192.168.56.1`.

En Kali aparece la regla DROP y el log de la respuesta activa:

![Regla DROP y log de firewall-drop](../docs/img/24-iptables-bloqueo.png)

El log muestra que `firewall-drop` se ejecutó por la alerta de la regla **5712** (nivel 10, T1110 Brute Force), con `srcip: 192.168.56.1` y el agente `kali`.

## Resultados en el dashboard
En *Threat Hunting > Events* se ve todo el ciclo:

| Hora | Regla | Descripción |
|---|---|---|
| 17:05:18 | 5710 | sshd: Attempt to login using a non-existent user (nivel 5, varias) |
| 17:05:20 | 651 | Host Blocked by firewall-drop Active Response |
| 17:08:22 | 652 | Host Unblocked by firewall-drop Active Response |

El desbloqueo llega unos 180 s después, tal como indica `timeout`.

![Alertas de Active Response](../docs/img/25-alertas-active-response.png)

![Overview con el pico de alertas](../docs/img/25a-overview-active-response.png)

Tras el desbloqueo, `iptables` vuelve a estar vacío:

![iptables después del timeout](../docs/img/26-iptables-desbloqueo.png)

## Mapeo MITRE ATT&CK
- **T1110 (Brute Force)**, táctica Credential Access, asociada a la regla 5712.
- **T1110.001 (Password Guessing)** y **T1021.004 (SSH)** en las alertas 5710.

## Análisis y lecciones
- Active Response reduce el tiempo de contención de **minutos (manual) a segundos**: el bloqueo (regla 651) quedó registrado a las 17:05:20, dos segundos después de los últimos intentos fallidos (17:05:18).
- **Elegir bien las reglas** es clave: una respuesta activa solo se dispara con las reglas que se listan. Con usuario inexistente era la 5712, no la 5763.
- Hay que **validar siempre** que el bloqueo funciona, mirando `iptables` y `active-responses.log`, y no solo que el servicio esté activo.
- Otros controles pueden interferir (aquí, las penalizaciones de OpenSSH) y falsear la prueba.
- El `timeout` evita bloqueos permanentes por falsos positivos, pero en producción conviene una **lista blanca** (`<white_list>`) para IPs críticas (administración, monitoreo) y revisar el riesgo de bloquear una IP compartida (NAT).
- Con `location local` el bloqueo solo protege al agente afectado; no es un bloqueo perimetral.

## Capturas
Todas en [`docs/img/`](../docs/img/): `21`, `21b`, `21c`, `22`, `23a`, `23`, `24`, `25`, `25a`, `26`.
