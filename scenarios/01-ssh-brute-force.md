# Escenario 1: Fuerza bruta SSH

## Objetivo
Generar intentos fallidos de autenticación SSH desde Kali contra el servidor Wazuh y comprobar cómo Wazuh los detecta, los clasifica y los mapea a MITRE ATT&CK.

## Entorno
- **Origen**: Kali, `192.168.56.20`
- **Objetivo**: servidor Wazuh (Ubuntu), `192.168.56.10`, SSH activo
- **Detección**: módulo `logcollector` del manager leyendo el log de autenticación

## Ejecución
Desde Kali se lanzaron 10 intentos contra un usuario inexistente:

```bash
for i in $(seq 1 10); do ssh -o StrictHostKeyChecking=no -o ConnectTimeout=2 usuariofalso@192.168.56.10 "exit"; done
```

## Resultados

En el *Overview* del dashboard durante el ataque:

| Métrica | Valor |
|---|---|
| Alertas totales | 530 (incluye línea base de escaneos iniciales) |
| Authentication failure | 19 |
| Authentication success | 10 |
| Alertas nivel 12 o superior | 0 |

Filtro aplicado en *Threat Hunting > Events*: `rule.groups: "authentication_failed"` → **18 hits**.

### Alerta analizada

| Campo | Valor |
|---|---|
| `rule.id` | 5710 |
| `rule.description` | sshd: Attempt to login using a non-existent user |
| `rule.level` | 5 |
| `rule.groups` | syslog, sshd, authentication_failed, invalid_login |
| `rule.firedtimes` | 14 |
| MITRE técnica | Password Guessing (T1110.001), SSH (T1021.004) |
| MITRE táctica | Credential Access, Lateral Movement |

Mapeos de cumplimiento asociados: PCI DSS 10.2.4 / 10.2.5 / 10.6.1, HIPAA 164.312.b, NIST 800-53 AU.14 / AC.7 / AU.6, GDPR IV_35.7.d / IV_32.2, TSC CC6.1 / CC6.8 / CC7.2 / CC7.3.

### Reglas disparadas en los 18 eventos filtrados

| Regla | Descripción | Nivel |
|---|---|---|
| 5710 | sshd: Attempt to login using a non-existent user | 5 |
| 5503 | PAM: User login failed | 5 |
| 2502 | syslog: User missed the password more than one time | 10 |

## Análisis
- Wazuh detectó el ataque en tiempo casi real y lo asoció a las técnicas T1110.001 y T1021.004.
- La regla 5710 salta por **usuario inexistente** y es de nivel medio (5). Con solo 10 intentos el nivel máximo fue **10** (regla 2502, varios fallos de contraseña), sin alcanzar el 12.
- Los 10 accesos exitosos corresponden a accesos legítimos al servidor durante el montaje del lab.
- Wazuh **detecta pero no bloquea** por defecto.

## Lecciones y mejoras
- Probar con un **usuario válido** y más intentos para ver si se dispara una regla de múltiples fallos y sube el nivel.
- Configurar **Active Response** para bloquear la IP de origen tras N fallos (escenario 2).
- Crear una **regla personalizada** que suba la severidad ante ráfagas de intentos.

## Capturas
- `docs/img/11-overview-fuerza-bruta-ssh.png`
- `docs/img/12-eventos-ssh-authentication-failed.png`

![Overview durante el ataque](../docs/img/11-overview-fuerza-bruta-ssh.png)

![Eventos de autenticación fallida](../docs/img/12-eventos-ssh-authentication-failed.png)

![Detalle de la alerta 5710](../docs/img/13-detalle-alerta-5710.png)

En el detalle de la alerta se confirma el origen del ataque: `data.srcip: 192.168.56.20` (Kali), `data.srcuser: usuariofalso`, y la línea original del log (`Failed password for invalid user usuariofalso from 192.168.56.20 ...`).
