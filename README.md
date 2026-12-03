# Wazuh Home Lab

Laboratorio personal de SIEM/XDR con **Wazuh** sobre VirtualBox, orientado a practicar detección y análisis de alertas como en un SOC nivel 1.

## Arquitectura

| Componente | Detalle |
|---|---|
| Hipervisor | VirtualBox (Windows 11, 8 hilos, 32 GB RAM) |
| Servidor Wazuh | Ubuntu Server 24.04 LTS, 3 vCPU, 8 GB RAM, 50 GB disco |
| Wazuh | 4.14.11, instalación all-in-one (manager + indexer + dashboard) |
| Endpoint / atacante | Kali Linux, 2 vCPU, agente Wazuh instalado |
| Red | Adaptador 1: NAT (internet). Adaptador 2: host-only `192.168.56.0/24` |

```
              Host Windows (VirtualBox)
   ┌─────────────────────────────────────────────┐
   │  Red host-only 192.168.56.0/24              │
   │                                             │
   │  Kali (agente)  ───────►  Wazuh server      │
   │  192.168.56.20            192.168.56.10     │
   │  atacante + endpoint      manager/indexer/  │
   │                           dashboard (443)   │
   └─────────────────────────────────────────────┘
```

## Escenarios

| # | Escenario | Técnica MITRE ATT&CK | Estado |
|---|---|---|---|
| 1 | [Fuerza bruta SSH](scenarios/01-ssh-brute-force.md) | T1110.001, T1021.004 | Hecho |
| 2 | [Active Response: bloqueo automático de IP](scenarios/02-active-response.md) | T1110 | Hecho |
| 3 | [File Integrity Monitoring](scenarios/03-file-integrity-monitoring.md) | T1565.001 | Hecho |
| 4 | [Escalada de privilegios (usuario nuevo y sudo)](scenarios/04-privilege-escalation.md) | T1136.001, T1548.003 | Hecho |
| 5 | [Escaneo de puertos con nmap](scenarios/05-port-scan-nmap.md) | T1046 | Hecho |

## Instalación resumida

1. Crear la VM Ubuntu Server 24.04 con dos adaptadores (NAT + host-only).
2. Asignar IP fija a la interfaz host-only (netplan) y actualizar el sistema.
3. Instalar Wazuh con el asistente oficial:
   ```bash
   curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh && sudo bash ./wazuh-install.sh -a
   ```
4. Entrar al dashboard en `https://192.168.56.10` (certificado autofirmado).
5. Instalar el agente en Kali desde *Deploy new agent* del dashboard.

## Problemas encontrados y soluciones

- **Ubuntu 26.04 no se usó**: es muy reciente y Wazuh puede no soportarla. Se usó la 24.04 LTS.
- **Kernel stall (`rcu detected stalls`) con 4 vCPU en VirtualBox**: se resolvió bajando a menos vCPU y cambiando la interfaz de paravirtualización a KVM.
- **Error `No API available to connect` en el dashboard** justo tras instalar: era transitorio, el manager aún terminaba de arrancar. Se solucionó recargando.
- **`wazuh-agent` no se puede instalar en el servidor**: conflicta con `wazuh-manager`. No hace falta, porque el manager ya monitorea el propio servidor.
- **Kali sin internet**: la interfaz NAT no tenía IP; se solucionó pidiendo DHCP y asignando IP fija a la host-only.
- **Kali perdió la IP fija tras reiniciar** (`eth1` tomó `192.168.56.101` por DHCP): se reinició el perfil con `nmcli con down/up hostonly`.
- **Active Response no bloqueaba**: faltaba la regla 5712 (usuario inexistente) en `rules_id` y `sshd` cortaba solo con `PerSourcePenalties`. Detalle en el [escenario 2](scenarios/02-active-response.md).

## Capturas
Están en [`docs/img/`](docs/img/).

## Aviso
Todas las pruebas se realizan en un entorno propio y aislado, solo con fines de aprendizaje.
