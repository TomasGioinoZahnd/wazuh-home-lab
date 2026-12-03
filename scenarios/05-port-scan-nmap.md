# Escenario 5: escaneo de puertos con nmap

## Objetivo
Escanear un endpoint con `nmap` y comprobar qué ve Wazuh. Wazuh es un HIDS: analiza **logs del equipo**, no el tráfico de red, así que un escaneo puede pasar inadvertido. El escenario documenta esa brecha y cómo cerrarla con una regla propia.

## Entorno
- **Atacante**: servidor Wazuh (`192.168.56.10`) con `nmap` 7.94 instalado (tiene salida a internet por NAT).
- **Víctima**: Kali (`192.168.56.20`), agente Wazuh (id 001).
- **Manager**: servidor Wazuh. El servidor atacante no está en las reglas de Active Response, así que no se bloqueó.

![nmap instalado y conectividad con Kali](../docs/img/51-nmap-instalado.png)

## Fase 1: escaneo SYN (`-sS`)
```bash
sudo nmap -sS -p 1-1000 192.168.56.20
```
Resultado: 3 puertos abiertos en 0,26 s (22 ssh, 80 http, 443 https).

![Escaneo SYN](../docs/img/52-nmap-sS.png)

Los puertos 80 y 443 no estaban previstos. Con `ss -tlnp` se vio que los abre `docker-proxy`: un contenedor Docker de otra práctica (una plataforma de inteligencia de amenazas) publicado en `0.0.0.0`.

![Procesos que escuchan en Kali](../docs/img/52b-puertos-kali.png)

### Qué detectó Wazuh: nada
Con `agent.name: kali`, entre las 17:53 y las 18:03 no hay ninguna alerta. Solo se registró el `sudo` del lado del atacante. Las filas de 18:03 y 18:04 son comandos propios de administración.

![Sin alertas del escaneo](../docs/img/53-eventos-sin-alerta.png)

## Fase 2: escaneo de servicios (`-sV`)
```bash
sudo nmap -sV -p 22,80,443 192.168.56.20
```
En 12,6 s identificó **OpenSSH 10.6p2 Debian** y **nginx**: información útil para buscar vulnerabilidades concretas.

![Escaneo de servicios](../docs/img/54-nmap-sV.png)

Tampoco hubo alertas: ni `sshd` ni nginx generaron algo que Wazuh considere sospechoso.

![Sin alertas del escaneo de servicios](../docs/img/55-alertas-sV.png)

| Escaneo | Resultado | Alerta de Wazuh |
|---|---|---|
| `-sS` (SYN, 1-1000) | Puertos 22, 80, 443 | Ninguna |
| `-sV` (servicios) | Versiones de OpenSSH y nginx | Ninguna |

## Fase 3: cerrar la brecha
La idea: que el firewall del endpoint deje constancia de cada conexión nueva y que Wazuh la convierta en alerta con reglas propias.

### 3.1 Registrar conexiones SYN en Kali
```bash
sudo iptables -I INPUT 1 -p tcp --syn -m limit --limit 100/second --limit-burst 200 -j LOG --log-prefix "LAB-PORTSCAN: "
```
El límite evita saturar los logs.

![Regla LOG en iptables](../docs/img/56-iptables-log.png)

El kernel registra cada intento con origen, destino y puerto:

![Registros del kernel durante el escaneo](../docs/img/57-journal-portscan.png)

### 3.2 Reglas propias en el manager
Se agregaron al final de `/var/ossec/etc/rules/local_rules.xml` (previa copia de respaldo):

```xml
<group name="local,portscan,">
  <rule id="100100" level="3">
    <if_sid>4100</if_sid>
    <match>LAB-PORTSCAN:</match>
    <description>Conexion TCP nueva registrada por el firewall (posible escaneo)</description>
  </rule>
  <rule id="100101" level="10" frequency="20" timeframe="10">
    <if_matched_sid>100100</if_matched_sid>
    <same_source_ip />
    <description>Posible escaneo de puertos: muchas conexiones SYN desde la misma IP en pocos segundos</description>
    <mitre>
      <id>T1046</id>
    </mitre>
  </rule>
</group>
```

- **100100** (nivel 3): reconoce cada registro del firewall.
- **100101** (nivel 10): dispara con 20 registros de la **misma IP** en 10 s, que es el patrón de un escaneo.

### Primer intento fallido
La primera versión de la regla 100100 no tenía `if_sid`. Con `wazuh-logtest` se vio que la línea se decodificaba bien (Wazuh ya trae un decoder para `iptables` y extrae `srcip` y `dstport`), pero la regla aplicada era la **4100** (*Firewall rules grouped*, nivel 0), no la propia. Wazuh se queda con la primera regla raíz que coincide, así que la 100100 nunca se evaluaba. La solución fue colgarla de la 4100 con `<if_sid>4100</if_sid>`.

Con la corrección, `wazuh-logtest` aplica la regla 100100 y avisa **Alert to be generated**:

![wazuh-logtest con la regla 100100](../docs/img/58-reglas-logtest.png)

## Resultado
Tras reiniciar el manager (`systemctl restart wazuh-manager`) se repitió el escaneo SYN:

![Reinicio y escaneo](../docs/img/59-reinicio-y-escaneo.png)

En *Threat Hunting > Events*, con `rule.id: (100100 OR 100101)`, aparecen unas 200 alertas 100100 (nivel 3) y una **100101** (nivel 10) a las 18:17:32.

![Alertas del escaneo](../docs/img/60-alertas-portscan.png)

Detalle de la alerta 100101: `agent.name: kali`, `rule.level: 10`, `rule.frequency: 20`, MITRE **T1046 (Network Service Discovery)**, táctica Discovery.

![Detalle de la alerta 100101](../docs/img/61-detalle-100101.png)

> Un escaneo de 1000 puertos generó unas 200 alertas y no 1000: es el `--limit-burst 200` de la regla de `iptables`, que corta el registro después de unos 200 paquetes seguidos.

## Mapeo MITRE ATT&CK
- **T1046 (Network Service Discovery)**, táctica Discovery: el escaneo de puertos y servicios.

## Análisis y lecciones
- **Wazuh no ve el tráfico de red por sí solo.** Un escaneo SYN no deja nada en los logs del equipo, y `-sV` tampoco dispara alertas de `sshd`.
- Un HIDS se complementa con **visibilidad de red**: en producción, un IDS como Suricata o Zeek, o los logs de un firewall perimetral. Aquí se simuló con registros de `iptables`.
- **Un decoder ya existente puede ganar la partida.** Antes de escribir una regla propia hay que probarla con `wazuh-logtest` y revisar qué regla se aplica realmente.
- Una regla de frecuencia con `same_source_ip` distingue un escaneo (una IP, muchas conexiones) del tráfico normal.
- **Ruido**: un solo escaneo genera cientos de alertas de nivel 3. En producción conviene ocultar la regla base del dashboard y alertar solo con la de frecuencia.
- **Falsos positivos**: los escáneres de vulnerabilidades autorizados (Nessus, OpenVAS) dispararían esta alerta. Hay que registrarlos en una lista blanca.
- **Hardening**: el escaneo reveló servicios expuestos en `0.0.0.0`; conviene publicar los contenedores solo en las interfaces necesarias.
- Las versiones expuestas (`-sV`) permiten a un atacante buscar CVEs concretos: ocultar o reducir los banners es una mejora.

## Capturas
Todas en [`docs/img/`](../docs/img/): `51`, `52`, `52b`, `53`, `54`, `55`, `56`, `57`, `58`, `59`, `60`, `61`.
