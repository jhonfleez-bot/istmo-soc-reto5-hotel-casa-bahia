# 1. Ficha Técnica y Control del Documento

Este documento consolida en una sola versión final la documentación técnica del Reto 5 y el informe de avance con sus evidencias (Capturas.zip y \_Fotos.zip). Describe la arquitectura final validada, la configuración de cada componente, las pruebas de extremo a extremo, la bitácora de incidencias y las acciones de hardening posteriores al laboratorio.

| **Parámetro**          | **Detalle**                                                                                                                                                                                      |
|------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Proyecto / Escenario   | Reto 5 – Defensa Perimetral, Decepción Activa y Orquestación SOAR ("Hotel Casa Bahía")                                                                                                           |
| Centro de Operaciones  | Istmo SOC                                                                                                                                                                                        |
| Institución Académica  | Instituto Técnico Superior Especializado (ITSE) – Escuela de Innovación Digital                                                                                                                  |
| Programa / Asignatura  | Técnico Superior en Ciberseguridad – EID1067 Técnicas de Seguridad Informática I (Enfoque Defensivo), Cuatrimestre III-2026                                                                      |
| Autor / Analista SOC   | Jonathan Rodriguez, Joncole Leon y Carlos Bernal (Equipo Azure Force)                                                                                                                                     |
| Entorno de Ejecución   | VMware Workstation: UBU-SOC (j0n4th4nR-VM), FortiGate-VM FGVMEVP5_YGXIW9C y Windows Server 2022 WIN-D6N5FO12O31                                                                                  |
| Fecha de Consolidación | 5 de diciembre de 2026                                                                                                                                                                           |
| Estado del Despliegue  | Validado de extremo a extremo (DMZ aislada, endpoint Windows, SIEM, inteligencia de amenazas, SOAR y Active Response)                                                                            |
| Evidencias             | Capturas.zip (342 archivos, 02-nov a 03-dic de 2026) y \_Fotos.zip (154 archivos del 05-dic de 2026). Se incorporan las figuras seleccionadas; claves de API, tokens y correos fueron ocultados. |

# 2. Resumen Ejecutivo y Objetivos Operacionales

El ejercicio de ciberdefensa perimetral del Reto 5 requirió el diseño, la implementación y la validación de una arquitectura defensiva en profundidad frente a los vectores de compromiso inicial dirigidos a la red corporativa del hotel. Los servicios públicos simulados se desacoplaron de la red operacional interna para mitigar el movimiento lateral post-explotación, mediante tecnologías de decepción (honeypot SSH Cowrie), monitoreo de endpoints Windows y orquestación automatizada de la respuesta ante incidentes.

Se cumplieron cinco objetivos operacionales y arquitectónicos:

> 1\) Aislamiento de la superficie de ataque (DMZ): Cowrie opera en una subred dedicada (172.16.10.0/24), separada de la LAN del SOC (10.0.10.0/24) mediante una política de denegación explícita en el FortiGate-VM.
>
> 2\) Publicación controlada sin pérdida de trazabilidad: el tráfico hostil externo entra por la interfaz WAN (port1, DHCP) y se redirige a la DMZ (port3) con un objeto Virtual IP (DNAT) y traducción de origen desactivada (nat disable), de modo que los artefactos forenses conservan la IP real del atacante.
>
> 3\) Monitoreo de servidores internos: el Windows Server 2022 (WIN-D6N5FO12O31, 10.0.10.15/24) reporta al Wazuh Manager (10.0.10.10) mediante el agente de Wazuh.
>
> 4\) Detección y enriquecimiento SIEM: ingesta en tiempo real de la telemetría JSON de Cowrie y de los logs de Windows en Wazuh 4.8.0, correlación contra la lista CDB ioc-atacantes y análisis de integridad de archivos (FIM/syscheck) integrado con la API de VirusTotal.
>
> 5\) Orquestación SOAR y respuesta activa: las alertas de severidad alta se envían a Shuffle SOAR para notificar por correo y el script fortigate-ban.py bloquea dinámicamente la IP agresora en el FortiGate.

# 3. Arquitectura de Red Final, Topología y Segmentación DMZ

## 3.1. Topología lógica y flujo de datos

La topología final separa tres zonas alrededor del FortiGate-VM: la WAN (puente Wi-Fi hacia la red física, desde donde ataca el host Windows 10.207.142.120), la LAN de gestión (VMnet1, 10.0.10.0/24) y la DMZ (segmento de LAN dmz-soc, 172.16.10.0/24). El host UBU-SOC participa en ambas zonas mediante dos interfaces: ens33 en la LAN y ens37 en la DMZ.

![Figura 1](../docs/arquitectura/figura-001-topologia-logica-final-del-laboratorio-wan-fortigate.png)

*Figura 1. Topología lógica final del laboratorio: WAN, FortiGate-VM, LAN de gestión y DMZ (la IP de port1 mostrada es la de la sesión del 5-dic; cambia con la red).*

## 3.2. Matriz de direccionamiento e interfaces

| **Nodo**               | **Interfaz**             | **Red VMware**          | **IP / Máscara**                                                         | **MAC**             | **Rol**                                           |
|------------------------|--------------------------|-------------------------|--------------------------------------------------------------------------|---------------------|---------------------------------------------------|
| FortiGate-VM           | port1 (Wan)              | En puente (automático)  | DHCP, variable según la red (10.207.142.247/24 en las pruebas del 5-dic) | 00:0c:29:5f:83:e0   | Interfaz externa expuesta                         |
| FortiGate-VM           | port2 (Lan)              | Sólo host (VMnet1)      | 10.0.10.1/24                                                             | 00:0c:29:5f:83:cc   | Puerta de enlace de la LAN de gestión             |
| FortiGate-VM           | port3 (DMZ-Cowrie)       | Segmento de LAN dmz-soc | 172.16.10.1/24                                                           | 00:0c:29:5f:83:d6   | Puerta de enlace de la DMZ                        |
| UBU-SOC                | ens33                    | Sólo host (VMnet1)      | 10.0.10.10/24                                                            | Asignada por VMware | SIEM Wazuh, dashboard y Shuffle SOAR              |
| UBU-SOC                | ens37                    | Segmento de LAN dmz-soc | 172.16.10.20/24                                                          | Asignada por VMware | Escucha exclusiva del honeypot Cowrie             |
| WIN-D6N5FO12O31        | Ethernet0 (Intel 82574L) | Sólo host (VMnet1)      | 10.0.10.15/24 (GW 10.0.10.1, DNS 8.8.8.8)                                | 00-0C-29-AF-70-61   | Servidor corporativo monitoreado con agente Wazuh |
| Contenedor Cowrie      | eth0 (red_dmz)           | Bridge Docker interno   | 172.19.0.2/16                                                            | Dinámica Docker     | Ejecución aislada del servicio SSH simulado       |
| Host Windows anfitrión | Wi-Fi físico             | Red física puenteada    | 10.207.142.120/24                                                        | Física del equipo   | Estación de simulación de ataques desde la WAN    |

La interfaz WAN (port1) obtiene su dirección por DHCP de la red puenteada a la que se conecta el equipo anfitrión, por lo que cambia cada vez que se cambia de red. En las evidencias aparecen, según la sesión, direcciones como 10.207.142.247, 192.168.100.122, 10.244.70.227 o 10.186.21.227. Esto no afecta la arquitectura: el Virtual IP se define con origen 0.0.0.0 (cualquier dirección de port1) y el atacante apunta a la IP que port1 tenga en ese momento. Los ejemplos y comandos de este documento usan la IP de la sesión de validación del 5 de diciembre (10.207.142.247).

## 3.3. Enrutamiento simétrico basado en políticas (PBR) en Ubuntu

UBU-SOC dispone de dos interfaces simultáneas: ens33, con la ruta por defecto original hacia 10.0.10.1, y ens37, conectada a la DMZ. Cuando el atacante (10.207.142.120) envía paquetes al honeypot en 172.16.10.20:2222, el FortiGate los reenvía conservando la IP de origen externa gracias a set nat disable. Sin una política de enrutamiento por origen, el kernel de Ubuntu respondería por la ruta por defecto de ens33 (10.0.10.1) y generaría enrutamiento asimétrico: el tráfico entra por port3 pero vuelve al firewall por port2, y la inspección con estado de FortiOS descarta esos paquetes. Para corregirlo se creó la regla PBR y una tabla secundaria (table 100):

> \# Regla de selección de tabla según la IP de origen
>
> ip rule show \| grep 172.16.10.20
>
> \# Salida: 100: from 172.16.10.20 lookup 100 proto static
>
> \# Ruta predeterminada de la tabla 100
>
> ip route show table 100
>
> \# Salida: default via 172.16.10.1 dev ens37 proto static metric 20101

## 3.4. Evidencias de red y segmentación

![Figura 2](../01-dmz-segmentacion/evidencias/figura-002-vmware-adaptador-de-red-2-de-ubu.png)

*Figura 2. VMware: adaptador de red 2 de UBU-SOC conectado al Segmento de LAN dmz-soc (corresponde a ens37).*

![Figura 3](../01-dmz-segmentacion/evidencias/figura-003-vmware-adaptador-de-red-3-de-fortigate.png)

*Figura 3. VMware: adaptador de red 3 de FortiGate-VM (port3) conectado al Segmento de LAN dmz-soc.*

![Figura 4](../01-dmz-segmentacion/evidencias/figura-004-ubu-soc-ping-a-10-0-10.png)

*Figura 4. UBU-SOC: ping a 10.0.10.1 y ping -I ens37 a 172.16.10.1, ambos con 0% de pérdida de paquetes.*

![Figura 5](../01-dmz-segmentacion/evidencias/figura-005-windows-server-2022-ipconfig-all-con-ipv4.png)

*Figura 5. Windows Server 2022: ipconfig /all con IPv4 10.0.10.15, puerta de enlace 10.0.10.1, DNS 8.8.8.8 y MAC 00-0C-29-AF-70-61.*

# 4. Configuración del Firewall Perimetral (FortiGate-VM)

## 4.1. Interfaces y consola

En el FortiGate-VM (FGVMEVP5_YGXIW9C) se estandarizó la salida de consola para evitar bloqueos por paginación en scripts interactivos y se delimitó la función de cada puerto:

> config system console
>
> set output standard
>
> end
>
> config system interface
>
> edit "port1"
>
> set vdom "root"
>
> set mode dhcp
>
> set allowaccess ping https ssh
>
> set type physical
>
> set role wan
>
> set snmp-index 1
>
> next
>
> edit "port2"
>
> set vdom "root"
>
> set ip 10.0.10.1 255.255.255.0
>
> set allowaccess ping https ssh http
>
> set type physical
>
> set role lan
>
> set snmp-index 2
>
> next
>
> edit "port3"
>
> set vdom "root"
>
> set ip 172.16.10.1 255.255.255.0
>
> set allowaccess ping
>
> set type physical
>
> set role dmz
>
> set alias "DMZ-Cowrie"
>
> set snmp-index 3
>
> next
>
> end

![Figura 6](../02-fortigate-publicacion/evidencias/figura-006-cli-de-fortigate-show-system-interface-port1.png)

*Figura 6. CLI de FortiGate: show system interface port1 (modo DHCP, alias Wan, rol wan).*

![Figura 7](../02-fortigate-publicacion/evidencias/figura-007-cli-de-fortigate-show-system-interface-port2.png)

*Figura 7. CLI de FortiGate: show system interface port2 (10.0.10.1/24, alias Lan, rol lan).*

![Figura 8](../02-fortigate-publicacion/evidencias/figura-008-cli-de-fortigate-show-system-interface-port3.png)

*Figura 8. CLI de FortiGate: show system interface port3 (172.16.10.1/24, alias DMZ-Cowrie, rol dmz).*

![Figura 9](../02-fortigate-publicacion/evidencias/figura-009-cli-de-fortigate-get-system-interface-physical.png)

*Figura 9. CLI de FortiGate: get system interface physical con port1 en 10.207.142.247/24 (DHCP), port2 en 10.0.10.1/24 y port3 en 172.16.10.1/24, todos en estado up.*

![Figura 10](../02-fortigate-publicacion/evidencias/figura-010-fortigate-gui-interfaces-dmz-cowrie-port3-172.png)

*Figura 10. FortiGate (GUI): interfaces DMZ-Cowrie (port3) 172.16.10.1/24, Lan (port2) 10.0.10.1/24 con PING, HTTPS, SSH y HTTP, y Wan (port1) 192.168.100.122/24; la dirección WAN depende de la red puenteada en que se ejecute el laboratorio.*

## 4.2. Objeto Virtual IP (DNAT) y políticas de seguridad

Para exponer el honeypot manteniendo contención estricta sobre la DMZ se definió una traducción de destino (VIP) y políticas que prohíben cualquier salto lateral hacia la LAN corporativa. Como la IP de port1 es dinámica (DHCP), el VIP usa extip 0.0.0.0, tal como se aprecia en la GUI, y no una dirección fija:

> config firewall vip
>
> edit "VIP-Ubuntu-Cowrie"
>
> set extip 0.0.0.0
>
> set extintf "port1"
>
> set portforward enable
>
> set mappedip "172.16.10.20"
>
> set extport 2222
>
> set mappedport 2222
>
> set protocol tcp
>
> next
>
> end
>
> config firewall policy
>
> edit 1
>
> set name "LAN-a-WAN"
>
> set srcintf "port2"
>
> set dstintf "port1"
>
> set action accept
>
> set srcaddr "all"
>
> set dstaddr "all"
>
> set schedule "always"
>
> set service "ALL"
>
> set nat enable
>
> next
>
> edit 2
>
> set name "WAN-a-DMZ-Cowrie"
>
> set srcintf "port1"
>
> set dstintf "port3"
>
> set action accept
>
> set srcaddr "all"
>
> set dstaddr "VIP-Ubuntu-Cowrie"
>
> set schedule "always"
>
> set service "ALL"
>
> set logtraffic all
>
> set nat disable
>
> next
>
> edit 3
>
> set name "DMZ-a-LAN-Deny"
>
> set srcintf "port3"
>
> set dstintf "port2"
>
> set action deny
>
> set srcaddr "all"
>
> set dstaddr "all"
>
> set schedule "always"
>
> set service "ALL"
>
> set logtraffic all
>
> next
>
> end

La configuración final se verifica en la GUI del FortiGate: el objeto Virtual IP redirige TCP/2222 hacia la DMZ y las tres políticas coinciden con las definidas arriba.

![Figura 11](../02-fortigate-publicacion/evidencias/figura-011-fortigate-gui-objeto-virtual-ip-vip-ubuntu.png)

*Figura 11. FortiGate (GUI): objeto Virtual IP VIP-Ubuntu-Cowrie en Wan (port1), TCP 2222 hacia 172.16.10.20:2222; Ubuntu_App se conserva de la línea base.*

![Figura 12](../02-fortigate-publicacion/evidencias/figura-012-fortigate-gui-politicas-dmz-a-lan-deny.png)

*Figura 12. FortiGate (GUI): políticas DMZ-a-LAN-Deny (3) de port3 a port2 con acción DENY, LAN-a-WAN (1) con NAT y WAN-a-DMZ-Cowrie (2) con VIP-Ubuntu-Cowrie, TCP-2222 y NAT desactivado.*

# 5. Despliegue y Aislamiento del Honeypot Cowrie en la DMZ

## 5.1. Archivo de orquestación (docker-compose.yml)

El honeypot de interacción media Cowrie se encapsuló en un contenedor Docker en /home/j0n4th4nR/laboratorio/cowrie. El mapeo de puertos se vinculó exclusivamente a la IP de la interfaz DMZ (172.16.10.20), de modo que el contenedor no escucha sobre la interfaz LAN (10.0.10.10):

> version: '3.8'
>
> services:
>
> cowrie:
>
> image: cowrie/cowrie:latest
>
> container_name: cowrie-honeypot
>
> restart: always
>
> ports:
>
> \- "172.16.10.20:2222:2222"
>
> environment:
>
> \- COWRIE_HONEYPOT_HOSTNAME=svr04
>
> \- COWRIE_TELNET_ENABLED=no
>
> \- COWRIE_SSH_LISTEN_PORT=2222
>
> volumes:
>
> \- ./logs:/cowrie/cowrie-git/var/log/cowrie
>
> \- ./downloads:/cowrie/cowrie-git/var/lib/cowrie/downloads
>
> \- ./etc:/cowrie/cowrie-git/etc
>
> networks:
>
> red_dmz:
>
> ipv4_address: 172.19.0.2
>
> networks:
>
> red_dmz:
>
> driver: bridge
>
> ipam:
>
> config:
>
> \- subnet: 172.19.0.0/16

## 5.2. Verificación del socket de escucha en la DMZ

La comprobación de sockets en el anfitrión confirma que Docker expone el SSH emulado solo por la interfaz del segmento desmilitarizado:

> ss -tln \| grep 2222
>
> \# Salida: LISTEN 0 4096 172.16.10.20:2222 0.0.0.0:\*

## 5.3. Evidencias del traslado a la DMZ

Antes del traslado, el puerto 2222 estaba publicado en la IP de la LAN. El cambio se aplicó reemplazando la dirección en docker-compose.yml y recreando el contenedor.

![Figura 13](../honeypot-cowrie/evidencias/figura-013-docker-compose-yml-previo-al-traslado-el.png)

*Figura 13. docker-compose.yml previo al traslado: el puerto 2222 se publicaba en 10.0.10.10.*

![Figura 14](../honeypot-cowrie/evidencias/figura-014-reemplazo-con-sed-de-10-0-10.png)

*Figura 14. Reemplazo con sed de "10.0.10.10:2222:2222" por "172.16.10.20:2222:2222"; "docker compose up -d" falla (unknown shorthand flag) y la tabla 100 ya contiene la ruta por defecto por ens37.*

![Figura 15](../honeypot-cowrie/evidencias/figura-015-docker-compose-up-d-contenedor-cowrie-honeypot.png)

*Figura 15. docker-compose up -d: contenedor cowrie-honeypot iniciado, socket escuchando en 172.16.10.20:2222 y regla "from 172.16.10.20 lookup 100".*

## 5.4. Despliegue inicial y mitigación previa del ruteo asimétrico

Esta subsección conserva el procedimiento del informe de avance, previo a la solución definitiva con PBR (sección 3.3). En esa etapa se mitigó el descarte de paquetes de retorno ajustando el filtro de ruta inversa del kernel.

Se desplegó el contenedor cowrie-honeypot en el directorio ~/laboratorio/cowrie con persistencia de logs en formato estructurado dentro de ~/laboratorio/cowrie/logs/cowrie.json.

![Figura 16](../honeypot-cowrie/evidencias/figura-016-contenedores-activos-en-ubu-soc-cowrie-honeypot.png)

*Figura 16. Contenedores activos en UBU-SOC: cowrie-honeypot (172.16.10.20:2222) y pila Wazuh 4.8.0.*

Debido a la presencia de múltiples adaptadores de red (ens33 y ens37) y al reenvío de puertos configurado en el firewall perimetral, se identificó la posibilidad de descartes de paquetes de retorno por validación estricta de ruta reversa. Para mitigar esta condición, se modificaron los parámetros del kernel de Linux aplicando rp_filter = 2 (modo laxo) en las interfaces involucradas:

sudo sysctl -w net.ipv4.conf.all.rp_filter=2

sudo sysctl -w net.ipv4.conf.ens33.rp_filter=2

sudo sysctl -w net.ipv4.conf.ens37.rp_filter=2



# 6. Implementación SIEM, Monitoreo de Endpoints e Inteligencia de Amenazas (Wazuh 4.8.0)

## 6.1. Arquitectura Wazuh

La arquitectura Wazuh v4.8.0 opera bajo el esquema Single-Node orquestado en ~/laboratorio/wazuh-docker/single-node, compuesta por:

- single-node-wazuh.manager-1: Motor de análisis y correlación.

- single-node-wazuh.indexer-1: Base de datos distribuida OpenSearch en el puerto 9200/tcp.

- single-node-wazuh.dashboard-1: Interfaz gráfica y visualización analítica.

## 6.2. Ingesta de la telemetría de Cowrie

Para asegurar la ingesta en el SIEM, se montó el archivo cowrie.json en volumen compartido hacia la ruta interna /var/ossec/logs/cowrie/cowrie.json del contenedor single-node-wazuh.manager-1. La consistencia del canal se auditó verificando la paridad exacta de líneas procesadas (142 registros en host y contenedor), ratificada mediante el registro del colector en /var/ossec/logs/ossec.log:

![Figura 17](../04-siem-wazuh/evidencias/figura-017-respaldo-de-docker-compose-yml-y-adicion.png)

*Figura 17. Respaldo de docker-compose.yml y adición del volumen de logs de Cowrie al servicio wazuh.manager; el primer intento con "docker compose" falla (unknown shorthand flag) y se usa docker-compose.*

![Figura 18](../04-siem-wazuh/evidencias/figura-018-recreacion-de-la-pila-wazuh-con-el.png)

*Figura 18. Recreación de la pila Wazuh con el nuevo volumen compartido (docker compose up -d).*

![Figura 19](../04-siem-wazuh/evidencias/figura-019-paridad-de-registros-cowrie-json-con-142.png)

*Figura 19. Paridad de registros: cowrie.json con 142 líneas en el host y en el contenedor; ossec.log registra primero el ERROR (1103) por archivo inexistente y luego el INFO (1950) "Analyzing file".*

wazuh-logcollector: INFO: (1950): Analyzing file: '/var/ossec/logs/cowrie/cowrie.json'

![Figura 20](../04-siem-wazuh/evidencias/figura-020-entrada-localfile-en-ossec-conf-y-confirmacion.png)

*Figura 20. Entrada localfile en ossec.conf y confirmación del colector wazuh-logcollector (evento 1950) sobre cowrie.json.*

## 6.3. Integración del agente Wazuh en Windows Server 2022 (WIN-D6N5FO12O31)

Dentro de la LAN (10.0.10.0/24), el servidor Windows Server 2022 (WIN-D6N5FO12O31, IP 10.0.10.15) se conecta al Wazuh Manager (10.0.10.10) mediante el agente de Wazuh (TCP 1514 para el envío cifrado de eventos y TCP 1515 para el registro de claves). La integración recopila la telemetría del Visor de Sucesos de Windows (Security, System, Application), la auditoría de procesos y el monitoreo de archivos críticos dentro del mismo panel de Istmo SOC.

![Figura 21](../03-endpoint-windows/evidencias/figura-021-wazuh-discover-evento-del-agente-001-win.png)

*Figura 21. Wazuh Discover: evento del agente 001 (WIN-D6N5FO12O31, 10.0.10.15) "Wazuh agent started" enviado al manager.*

![Figura 22](../03-endpoint-windows/evidencias/figura-022-wazuh-discover-evento-de-windows-16384-software.png)

*Figura 22. Wazuh Discover: evento de Windows 16384 (Software Protection Platform Service) del agente 10.0.10.15.*

![Figura 23](../03-endpoint-windows/evidencias/figura-023-wazuh-threat-hunting-el-panel-de-agentes.png)

*Figura 23. Wazuh Threat Hunting: el panel de agentes muestra WIN-D6N5FO12O31 y wazuh.manager con 23 alertas en la última hora.*

## 6.4. Taxonomía de reglas personalizadas

En /var/ossec/etc/rules/local_rules.xml se definieron reglas analíticas para correlacionar la telemetría de Cowrie y detectar binarios maliciosos. Los niveles corresponden a los definidos en el archivo de reglas y a las alertas observadas en el SIEM.

| **ID** | **Nivel** | **Descripción operacional**                                              | **MITRE ATT&CK**            | **Acción asociada**                         |
|--------|-----------|--------------------------------------------------------------------------|-----------------------------|---------------------------------------------|
| 100101 | 10        | Cowrie: inicio de sesión SSH (cowrie.login.success / failed)             | Credential Access – T1110   | Alerta SIEM + webhook Shuffle               |
| 100102 | 11        | Cowrie: comando ejecutado por el atacante (cowrie.command.input)         | Execution – T1059.004       | Alerta SIEM + webhook Shuffle               |
| 100103 | 12        | Cowrie: transferencia o descarga de artefactos (cowrie.session.file\_\*) | Command and Control – T1105 | Alerta SIEM + webhook Shuffle               |
| 100104 | 13        | CTI MATCH: IP atacante presente en la lista CDB ioc-atacantes            | Valid Accounts – T1078      | Alerta crítica + Shuffle + fortigate-ban.py |
| 87105  | 12        | VirusTotal: archivo malicioso detectado vía FIM (syscheck)               | Execution – T1203           | Alerta crítica + webhook Shuffle (correo)   |

En ~/laboratorio/wazuh-docker/rules/local_rules.xml (2.56 kB) se codificaron las reglas locales 100101 a 100104, vinculadas con las tácticas y técnicas de MITRE ATT&CK. Destaca la regla 100104 de severidad nivel 13 (*"Atacante en lista IOC detectado en Cowrie"*), diseñada para disparar las rutinas de respuesta inmediata. La integridad del servicio se validó mediante el reinicio controlado con /var/ossec/bin/wazuh-control restart, inicializando sin errores los demonios: wazuh-apid, wazuh-csyslogd, wazuh-dbd, wazuh-execd, wazuh-analysisd, wazuh-syscheckd, wazuh-remoted, wazuh-logcollector y wazuh-modulesd.

![Figura 24](../04-siem-wazuh/evidencias/figura-024-definicion-de-las-reglas-locales-de-cowrie.png)

*Figura 24. Definición de las reglas locales de Cowrie en local_rules.xml.*

![Figura 25](../04-siem-wazuh/evidencias/figura-025-copia-de-local-rules-xml-2-56.png)

*Figura 25. Copia de local_rules.xml (2.56 kB) al host y reinicio controlado con wazuh-control restart.*

![Figura 26](../04-siem-wazuh/evidencias/figura-026-alerts-json-alertas-de-cowrie-de-las.png)

*Figura 26. alerts.json: alertas de Cowrie de las reglas 100101 (inicio de sesión), 100102 (comando) y 100103 (subida de archivo) originadas en 10.51.54.144.*

![Figura 27](../04-siem-wazuh/evidencias/figura-027-wazuh-logtest-la-regla-100104-nivel-13.png)

*Figura 27. wazuh-logtest: la regla 100104 (nivel 13, CTI MATCH, MITRE T1078) se dispara para 10.51.54.144.*

## 6.5. Lista CDB de inteligencia de amenazas (ioc-atacantes)

Para la correlación con fuentes de inteligencia de amenazas (CTI), se generó la lista CDB /var/ossec/etc/lists/ioc-atacantes (82 bytes, permisos -rw-rw---- 1 root wazuh), registrando direcciones IP catalogadas como maliciosas para su cruce inmediato durante el parseo de eventos.

![Figura 28](../04-siem-wazuh/evidencias/figura-028-lista-cdb-var-ossec-etc-lists-ioc.png)

*Figura 28. Lista CDB /var/ossec/etc/lists/ioc-atacantes (10.51.54.144 y 185.220.101.1), permisos root:wazuh 660 y registro en ossec.conf; wazuh-makelists no existe en el contenedor.*

Estado final de la lista /var/ossec/etc/lists/ioc-atacantes:

> 10.51.54.144:Atacante_Kali_PC2_Confirmado
>
> 185.220.101.1:Nodo_Salida_Tor_AbuseIPDB
>
> 10.244.70.144:ssh-ioc

Durante las pruebas la IP del host Windows (10.207.142.120) se incorporó por error a la lista y provocó el aislamiento de la propia máquina de pruebas; se eliminó con sed y se validó la carga de la lista al reiniciar el manager, dado que el binario wazuh-makelists no existe en Wazuh 4.8.

![Figura 29](../04-siem-wazuh/evidencias/figura-029-limpieza-posterior-a-las-pruebas-eliminacion-de.png)

*Figura 29. Limpieza posterior a las pruebas: eliminación de dropper_test.exe y de la IP 10.207.142.120 de la lista; wazuh-makelists no existe y la lista final conserva tres entradas.*

![Figura 30](../04-siem-wazuh/evidencias/figura-030-wazuh-analysisd-t-advertencia-de-que-la.png)

*Figura 30. wazuh-analysisd -t: advertencia de que la lista etc/lists/ioc-atacantes no pudo cargarse y la regla 100104 se ignoraría, observada antes de restaurar la configuración y reiniciar el manager.*

## 6.6. Monitoreo de integridad de archivos (FIM) y VirusTotal

En /var/ossec/etc/ossec.conf se configuró la consulta automática a VirusTotal sobre los directorios que supervisa syscheck (la clave de API se omite por seguridad):

> \<ossec_config\>
>
> \<syscheck\>
>
> \<disabled\>no\</disabled\>
>
> \<frequency\>300\</frequency\>
>
> \<scan_on_start\>yes\</scan_on_start\>
>
> \<directories realtime="yes" check_all="yes"\>/var/vt-test\</directories\>
>
> \</syscheck\>
>
> \<integration\>
>
> \<name\>virustotal\</name\>
>
> \<api_key\>REDACTED_VT_API_KEY\</api_key\>
>
> \<group\>syscheck\</group\>
>
> \<alert_format\>json\</alert_format\>
>
> \</integration\>
>
> \</ossec_config\>

![Figura 31](../04-siem-wazuh/evidencias/figura-031-ossec-log-wazuh-integratord-habilita-las-integraciones.png)

*Figura 31. ossec.log: wazuh-integratord habilita las integraciones "shuffle" y "virustotal" tras reiniciar el manager.*

![Figura 32](../04-siem-wazuh/evidencias/figura-032-prueba-con-el-binario-eicar-dropper-test.png)

*Figura 32. Prueba con el binario EICAR (dropper_test.exe): hash MD5, escaneo forzado, registro de integración de VirusTotal y alerta JSON de la regla 87105 (nivel 12, 65 de 67 motores).*

![Figura 33](../04-siem-wazuh/evidencias/figura-033-wazuh-events-alerta-virustotal-alert-var-vt.png)

*Figura 33. Wazuh Events: alerta "VirusTotal: Alert - /var/vt-test/eicar.com - 65 engines detected this file" (regla 87105, nivel 12).*

# 7. Orquestación SOAR (Shuffle) y Respuesta Activa

## 7.1. Contención perimetral automatizada (fortigate-ban.py)

El módulo de contención activa ejecuta el script personalizado fortigate-ban.py cuando se dispara la regla de inteligencia de amenazas 100104. Wazuh-execd lo invoca y el script solicita al FortiGate el bloqueo de la IP origen con una vigencia de 300 segundos (5 minutos), equivalente a diagnose user banned-ip add \<IP_ORIGEN\> 300. La medida expulsa y bloquea el tráfico del atacante en la capa de red durante ese intervalo y se verifica con diagnose user banned-ip list. A continuación se documenta el desarrollo y el diagnóstico de la comunicación con la API del firewall.

Se programó el script /var/ossec/active-response/bin/fortigate-ban.py con permisos de ejecución asignados al grupo del servicio (chown root:wazuh, chmod 750), de modo que wazuh-execd pudiera invocarlo ante la activación de la regla 100104.

![Figura 34](../05-soar-respuesta-activa/evidencias/figura-034-creacion-del-script-fortigate-ban-py-en.png)

*Figura 34. Creación del script fortigate-ban.py en /var/ossec/active-response/bin (token redactado).*

![Figura 35](../05-soar-respuesta-activa/evidencias/figura-035-permisos-del-script-root-wazuh-modo-750.png)

*Figura 35. Permisos del script: root:wazuh, modo 750.*

![Figura 36](../05-soar-respuesta-activa/evidencias/figura-036-bloque-command-active-response-en-ossec-conf.png)

*Figura 36. Bloque command / active-response en ossec.conf para fortigate-ban.*

![Figura 37](../05-soar-respuesta-activa/evidencias/figura-037-reinicio-de-los-demonios-de-wazuh-tras.png)

*Figura 37. Reinicio de los demonios de Wazuh tras configurar la respuesta activa.*

El mecanismo fue sometido a pruebas de estrés simulando ataques desde la dirección IP 10.51.54.144, apuntando al endpoint de la API del firewall: https://10.0.10.1/api/v2/monitor/user/banned/add_users. Durante las pruebas de campo y la revisión de /var/ossec/logs/active-responses.log, se registraron las siguientes condiciones operativas:

- **Saturación por Concurrencia (HTTP 429 Too Many Requests):** Los intentos continuos de autenticación sobre Cowrie generaron múltiples activaciones en paralelo del script. Los archivos de bloqueo temporal (/tmp/fg_ban\_\*.lock) no impidieron la sobrecarga de solicitudes hacia el daemon web del FortiGate.

![Figura 38](../05-soar-respuesta-activa/evidencias/figura-038-active-responses-log-errores-http-429-y.png)

*Figura 38. active-responses.log: errores HTTP 429 y HTTP 403 al invocar la API del FortiGate para 10.51.54.144.*

- **Fallos de Autenticación (HTTP 401 Unauthorized y HTTP 403 Forbidden):** Al ejecutar llamadas de validación mediante curl -X POST, el parámetro access_token en URL fue rechazado por el firmware, determinando la necesidad de implementar el encabezado estructurado Authorization: Bearer \<token\> y delegar la lógica de contención en un motor SOAR intermedio para absorber ráfagas.

![Figura 39](../05-soar-respuesta-activa/evidencias/figura-039-llamada-de-validacion-con-curl-y-access.png)

*Figura 39. Llamada de validación con curl y access_token en URL: respuesta 401 Unauthorized (token redactado).*

![Figura 40](../05-soar-respuesta-activa/evidencias/figura-040-diagnose-user-banned-ip-list-en-fortigate.png)

*Figura 40. diagnose user banned-ip list en FortiGate: lista de IP baneadas vacía.*

## 7.2. Notificaciones automatizadas y canal alterno

Se desarrolló el integrador /var/ossec/integrations/custom-notify.py (chown root:wazuh, chmod 750), validado formalmente mediante python3 -m py_compile. El script estructura alertas formateadas bajo la plantilla del caso *"Alerta SOC - Hotel Casa Bahía"*, extrayendo: rule_id, level, description, src_ip, shasum y timestamp.

Durante las pruebas unitarias mediante la inyección del archivo /tmp/test_alert.json (regla 100104, IP 10.51.54.144), se evaluó el envío de alertas SMTP hacia smtp.gmail.com en los puertos 587 (STARTTLS) y 465 (SMTP_SSL). A pesar de comprobarse la correcta resolución de nombres en el contenedor (socket.getaddrinfo resolvió 192.178.219.109) y la admisión del tráfico en la política LAN-a-WAN (1), las conexiones sufrieron cortes directos por el proveedor de enlace (SMTPServerDisconnected: Connection unexpectedly closed). Como contingencia funcional, se configuró un canal de despacho vía Webhook HTTPS hacia **Formspree** (https://formspree.io/f/<FORMSPREE_ID> – proyecto *"Aviso Wazuh"*).

![Figura 41](../05-soar-respuesta-activa/evidencias/figura-041-parametros-smtp-del-integrador-custom-notify-py.png)

*Figura 41. Parámetros SMTP del integrador custom-notify.py (STARTTLS, puerto 587; correo redactado).*

![Figura 42](../05-soar-respuesta-activa/evidencias/figura-042-prueba-con-tmp-test-alert-json-smtpserverdisconnected.png)

*Figura 42. Prueba con /tmp/test_alert.json: SMTPServerDisconnected: Connection unexpectedly closed.*

![Figura 43](../05-soar-respuesta-activa/evidencias/figura-043-segundo-intento-con-smtp-ssl-puerto-465.png)

*Figura 43. Segundo intento con SMTP_SSL (puerto 465) con el mismo resultado.*

![Figura 44](../05-soar-respuesta-activa/evidencias/figura-044-resolucion-dns-de-smtp-gmail-com-desde.png)

*Figura 44. Resolución DNS de smtp.gmail.com desde el contenedor (192.178.219.109).*

![Figura 45](../05-soar-respuesta-activa/evidencias/figura-045-forward-traffic-en-fortigate-sesiones-de-ubu.png)

*Figura 45. Forward Traffic en FortiGate: sesiones de UBU-SOC (10.0.10.10) aceptadas por la política LAN-a-WAN (1).*

![Figura 46](../05-soar-respuesta-activa/evidencias/figura-046-endpoint-formspree-del-proyecto-aviso-wazuh-usado.png)

*Figura 46. Endpoint Formspree del proyecto "Aviso Wazuh" usado como canal alterno vía webhook HTTPS.*

## 7.3. Evaluación de n8n y retorno a Shuffle SOAR

Esta sección conserva el registro cronológico de la evaluación de alternativas de orquestación antes de adoptar Shuffle como solución final.

### 7.3.1. Saneamiento de recursos, despliegue inicial de Shuffle y evaluación de n8n

Para dar cabida a los componentes de orquestación, se sanearon imágenes y volúmenes residuales de prácticas anteriores (dozzle, dvwa, modsecurity, suricata) ejecutando sudo docker system prune -a --volumes -f. El proceso recuperó 996.4 MB, dejando la partición /dev/sda2 con 8.0 GB libres (79% de utilización).

![Figura 47](../05-soar-respuesta-activa/evidencias/figura-047-saneamiento-de-docker-996-4-mb-recuperados.png)

*Figura 47. Saneamiento de Docker: 996.4 MB recuperados y /dev/sda2 con 8.0 GB libres (79%).*

Posteriormente se inició el despliegue de **Shuffle SOAR** en ~/laboratorio/shuffle/Shuffle (sudo docker-compose up -d), aprovisionando las imágenes shuffle-orborus:latest, opensearchproject/opensearch:3.2.0, shuffle-security:latest y shuffle-frontend:latest. El despliegue generó un conflicto en el socket de escucha:

Bind for 0.0.0.0:9200 failed: port is already allocated

![Figura 48](../05-soar-respuesta-activa/evidencias/figura-048-despliegue-de-shuffle-error-bind-for-0.png)

*Figura 48. Despliegue de Shuffle: error "Bind for 0.0.0.0:9200 failed: port is already allocated".*



Este fallo evidenció la contienda entre la base de datos OpenSearch interna de Shuffle y el contenedor single-node-wazuh.indexer-1.

Previo a la resolución final, se evaluó preliminarmente la plataforma alterna n8n en ~/laboratorio/n8n. Se auditaron los recursos del sistema en UBU-SOC, reportando 5.1 GB disponibles en disco (87% de uso), 9.78 GB reclamables y 3.5 GiB de memoria RAM libre sobre 4.8 GiB totales con los cuatro contenedores principales operativos.

![Figura 49](../05-soar-respuesta-activa/evidencias/figura-049-recursos-en-ubu-soc-5-1-gb.png)

*Figura 49. Recursos en UBU-SOC: 5.1 GB libres en disco (87%), 9.78 GB reclamables y 3.5 GiB de RAM disponible.*

Al intentar descargar la imagen n8nio/n8n:latest, se detectaron errores de resolución externa, lo que motivó la fijación de DNS estáticos en /etc/systemd/resolved.conf.d/dns.conf (DNS=8.8.8.8 1.1.1.1). La comprobación con ping 8.8.8.8 retornó Destination Host Unreachable desde la IP local 10.0.10.10. La inspección mediante ip route && ip neigh confirmó que los gateways 10.0.10.1 (ens33) y 172.16.10.1 (ens37) se encontraban en estado FAILED, confirmando que el dispositivo perimetral FortiGate-VM se encontraba apagado o fuera de línea al momento exacto de este corte (02-dic-2026 09:27).

![Figura 50](../05-soar-respuesta-activa/evidencias/figura-050-fijacion-de-dns-estaticos-dns-conf-y.png)

*Figura 50. Fijación de DNS estáticos (dns.conf) y error de resolución al descargar n8nio/n8n:latest.*

![Figura 51](../05-soar-respuesta-activa/evidencias/figura-051-ping-a-8-8-8-8-desde.png)

*Figura 51. ping a 8.8.8.8 desde 10.0.10.10: Destination Host Unreachable (100% de pérdida).*

### 7.3.2. Diagnóstico y restablecimiento del enlace de enrutamiento

La inspección con ip route && ip neigh en UBU-SOC mostró los gateways 10.0.10.1 (ens33) y 172.16.10.1 (ens37) en estado FAILED, mientras que la ruta por defecto seguía apuntando a 10.0.10.1. Este resultado, junto con el ping a 8.8.8.8 sin respuesta, confirmó que FortiGate-VM estaba apagado. Tras encenderlo se recuperó la salida hacia Internet, comprobada por la llegada de los avisos hacia Formspree descritos en la sección 7.3.3. Más adelante, desde la CLI del firewall se ejecutó diagnose user banned-ip clear para dejar limpia la lista de IP bloqueadas antes de nuevas pruebas.

![Figura 52](../05-soar-respuesta-activa/evidencias/figura-052-ip-route-ip-neigh-en-ubu-soc.png)

*Figura 52. ip route && ip neigh en UBU-SOC: los gateways 10.0.10.1 (ens33) y 172.16.10.1 (ens37) aparecen en estado FAILED.*

![Figura 53](../05-soar-respuesta-activa/evidencias/figura-053-cli-de-fortigate-diagnose-user-banned-ip.png)

*Figura 53. CLI de FortiGate: diagnose user banned-ip clear y revisión de las interfaces físicas (get system interface physical).*

Con el firewall nuevamente en línea, la tabla de rutas y de vecinos de UBU-SOC muestra la puerta de enlace 10.0.10.1 (ens33) en estado REACHABLE y 172.16.10.1 (ens37) en STALE, sin entradas FAILED.

![Figura 54](../05-soar-respuesta-activa/evidencias/figura-054-ubu-soc-ip-route-ip-neigh-con.png)

*Figura 54. UBU-SOC: ip route && ip neigh con 10.0.10.1 REACHABLE y 172.16.10.1 STALE tras restablecer el FortiGate.*

### 7.3.3. Prueba de concepto con n8n: webhooks y transformación de datos

Se desplegó n8n en UBU-SOC (http://10.0.10.10:5678) y se construyó un flujo con un nodo Webhook (ruta /webhook/wazuh-alert), un nodo If que verifica que data.src_ip no esté vacío y un nodo HTTP Request hacia Formspree. La prueba con curl enviando una alerta simulada (regla 100103, nivel 12, IP 198.51.100.77) devolvió el mensaje "Workflow was started" y la ejecución se completó con éxito en 756 ms. El correo resultante llegó con el asunto "\[n8n SOAR\] Alerta IP 198.51.100.77 - Regla 100103", lo que validó la cadena de recepción y transformación.

![Figura 55](../05-soar-respuesta-activa/evidencias/figura-055-editor-de-n8n-en-http-10-0.png)

*Figura 55. Editor de n8n en http://10.0.10.10:5678: creación del flujo de trabajo.*

![Figura 56](../05-soar-respuesta-activa/evidencias/figura-056-nodo-webhook-de-n8n-con-las-url.png)

*Figura 56. Nodo Webhook de n8n con las URL de prueba y producción.*

![Figura 57](../05-soar-respuesta-activa/evidencias/figura-057-nodo-if-condicion-sobre-el-campo-data.png)

*Figura 57. Nodo If: condición sobre el campo data.src_ip del cuerpo recibido.*

![Figura 58](../05-soar-respuesta-activa/evidencias/figura-058-prueba-con-curl-contra-el-webhook-http.png)

*Figura 58. Prueba con curl contra el webhook: HTTP/1.1 200 OK (regla 100103, IP 198.51.100.77).*

![Figura 59](../05-soar-respuesta-activa/evidencias/figura-059-historial-de-ejecuciones-de-n8n-ejecucion-exitosa.png)

*Figura 59. Historial de ejecuciones de n8n: ejecución exitosa en 756 ms.*

![Figura 60](../05-soar-respuesta-activa/evidencias/figura-060-formspree-proyecto-aviso-wazuh-envio-n8n-soar.png)

*Figura 60. Formspree (proyecto "Aviso Wazuh"): envío "\[n8n SOAR\] Alerta IP 198.51.100.77 - Regla 100103".*

![Figura 61](../05-soar-respuesta-activa/evidencias/figura-061-recepcion-del-aviso-de-formspree-en-el.png)

*Figura 61. Recepción del aviso de Formspree en el correo móvil (dirección de destino ocultada).*

![Figura 62](../05-soar-respuesta-activa/evidencias/figura-062-flujo-n8n-webhook-nodo-if-y-http.png)

*Figura 62. Flujo n8n: Webhook, nodo If y HTTP Request hacia Formspree.*

Posteriormente se añadió un segundo nodo HTTP Request para invocar la API de FortiOS (POST a /api/v2/monitor/user/banned/add_users con encabezado Authorization: Bearer y un cuerpo JSON con ip_addresses tomado de data.src_ip). La ejecución \#9 falló con el error "Invalid URL" por una URL mal formada en el nodo del FortiGate, que se corrigió; la ejecución \#10 ("Prueba 5") finalizó con éxito en 512 ms. Una prueba posterior (#25, "Prueba 7") terminó en error tras 5.028 s.

![Figura 63](../05-soar-respuesta-activa/evidencias/figura-063-flujo-n8n-con-dos-nodos-http-request.png)

*Figura 63. Flujo n8n con dos nodos HTTP Request: Formspree y FortiGate.*

![Figura 64](../05-soar-respuesta-activa/evidencias/figura-064-ejecucion-10-prueba-5-exito-en-512.png)

*Figura 64. Ejecución \#10 ("Prueba 5"): éxito en 512 ms con respuesta de FortiOS status success (HTTP 200, action add_users).*

![Figura 65](../05-soar-respuesta-activa/evidencias/figura-065-ejecucion-25-prueba-7-error-en-http.png)

*Figura 65. Ejecución \#25 ("Prueba 7"): error en HTTP Request1, "The DNS server returned an error, perhaps the server is offline".*

### 7.3.4. Integración con Wazuh y verificación de la respuesta activa

En paralelo se auditó la configuración de Wazuh. El registro active-responses.log mostró eventos BLOQUEO EXITOSO en FortiGate para la IP atacante, lo que confirma que el script fortigate-ban.py, ya con encabezado Authorization: Bearer, lograba comunicarse con la API del firewall. Al registrar un integrador personalizado se obtuvo en ossec.log el error "Unable to enable integration for: custom-n8n. File not found inside integrations", y más tarde el demonio integratord informó la habilitación de la integración.

![Figura 66](../05-soar-respuesta-activa/evidencias/figura-066-active-responses-log-eventos-bloqueo-exitoso-en.png)

*Figura 66. active-responses.log: eventos "BLOQUEO EXITOSO en FortiGate" para la IP atacante.*

![Figura 67](../05-soar-respuesta-activa/evidencias/figura-067-ossec-log-wazuh-integratord-no-encuentra-custom.png)

*Figura 67. ossec.log: wazuh-integratord no encuentra custom-n8n y curl desde el contenedor al webhook de n8n devuelve HTTP 404.*

![Figura 68](../05-soar-respuesta-activa/evidencias/figura-068-ossec-log-mensajes-de-wazuh-integratord-sobre.png)

*Figura 68. ossec.log: mensajes de wazuh-integratord sobre la integración custom-n8n.*

![Figura 69](../05-soar-respuesta-activa/evidencias/figura-069-wazuh-threat-hunting-94-alertas-con-rule.png)

*Figura 69. Wazuh Threat Hunting: 94 alertas con rule.level \>= 10; el listado incluye cowrie.session.file_upload de eicar.com.txt.*

![Figura 70](../05-soar-respuesta-activa/evidencias/figura-070-kali-linux-creacion-del-archivo-eicar-y.png)

*Figura 70. Kali Linux: creación del archivo EICAR y transferencia por scp al puerto 2222 del honeypot (10.244.70.227); Cowrie responde "Operation unsupported".*

### 7.3.5. Decisión arquitectónica: descarte de n8n y retorno a Shuffle SOAR

Tras el análisis comparativo funcional se desestimó n8n y se retornó a Shuffle SOAR como solución nativa para flujos SecOps. Se movió el archivo de la integración personalizada a una copia de respaldo, se detuvo y eliminó el contenedor n8n-soar y se retomó el despliegue de Shuffle SOAR. Al reiniciarlo, la partición raíz llegó al 100 %, por lo que se depuraron imágenes con docker image prune -a -f; además se resolvió el conflicto del puerto 9200/tcp remapeando el puerto publicado de OpenSearch de Shuffle a 9201 (sed sobre docker-compose.yml). Tras ello la pila levantó y la interfaz web de Shuffle quedó disponible en http://10.0.10.10.

![Figura 71](../05-soar-respuesta-activa/evidencias/figura-071-respaldo-de-custom-n8n-py-fuera-de.png)

*Figura 71. Respaldo de custom-n8n.py fuera de integrations y reinicio; analysisd advierte que la lista ioc-atacantes no se pudo cargar y la regla 100104 se ignora.*

![Figura 72](../05-soar-respuesta-activa/evidencias/figura-072-detencion-y-eliminacion-del-contenedor-n8n-soar.png)

*Figura 72. Detención y eliminación del contenedor n8n-soar y revisión de memoria libre.*

![Figura 73](../05-soar-respuesta-activa/evidencias/figura-073-revision-de-la-definicion-del-servicio-shuffle.png)

*Figura 73. Revisión de la definición del servicio shuffle-opensearch y sus opciones de memoria Java en docker-compose.yml.*

![Figura 74](../05-soar-respuesta-activa/evidencias/figura-074-particion-dev-sda2-40-gb-al-100.png)

*Figura 74. Partición /dev/sda2 (40 GB) al 100 % de uso durante el despliegue de Shuffle (port is already allocated).*

![Figura 75](../05-soar-respuesta-activa/evidencias/figura-075-docker-system-df-13-25-gb-reclamables.png)

*Figura 75. docker system df: 13.25 GB reclamables en imágenes.*

![Figura 76](../05-soar-respuesta-activa/evidencias/figura-076-docker-image-prune-a-f-563-6.png)

*Figura 76. docker image prune -a -f: 563.6 MB recuperados.*

![Figura 77](../05-soar-respuesta-activa/evidencias/figura-077-remapeo-del-puerto-9200-9200-a-9201.png)

*Figura 77. Remapeo del puerto 9200:9200 a 9201:9200 en docker-compose.yml y nuevo docker-compose up -d.*

![Figura 78](../05-soar-respuesta-activa/evidencias/figura-078-interfaz-web-de-shuffle-puerto-3001-lista.png)

*Figura 78. Interfaz web de Shuffle (puerto 3001): lista de workflows vacía en la organización.*

![Figura 79](../05-soar-respuesta-activa/evidencias/figura-079-df-h-44-gb-totales-8-4.png)

*Figura 79. df -h /: 44 GB totales, 8.4 GB libres (80 %) en UBU-SOC.*

## 7.4. Shuffle SOAR: playbook, integración con Wazuh y contención

Las alertas de Wazuh se propagan a Shuffle mediante solicitudes HTTP POST. En ossec.conf se declaró el conector (el identificador del webhook se omite por seguridad):

> \<integration\>
>
> \<name\>custom-shuffle\</name\>
>
> \<hook_url\>http://10.0.10.10:3001/api/v1/hooks/webhook\_\<ID\>\</hook_url\>
>
> \<level\>10\</level\>
>
> \<rule_id\>100101,100102,100103,100104,87105\</rule_id\>
>
> \<alert_format\>json\</alert_format\>
>
> \</integration\>

El workflow "Wazuh-shufle" procesa el cuerpo JSON entrante, extrae severidad, ID de regla, comando ejecutado o veredicto de malware, estructura una plantilla HTML y la remite por SMTP al buzón de supervisión analítica. Los apartados siguientes documentan su puesta en marcha.

![Figura 80](../05-soar-respuesta-activa/evidencias/figura-080-shuffle-workflow-wazuh-shufle-soar-con-los.png)

*Figura 80. Shuffle: workflow "Wazuh-shufle-soar" con los nodos Webhook 1, Http 1 y el nodo de correo electrónico.*

### 7.4.1. Estabilización de la pila de orquestación

Al ejecutar el flujo en Shuffle, los contenedores de ejecución no se desplegaban correctamente. La revisión de los registros de shuffle-orborus mostró intentos de desplegar el worker en modo swarm. Se creó la red shuffle_swarm_executions, se reinició orborus y finalmente se dejó vacío el parámetro SHUFFLE_SWARM_CONFIG en docker-compose.yml y .env, recreando los servicios orborus y backend. Tras ello el webhook pasó a estado running.

![Figura 81](../05-soar-respuesta-activa/evidencias/figura-081-kali-linux-ssh-al-honeypot-10-244.png)

*Figura 81. Kali Linux: ssh al honeypot (10.244.70.227:2222) con whoami y direccionamiento del atacante (eth0 10.244.70.144/24).*

![Figura 82](../05-soar-respuesta-activa/evidencias/figura-082-contenedores-shuffle-backend-y-shuffle-orborus-y.png)

*Figura 82. Contenedores shuffle-backend y shuffle-orborus y registros de orborus.*

![Figura 83](../05-soar-respuesta-activa/evidencias/figura-083-registros-de-orborus-despliegue-del-worker-ghcr.png)

*Figura 83. Registros de orborus: despliegue del worker ghcr.io/shuffle/shuffle-worker en modo swarm.*

![Figura 84](../05-soar-respuesta-activa/evidencias/figura-084-ajuste-de-shuffle-swarm-config-en-docker.png)

*Figura 84. Ajuste de SHUFFLE_SWARM_CONFIG en docker-compose.yml y .env.*

![Figura 85](../05-soar-respuesta-activa/evidencias/figura-085-flujo-wazuh-shuffle-soar-nodo-webhook-en.png)

*Figura 85. Flujo "Wazuh-shuffle-soar": nodo Webhook en estado running.*

### 7.4.2. Playbook de contención en Shuffle

El playbook "Wazuh-shuffle-soar" se compone de tres elementos: un nodo Webhook que recibe la alerta enviada por Wazuh, un nodo HTTP que realiza el POST autenticado hacia https://10.0.10.1/api/v2/monitor/user/banned/add_users con un cuerpo JSON que toma la IP desde \$exec.data.src_ip y una expiración de 300 segundos, y un nodo de correo SMTP que notifica el evento. Las pruebas manuales con alertas simuladas (regla 100101, nivel 10) se ejecutaron y el flujo quedó en estado FINISHED; algunas ejecuciones devolvieron HTTP 400 desde FortiOS en el nodo HTTP, hallazgo que se contrastó con la lista de bloqueo del firewall (sección 7.4.4).

![Figura 86](../05-soar-respuesta-activa/evidencias/figura-086-configuracion-del-nodo-http-en-shuffle-post.png)

*Figura 86. Configuración del nodo HTTP en Shuffle: POST a la API de FortiOS con ip_addresses tomado de \$exec.data.src_ip.*

![Figura 87](../05-soar-respuesta-activa/evidencias/figura-087-ejecucion-executing-del-playbook-con-src-ip.png)

*Figura 87. Ejecución EXECUTING del playbook con src_ip 10.244.70.144 y regla 100101.*

![Figura 88](../05-soar-respuesta-activa/evidencias/figura-088-ejecucion-finished-del-playbook-nodos-webhook-1.png)

*Figura 88. Ejecución FINISHED del playbook: nodos Webhook 1 y Http 1.*

![Figura 89](../05-soar-respuesta-activa/evidencias/figura-089-resultado-del-nodo-http-1-respuesta-de.png)

*Figura 89. Resultado del nodo HTTP 1: respuesta de FortiOS con http_status 400 en una de las pruebas.*

### 7.4.3. Integración de Wazuh con Shuffle

En Wazuh se añadió el bloque \<integration\> de Shuffle en ossec.conf, se reinició el servicio con wazuh-control restart y se verificó en ossec.log la actividad de wazuh-integratord. A partir de ese momento las alertas de las reglas 100101 a 100104 generadas por Cowrie dispararon ejecuciones del playbook con origen webhook; el título de la alerta recibida por Shuffle fue "Cowrie Honeypot: Actividad de inicio de sesión SSH desde \<IP\> (usuario: root)". Las alertas generadas (por ejemplo, la regla 100102 con el comando whoami ejecutado por el atacante en la sesión SSH) se observan en alerts.json y en Security Alerts.

![Figura 90](../05-soar-respuesta-activa/evidencias/figura-090-reinicio-de-wazuh-y-verificacion-de-wazuh.png)

*Figura 90. Reinicio de Wazuh y verificación de wazuh-integratord tras añadir la integración con Shuffle.*

![Figura 91](../05-soar-respuesta-activa/evidencias/figura-091-ossec-log-eventos-de-wazuh-integratord-asociados.png)

*Figura 91. ossec.log: eventos de wazuh-integratord asociados a la integración con Shuffle.*

![Figura 92](../05-soar-respuesta-activa/evidencias/figura-092-alerts-json-alertas-de-las-reglas-100101.png)

*Figura 92. alerts.json: alertas de las reglas 100101 y 100102 con el comando whoami ejecutado por el atacante.*

![Figura 93](../05-soar-respuesta-activa/evidencias/figura-093-wazuh-security-alerts-regla-100102-t1059-004.png)

*Figura 93. Wazuh Security Alerts: regla 100102 (T1059.004, nivel 11) y 100101 (T1110, nivel 10) desde 10.244.70.144.*

![Figura 94](../05-soar-respuesta-activa/evidencias/figura-094-wazuh-security-alerts-del-03-dic-reglas.png)

*Figura 94. Wazuh Security Alerts del 03-dic: reglas 100101 y 100102 desde 10.207.142.144 y evento 502 (Wazuh server started).*

![Figura 95](../05-soar-respuesta-activa/evidencias/figura-095-ejecucion-del-playbook-con-origen-webhook-titulo.png)

*Figura 95. Ejecución del playbook con origen webhook: título y rule_id 100101 recibidos desde Wazuh.*

### 7.4.4. Contención en FortiGate y notificación al analista

Se configuró el nodo de correo SMTP del playbook con asunto "Alerta SOAR Wazuh - Regla \<ID\>" y cuerpo con regla, detalle y hora del evento. En la ejecución final el nodo HTTP respondió y el nodo de correo reportó éxito. La verificación directa en el firewall mediante diagnose user banned-ip list mostró la IP atacante 192.168.100.120 bloqueada con causa "Administrative" y una vigencia de cinco minutos, y en el teléfono móvil se recibió el correo "Alerta SOAR Wazuh - Regla 100102" con el detalle del comando whoami ejecutado desde esa IP, cerrando el ciclo del incidente.

![Figura 96](../05-soar-respuesta-activa/evidencias/figura-096-configuracion-del-nodo-de-correo-asunto-alerta.png)

*Figura 96. Configuración del nodo de correo: asunto "Alerta SOAR Wazuh - Regla \$exec.rule" y cuerpo del mensaje.*

![Figura 97](../05-soar-respuesta-activa/evidencias/figura-097-ejecucion-final-nodo-http-y-nodo-email.png)

*Figura 97. Ejecución final: nodo HTTP y nodo email_1 con "Email sent" (destinatario ocultado).*

![Figura 98](../05-soar-respuesta-activa/evidencias/figura-098-fortigate-diagnose-user-banned-ip-list-con.png)

*Figura 98. FortiGate: diagnose user banned-ip list con la IP 192.168.100.120 bloqueada (causa Administrative, 5 minutos).*

![Figura 99](../05-soar-respuesta-activa/evidencias/figura-099-notificacion-movil-alerta-soar-wazuh-regla-100102.png)

*Figura 99. Notificación móvil "Alerta SOAR Wazuh - Regla 100102" recibida en Gmail.*

## 7.5. Mantenimiento del almacenamiento de UBU-SOC

Durante las pruebas el disco raíz volvió a saturarse (100 %). Se identificó que /var concentraba la mayor parte del uso, se purgaron imágenes, se truncaron registros de /var/log y los logs JSON de los contenedores y se ejecutó docker volume prune -f; tras estas depuraciones la utilización bajó al 76 % y se reinició shuffle-opensearch para confirmar la estabilidad del servicio.

![Figura 100](../05-soar-respuesta-activa/evidencias/figura-100-docker-image-prune-213-1-mb-recuperados.png)

*Figura 100. docker image prune: 213.1 MB recuperados y vacuum de journals (0 B); el disco continúa al 100 %.*

![Figura 101](../05-soar-respuesta-activa/evidencias/figura-101-df-h-dev-sda2-al-100-y.png)

*Figura 101. df -h: /dev/sda2 al 100 % y listado de mayores consumos de espacio.*

![Figura 102](../05-soar-respuesta-activa/evidencias/figura-102-truncate-de-logs-en-var-log-y.png)

*Figura 102. truncate de logs en /var/log y docker volume prune -f: 0 B recuperados; el disco sigue al 100 %.*

![Figura 103](../05-soar-respuesta-activa/evidencias/figura-103-truncado-de-los-logs-json-de-contenedores.png)

*Figura 103. Truncado de los logs JSON de contenedores y docker system df; /dev/sda2 aún al 100 % (227 MB libres).*

![Figura 104](../05-soar-respuesta-activa/evidencias/figura-104-df-h-tras-la-limpieza-dev-sda2.png)

*Figura 104. df -h tras la limpieza: /dev/sda2 al 76 % de uso.*

![Figura 105](../05-soar-respuesta-activa/evidencias/figura-105-reinicio-de-shuffle-opensearch-y-verificacion-del.png)

*Figura 105. Reinicio de shuffle-opensearch y verificación del contenedor en ejecución.*

# 8. Pruebas de Validación de Extremo a Extremo

## 8.1. Escenario A: intrusión SSH desde la WAN, trazabilidad de comandos y bloqueo activo

Las direcciones de WAN de esta sección corresponden a la red de la sesión de validación; con otra red cambian la IP de port1 y la del atacante.

> 1\) Ataque e interacción SSH: desde el host anfitrión en la WAN (10.207.142.120) se abrió una sesión interactiva hacia la IP pública del FortiGate con ssh -p 2222 root@10.207.142.247.
>
> 2\) Acceso al falso shell: el honeypot concedió acceso simulado con el prompt root@svr04:~#; el operador ejecutó whoami y exit.
>
> 3\) Telemetría: /home/j0n4th4nR/laboratorio/cowrie/logs/cowrie.json registró los eventos cowrie.login.success y cowrie.command.input (input: whoami) con src_ip 10.207.142.120, preservada gracias a nat disable.
>
> 4\) Activación SIEM y SOAR: Wazuh activó las reglas 100101 y 100102 y transmitió la alerta a Shuffle, que envió el correo "Alerta SOAR Wazuh - Regla 100102".
>
> 5\) Respuesta activa: el bloqueo en el FortiGate se verificó con diagnose user banned-ip list.

![Figura 106](../pruebas-validacion/evidencias/figura-106-consola-de-windows-ssh-p-2222-a.png)

*Figura 106. Consola de Windows: ssh -p 2222 a 10.207.142.247, acceso al falso shell root@svr04, ejecución de whoami y exit.*

![Figura 107](../pruebas-validacion/evidencias/figura-107-wazuh-events-alertas-de-la-regla-100102.png)

*Figura 107. Wazuh Events: alertas de la regla 100102 con el comando whoami ejecutado desde 10.207.142.120.*

![Figura 108](../pruebas-validacion/evidencias/figura-108-fortigate-diagnose-user-banned-ip-list-con.png)

*Figura 108. FortiGate: diagnose user banned-ip list con 10.207.142.120 bloqueada (causa Administrative, vigencia de 5 minutos).*

![Figura 109](../pruebas-validacion/evidencias/figura-109-gmail-alerta-soar-wazuh-regla-100102-con.png)

*Figura 109. Gmail: "Alerta SOAR Wazuh - Regla 100102" con el detalle del comando whoami desde 10.207.142.120 (destinatario ocultado).*

## 8.2. Escenario B: coincidencia de inteligencia de amenazas (regla 100104) y bloqueo automático

Se inyectó en cowrie.json un evento cowrie.login.failed con src_ip 185.220.101.1, presente en la lista ioc-atacantes. Wazuh disparó la regla 100104 (nivel 13, CTI MATCH), Shuffle envió el correo de alerta y fortigate-ban.py bloqueó la IP en el FortiGate.

![Figura 110](../pruebas-validacion/evidencias/figura-110-inyeccion-del-evento-simulado-desde-185-220.png)

*Figura 110. Inyección del evento simulado desde 185.220.101.1: alerta 100104, registro de integración con Shuffle y active-responses.log con "BLOQUEO EXITOSO" (identificador del webhook ocultado).*

![Figura 111](../pruebas-validacion/evidencias/figura-111-fortigate-diagnose-user-banned-ip-list-con.png)

*Figura 111. FortiGate: diagnose user banned-ip list con 185.220.101.1 bloqueada (causa Administrative).*

![Figura 112](../pruebas-validacion/evidencias/figura-112-gmail-alerta-soar-wazuh-regla-100104-con.png)

*Figura 112. Gmail: "Alerta SOAR Wazuh - Regla 100104" con la coincidencia CTI para 185.220.101.1 (destinatario ocultado).*

## 8.3. Escenario C: detección de malware mediante FIM + VirusTotal y alerta SOAR

> 1\) Inyección del artefacto: en el directorio monitoreado /var/vt-test se generó el binario estándar de prueba antivirus (EICAR) como dropper_test.exe.
>
> 2\) Cálculo criptográfico: md5sum /var/vt-test/dropper_test.exe = 44d88612fea8a8f36de82e1278abb02f.
>
> 3\) Escaneo forzado: /var/ossec/bin/agent_control -r -u 000.
>
> 4\) Respuesta de VirusTotal: el archivo se catalogó como malicioso (65 detecciones positivas de 67 motores).
>
> 5\) Correlación SIEM: Wazuh disparó la regla 87105 (nivel 12, MITRE T1203).
>
> 6\) Notificación SOAR: Shuffle envió el correo de incidente crítico con el asunto "Alerta SOAR Wazuh - Regla 87105".

La evidencia terminal y de dashboard de este escenario se presenta en la sección 6.6; la notificación recibida se muestra a continuación.

![Figura 113](../pruebas-validacion/evidencias/figura-113-gmail-alerta-soar-wazuh-regla-87105-con.png)

*Figura 113. Gmail: "Alerta SOAR Wazuh - Regla 87105" con la detección de dropper_test.exe por 65 motores de VirusTotal (destinatario ocultado).*

# 9. Bitácora de Incidencias Técnicas, Errores y Resoluciones

| **N.º** | **Componente**            | **Síntoma / error**                                                                           | **Causa raíz**                                                                                                                   | **Resolución**                                                                                                                         |
|---------|---------------------------|-----------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------|
| 1       | VMware (red L2)           | Necesidad de aislar la DMZ sin acoplarla a adaptadores VMnet del host.                        | Las VMnet convencionales exponen interfaces lógicas en Windows y habilitan DHCP no deseado.                                      | Segmento de LAN privado dmz-soc, que interconecta solo a Ubuntu (ens37) y al FortiGate (port3).                                        |
| 2       | VMware + FortiGate-VM     | Pérdida de IP DHCP en port1, fallo de conectividad LAN y DMZ tras añadir el tercer adaptador. | VMware reordenó los buses PCI del .vmx e invirtió los mapeos entre adaptadores y las MAC de port1 (e0), port2 (cc) y port3 (d6). | diagnose hardware deviceinfo nic para inventariar las MAC reales y reasignación manual de los adaptadores en Virtual Machine Settings. |
| 3       | FortiOS CLI               | Errores "invalid option -- E", "Return code -61" y bloqueos por paginación --More--.          | grep de BusyBox sin opciones POSIX de GNU y sintaxis incorrecta de comandos DHCP.                                                | set output standard, show system interface portX y execute dhcp client renew port1 (sintaxis válida).                                  |
| 4       | Ubuntu (UBU-SOC)          | El tráfico por la DMZ (ens37) no respondía al atacante; sesiones SSH congeladas.              | Ruteo asimétrico: las respuestas salían por la ruta por defecto de ens33 y FortiGate las descartaba por inspección de estado.    | Tabla PBR 100: ip rule add from 172.16.10.20 lookup 100 e ip route add default via 172.16.10.1 dev ens37 table 100.                    |
| 5       | Docker Compose            | "unknown shorthand flag: 'd' in -d" al ejecutar docker compose up -d.                         | El plugin Compose V2 no estaba disponible; la versión instalada era docker-compose (V1).                                         | Uso de docker-compose up -d, con levantamiento inmediato del contenedor.                                                               |
| 6       | Wazuh CDB (ioc-atacantes) | Aislamiento accidental del host de pruebas y error por ausencia de wazuh-makelists.           | La IP 10.207.142.120 se incluyó por error en la lista y el binario de compilación no existe en Wazuh 4.8.                        | Eliminación de la IP con sed y validación de la compilación automática al reiniciar el manager.                                        |
| 7       | Wazuh + Shuffle           | Detección de VirusTotal sin correo desde el webhook de Shuffle.                               | El bloque \<integration\> de ossec.conf no incluía el identificador 87105.                                                       | Se añadió 87105 a \<rule_id\> y se reinició wazuh-manager; el envío de correos se restableció.                                         |
| 8       | Cowrie → Wazuh            | Posible pérdida de telemetría por ruteo asimétrico.                                           | Esquema multi-homed con descarte por Reverse Path Filtering.                                                                     | rp_filter = 2 y volumen compartido validado (142 líneas); posteriormente PBR.                                                          |
| 9       | Respuesta activa          | Errores HTTP 429, 401 y 403 al llamar a la API del FortiGate.                                 | Concurrencia de activaciones del script y token de API enviado en la URL.                                                        | Autenticación con encabezado Authorization: Bearer y bloqueos exitosos (HTTP 200) verificados en active-responses.log.                 |
| 10      | Notificaciones SMTP       | SMTPServerDisconnected en los puertos 587 y 465.                                              | Bloqueo de tráfico SMTP saliente por la red superior.                                                                            | Canal alterno por webhook a Formspree y, finalmente, nodo de correo SMTP de Shuffle.                                                   |
| 11      | Shuffle (OpenSearch)      | "Bind for 0.0.0.0:9200 failed: port is already allocated".                                    | Colisión con el puerto 9200/tcp de single-node-wazuh.indexer-1.                                                                  | Puerto publicado remapeado a 9201 en docker-compose.yml.                                                                               |
| 12      | Shuffle (orborus)         | Los workers no se desplegaban: "This node is not a swarm manager".                            | Orborus intentaba desplegar en modo swarm.                                                                                       | SHUFFLE_SWARM_CONFIG vacío y recreación de orborus y backend.                                                                          |
| 13      | Conectividad WAN          | Destination Host Unreachable; gateway 10.0.10.1 en FAILED.                                    | FortiGate-VM apagado durante la descarga de imágenes.                                                                            | Encendido del firewall y verificación de la salida a Internet.                                                                         |
| 14      | Almacenamiento UBU-SOC    | Partición raíz al 100 %.                                                                      | Imágenes, volúmenes y logs acumulados.                                                                                           | docker image prune, truncado de logs y volume prune; uso final del 76 %.                                                               |

## 9.1. Evidencias de los incidentes de red en la DMZ (incidentes 1 a 3)

El segmento dmz-soc se definió en el editor de redes virtuales y no depende de las VMnet del anfitrión, que solo exhibe VMnet0, VMnet1 y VMnet8.

![Figura 114](../docs/evidencias-incidentes/figura-114-editor-de-red-virtual-de-vmware-vmnet0.png)

*Figura 114. Editor de red virtual de VMware: VMnet0 (puente), VMnet1 (sólo host, 192.168.2.0) y VMnet8 (NAT, 192.168.74.0).*

Tras añadir el tercer adaptador, UBU-SOC no alcanzaba la puerta de enlace de la DMZ, la tabla de vecinos mostraba 172.16.10.1 en estado FAILED y port1 del FortiGate perdió su dirección DHCP.

![Figura 115](../docs/evidencias-incidentes/figura-115-ubu-soc-ping-a-172-16-10.png)

*Figura 115. UBU-SOC: ping a 172.16.10.1 con Destination Host Unreachable.*

![Figura 116](../docs/evidencias-incidentes/figura-116-ubu-soc-ens37-up-con-172-16.png)

*Figura 116. UBU-SOC: ens37 UP con 172.16.10.20/24 y vecino 172.16.10.1 FAILED.*

![Figura 117](../docs/evidencias-incidentes/figura-117-fortigate-get-system-interface-physical-con-port1.png)

*Figura 117. FortiGate: get system interface physical con port1 en modo dhcp y dirección 0.0.0.0.*

![Figura 118](../docs/evidencias-incidentes/figura-118-fortigate-diagnose-sniffer-packet-port1-muestra-solicitudes.png)

*Figura 118. FortiGate: diagnose sniffer packet port1 muestra solicitudes DHCP (UDP 68 a 67) sin respuesta.*

El inventario de MAC en FortiOS reveló que el orden de adaptadores en VMware no coincidía con port1 (e0), port2 (cc) y port3 (d6): el adaptador en puente conservaba la MAC cc y el adaptador de VMnet2 la MAC e0.

![Figura 119](../docs/evidencias-incidentes/figura-119-fortigate-diagnose-hardware-deviceinfo-nic-confirma-las.png)

*Figura 119. FortiGate: diagnose hardware deviceinfo nic confirma las MAC de port1 (00:0c:29:5f:83:e0), port2 (00:0c:29:5f:83:cc) y port3 (00:0c:29:5f:83:d6).*

![Figura 120](../docs/evidencias-incidentes/figura-120-vmware-adaptador-de-red-3-vmnet2-con.png)

*Figura 120. VMware: adaptador de red 3 (VMnet2) con MAC 00:0C:29:5F:83:E0, la que FortiOS asigna a port1.*

![Figura 121](../docs/evidencias-incidentes/figura-121-vmware-adaptador-de-red-1-en-puente.png)

*Figura 121. VMware: adaptador de red 1 (En puente) con MAC 00:0C:29:5F:83:CC, la que FortiOS asigna a port2.*

![Figura 122](../docs/evidencias-incidentes/figura-122-ubu-soc-tras-reasignar-adaptadores-172-16.png)

*Figura 122. UBU-SOC tras reasignar adaptadores: 172.16.10.1 responde (0% de pérdida) mientras 10.0.10.1 aún falla.*

Durante el diagnóstico se corrigieron además errores de sintaxis de la CLI de FortiOS.

![Figura 123](../docs/evidencias-incidentes/figura-123-fortios-grep-invalid-option-e-al-filtrar.png)

*Figura 123. FortiOS: grep: invalid option -- 'E' al filtrar la salida de diagnose hardware deviceinfo nic.*

![Figura 124](../docs/evidencias-incidentes/figura-124-fortios-command-parse-error-before-port1-y.png)

*Figura 124. FortiOS: "command parse error before port1" y Return code -61 con get system interface portX.*

![Figura 125](../docs/evidencias-incidentes/figura-125-fortios-execute-dhcp-client-renew-port1-rechazado.png)

*Figura 125. FortiOS: execute dhcp client renew port1 rechazado (error before client); se adoptó execute interface dhcpclient-renew port1.*

Los incidentes 4 y 5 se evidencian en la sección 5.3 (tabla 100 y docker-compose), el incidente 6 en la sección 6.5 y los incidentes 9 a 14 en las secciones 7.1 a 7.5.

# 10. Hardening Post-Laboratorio y Recomendaciones

> • Eliminación segura de artefactos de prueba: se suprimió /var/vt-test/dropper_test.exe para evitar falsos positivos futuros en el FIM.
>
> • Depuración de la inteligencia local: la IP del host anfitrión (10.207.142.120) fue eliminada de /var/ossec/etc/lists/ioc-atacantes para restablecer su acceso.
>
> • Rotación de credenciales y secretos: revocar y rotar la clave de API de VirusTotal de ossec.conf, la API key del FortiGate (apareció en texto claro en capturas originales) y la contraseña de aplicación usada para el correo, y mantener los secretos fuera de repositorios.
>
> • Rate limiting en Shuffle SOAR: implementar consolidación y limitación de flujo en el disparador del webhook para proteger la cuenta SMTP ante campañas masivas de escaneo.
>
> • Almacenamiento de UBU-SOC: definir rotación de logs, límites de logging en los contenedores Docker y ampliación del disco, ya que la partición raíz llegó al 100 % en dos ocasiones.
>
> • Respuestas HTTP 400 en el nodo HTTP de Shuffle: confirmar su causa, pues algunas ejecuciones lo reportan aunque la IP queda bloqueada.
>
> • Trazabilidad de pruebas: como la IP WAN del FortiGate y la del atacante cambian con la red, documentar la red e IP de cada sesión (atacante: 10.51.54.144, 10.244.70.144, 192.168.100.120 y 10.207.142.120).

# 11. Conclusiones

El Reto 5 quedó validado de extremo a extremo: el honeypot Cowrie opera en una DMZ aislada del FortiGate-VM, el tráfico hostil conserva su IP de origen real, Wazuh correlaciona la telemetría de Cowrie, del endpoint Windows y de VirusTotal, Shuffle SOAR notifica por correo y el script fortigate-ban.py contiene al atacante bloqueando su IP en el firewall. La bitácora de incidencias documenta las decisiones técnicas que hicieron posible esa arquitectura, y las acciones de hardening dejan el laboratorio en un estado seguro para su entrega.

# Anexo A. Línea Base Previa a la Segmentación DMZ

Este anexo conserva la topología y las evidencias del informe de avance, previas al traslado de Cowrie a la DMZ y al ajuste final de direccionamiento; se incluyen como registro histórico de la evolución del laboratorio.

La topología de red se estructuró sobre VMware Workstation Pro, empleando un firewall perimetral virtualizado FortiGate-VM para la segmentación del tráfico entre zonas y el control de flujos de inspección profunda.

- **Nodo Central SOC y Cargas de Trabajo (UBU-SOC / j0n4th4nR@j0n4th4nR-VM):** Instancia base Ubuntu 24.04 LTS encargada de la ejecución de las pilas Docker: Wazuh Single-Node v4.8.0, Cowrie Honeypot y plataformas de orquestación SOAR en la ruta base ~/laboratorio.

- **Segmentación de Interfaces y Direccionamiento Lógico:**

  - **Interfaz WAN (port1 en FortiGate-VM):** Enlazada al adaptador virtual VMnet8 (modo NAT/DHCP) para proveer salida externa hacia Internet y servir de vector de pruebas de penetración desde la estación Kali Linux externa.

  - **Interfaz LAN / Producción (ens33 / port2 en FortiGate-VM):** Subred 10.0.10.0/24 (convivencia con segmento base 10.10.10.0/24), puerta de enlace predeterminada en FortiGate (10.0.10.1) y host UBU-SOC con IP estática 10.0.10.10 (metric 100).

  - **Segmento Secundario / DMZ (ens37):** Subred 172.16.10.0/24 asociada a la interfaz de decepción en UBU-SOC (172.16.10.20, metric 101).

  - **Redes Virtuales de Contenedores (Docker Bridges):** Bridges dedicados br-28d523a6c03d (172.19.0.0/16) para Wazuh y br-2681ee9658c2 (172.21.0.0/16) para servicios auxiliares.

![Figura 126](../docs/evidencias-linea-base/figura-126-interfaces-fisicas-en-fortigate-vm-gui-lan.png)

*Figura 126. Interfaces físicas en FortiGate-VM (GUI): Lan (port2) 10.0.10.1/24 y Wan (port1).*

![Figura 127](../docs/evidencias-linea-base/figura-127-interfaces-de-ubu-soc-ens33-10-0.png)

*Figura 127. Interfaces de UBU-SOC: ens33 (10.0.10.10/24), ens37 (172.16.10.20/24) y bridges Docker br-28d523a6c03d (172.19.0.1/16) y br-2681ee9658c2 (172.21.0.1/16).*

- **Políticas Perimetrales y Pruebas de Tránsito:**

  - Regla de firewall activa LAN-a-WAN (1) en FortiGate-VM configurada para permitir tráfico saliente de resolución DNS (8.8.8.8) y navegación HTTP/HTTPS, con registro completo de sesiones en disco.

  - Comprobación de tránsito desde UBU-SOC hacia la WAN mediante ping -c 3 8.8.8.8, arrojando un 0% de pérdida de paquetes con valores de latencia de 150.182 / 244.939 / 341.248 ms (mínimo, promedio y máximo), y validación de descarga de firmas contra https://secure.eicar.org.

![Figura 128](../docs/evidencias-linea-base/figura-128-politicas-de-firewall-en-fortigate-vm-lan.png)

*Figura 128. Políticas de firewall en FortiGate-VM: LAN-a-WAN (1) y WAN-a-LAN-Cowrie (2).*

![Figura 129](../docs/evidencias-linea-base/figura-129-objetos-virtual-ip-ubuntu-app-y-honeypot.png)

*Figura 129. Objetos Virtual IP: Ubuntu_App y Honeypot_SSH (TCP 2222) sobre Wan (port1).*

![Figura 130](../docs/evidencias-linea-base/figura-130-prueba-de-transito-desde-ubu-soc-ping.png)

*Figura 130. Prueba de tránsito desde UBU-SOC: ping a 8.8.8.8 con 0% de pérdida (150.182 / 244.939 / 341.248 ms).*

## Anexo B. Lectura cruzada de configuraciones y evidencias

La [guía complementaria de operación y validación](Operacion_y_Validacion_SOC.md) vincula esta memoria con las configuraciones versionadas, el índice de figuras y los entregables. Su [tabla de diferencias entre fuentes](Operacion_y_Validacion_SOC.md#incidencias-y-diferencias-entre-fuentes) registra puntos que requieren confirmación en el entorno activo, entre ellos el filtro de la regla `87105`, la atribución de la cuarentena y la disponibilidad de comandos según versión.
