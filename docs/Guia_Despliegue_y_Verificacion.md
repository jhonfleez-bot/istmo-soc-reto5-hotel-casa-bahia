# Guía Paso a Paso: Replicación y Verificación (Reto 5)

```text
Proyecto: Istmo SOC — Reto 5 (Hotel Casa Bahía)
Equipo:   Azure Force (Jonathan Rodriguez, Joncole Leon, Carlos Bernal)
```

## Paso 1: Red y PBR en UBU-SOC

```bash
### Configuración de Red y Enrutamiento Basado en Políticas (PBR) en Ubuntu

Este bloque configura las interfaces de red del servidor Ubuntu (**LAN** en `10.0.10.10/24` y **DMZ** en `172.16.10.20/24`)
 mediante Netplan y aplica **Policy-Based Routing (PBR)** para evitar el enrutamiento asimétrico,
 asegurando que el tráfico que entra por la DMZ responda siempre a través de la puerta de enlace del FortiGate (`172.16.10.1`).

* **`cp` y `netplan apply`:** Copia la configuración de red al sistema, restringe los permisos (`600`) por seguridad y activa las interfaces.
* **`ip -br addr` / `ip rule` / `ip route`:** Comprueba que `ens33` y `ens37` estén activas (`UP`)
y que la tabla de rutas `100` enrute correctamente el tráfico de retorno de la DMZ.


# 1. VMware: ens33 LAN (10.0.10.10/24) y ens37 DMZ (172.16.10.20/24)
sudo cp 01-dmz-segmentacion/ubuntu-pbr/netplan/*.yaml /etc/netplan/
sudo chmod 600 /etc/netplan/*.yaml && sudo netplan apply
ip -br addr show ens33 ens37 && ip rule show && ip route show table 100
```

## Paso 2: Configuración Perimetral en FortiGate-VM (CLI)

```text

## Configuración de Firewall Perimetral y Honeypot (FortiGate)

Este script contiene la configuración CLI del firewall **FortiGate**
 desplegado en VMware para segmentar la red y exponer de forma controlada un honeypot SSH (**Cowrie**) en una zona desmilitarizada (DMZ).

### ¿Qué hace esta configuración?
* **Segmentación de Interfaces:** Configura tres zonas de red aisladas: `port1` (WAN por DHCP), `port2` (LAN interna en `10.0.10.0/24`) y `port3` (DMZ en `172.16.10.0/24`).
* **Publicación mediante DNAT (Virtual IP):** Redirige el tráfico entrante desde la WAN por el puerto `TCP/2222` hacia el servidor Ubuntu con Cowrie en la DMZ (`172.16.10.20:2222`).
* **Control de Tráfico y Aislamiento:**
  * `LAN-a-WAN`: Permite salida a Internet con NAT para los equipos de la red interna.
  * `WAN-a-DMZ-Cowrie`: Permite únicamente el acceso externo hacia el honeypot publicado.
  * `DMZ-a-LAN-Deny`: Bloquea cualquier conexión desde la DMZ hacia la LAN para evitar movimiento lateral en caso de que un atacante comprometa el honeypot.

# 1. VMware: port1 (WAN), port2 (LAN 10.0.10.1), port3 (DMZ 172.16.10.1)
config system interface
    edit "port1"
        set mode dhcp
        set allowaccess ping https ssh http
    next
    edit "port2"
        set ip 10.0.10.1 255.255.255.0
        set allowaccess ping https ssh
    next
    edit "port3"
        set ip 172.16.10.1 255.255.255.0
        set allowaccess ping
    next
end
# 2. Objeto VIP DNAT (TCP/2222 -> 172.16.10.20:2222):
config firewall vip
    edit "VIP-Ubuntu-Cowrie"
        set extintf "port1"
        set mappedip "172.16.10.20"
        set portforward enable
        set extport 2222
        set mappedport 2222
    next
end

# 3. Políticas de firewall (1: LAN-a-WAN, 2: WAN-a-DMZ, 3: DMZ-a-LAN):
config firewall policy
    edit 1
        set name "LAN-a-WAN"
        set srcintf "port2"
        set dstintf "port1"
        set action accept
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set logtraffic all
        set nat enable
    next
    edit 2
        set name "WAN-a-DMZ-Cowrie"
        set srcintf "port1"
        set dstintf "port3"
        set action accept
        set srcaddr "all"
        set dstaddr "VIP-Ubuntu-Cowrie"
        set schedule "always"
        set service "ALL"
        set logtraffic all
    next
    edit 3
        set name "DMZ-a-LAN-Deny"
        set srcintf "port3"
        set dstintf "port2"
        set action deny
        set srcaddr "all"
        set dstaddr "all"
        set schedule "always"
        set service "ALL"
        set logtraffic all
    next
end
get system interface physical
show firewall vip
show firewall policy
```

## Paso 3: Honeypot Cowrie en DMZ

```bash
cd ~/istmo-soc-reto5-hotel-casa-bahia/honeypot-cowrie
sudo docker compose up -d && sudo docker ps --filter "name=cowrie-honeypot"
```

## Paso 4: Wazuh SIEM, Reglas, CDB y VirusTotal

```bash
cd ~/istmo-soc-reto5-hotel-casa-bahia/04-siem-wazuh/docker && sudo docker compose up -d
cd ~/istmo-soc-reto5-hotel-casa-bahia/04-siem-wazuh
sudo docker cp config/ossec.conf single-node-wazuh.manager-1:/var/ossec/etc/ossec.conf
sudo docker cp rules/local_rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/local_rules.xml
sudo docker cp lists/ioc-atacantes single-node-wazuh.manager-1:/var/ossec/etc/lists/ioc-atacantes
sudo docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-makelists
sudo docker restart single-node-wazuh.manager-1
```

## Paso 5: Shuffle SOAR y Respuesta Activa FortiGate

```bash
cd ~/istmo-soc-reto5-hotel-casa-bahia/05-soar-respuesta-activa/shuffle && sudo docker compose up -d
curl -s -o /dev/null -w "Shuffle HTTP: %{http_code}\n" [http://127.0.0.1:3001](http://127.0.0.1:3001)
cd ~/istmo-soc-reto5-hotel-casa-bahia/05-soar-respuesta-activa
sudo docker cp active-response/fortigate-ban.py single-node-wazuh.manager-1:/var/ossec/active-response/bin/fortigate-ban.py
sudo docker exec single-node-wazuh.manager-1 chown root:wazuh /var/ossec/active-response/bin/fortigate-ban.py
sudo docker exec single-node-wazuh.manager-1 chmod 750 /var/ossec/active-response/bin/fortigate-ban.py
sudo docker restart single-node-wazuh.manager-1
```

## Paso 6: Agente Windows Server 2022 (WIN-SRV22)

```powershell
New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress 10.0.10.15 -PrefixLength 24 -DefaultGateway 10.0.10.1
Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ServerAddresses 8.8.8.8,1.1.1.1
msiexec.exe /i wazuh-agent-4.8.0-1.msi /q WAZUH_MANAGER="10.0.10.10" WAZUH_AGENT_NAME="WIN-SRV22"
NET START WazuhSvc
```

## Paso 7: Auditoría y Comprobación en Vivo

```bash
### Verificación Integral del Entorno, Alertas SIEM y Bloqueo Activo

Este bloque de comandos permite auditar de extremo a extremo el funcionamiento del laboratorio SOC, confirmando el estado de los servicios,
 la generación de alertas en Wazuh y la respuesta automática de bloqueo en el firewall perimetral:

* **`bash ~/istmo-soc-reto5-hotel-casa-bahia/scripts/verificar-estado.sh`**: Ejecuta el script automatizado de diagnóstico para comprobar que todos los contenedores,
 interfaces y servicios de la infraestructura estén operativos.
* **`sudo docker exec single-node-wazuh.manager-1 tail -n 20 /var/ossec/logs/alerts/alerts.json`**:
Consulta las últimas 20 alertas registradas en tiempo real por Wazuh SIEM para verificar la correcta correlación de los eventos capturados en el honeypot.
* **`diagnose user banned-ip list` (CLI FortiGate-VM)**: Muestra en la consola del firewall las direcciones IP de atacantes bloqueadas dinámicamente en cuarentena tras ejecutarse la respuesta automática (SOAR / Active Response).


bash ~/istmo-soc-reto5-hotel-casa-bahia/scripts/verificar-estado.sh
sudo docker exec single-node-wazuh.manager-1 tail -n 20 /var/ossec/logs/alerts/alerts.json
# En CLI de FortiGate-VM: diagnose user banned-ip list
```

## Notas de verificación para la guía

La [revisión de componentes](Operacion_y_Validacion_SOC.md#verificación-de-componentes) incluye consultas de solo lectura para verificar la publicación, el retorno por DMZ y los montajes.

- En Ubuntu, usar `ip -br addr show` para listar ambas interfaces o consultar cada interfaz de forma individual.
- Confirmar la variante de Compose instalada. La bitácora registra un entorno en el que se usó `docker-compose`.
- La memoria registra compilación de la CDB al reiniciar el manager en Wazuh 4.8.0, tras hallar que `wazuh-makelists` faltaba. Consultar los diagnósticos del manager para verificar la carga.
- En la comprobación HTTP local de Shuffle, el argumento de URL debe ser una URL literal. La notación de enlace Markdown del paso 5 no es sintaxis de shell.
- Los pasos que copian configuraciones o reinician servicios se planifican con acceso a consola y un respaldo de la configuración activa. Los bloques históricos incluyen explicación en prosa. Ejecutar únicamente las líneas de comandos aplicables.
