# Operación y validación del laboratorio SOC

[Índice de documentación](README.md) · [Memoria técnica](Documentacion_Tecnica_Final.md) · [Guía de despliegue](Guia_Despliegue_y_Verificacion.md) · [Índice de figuras](indice-de-figuras.md)

- [Escenario y objetivos](#escenario-y-objetivos)
- [Arquitectura y flujo de red](#arquitectura-y-flujo-de-red)
- [Verificación de componentes](#verificación-de-componentes)
- [Validaciones y evidencias](#validaciones-y-evidencias)
- [Incidencias y diferencias entre fuentes](#incidencias-y-diferencias-entre-fuentes)
- [Respuesta a incidentes](#respuesta-a-incidentes)
- [Limitaciones y conclusiones](#limitaciones-y-conclusiones)
- [Glosario y referencias](#glosario-y-referencias)

## Escenario y objetivos

El Hotel Casa Bahía es un escenario académico del equipo Azure Force para estudiar cómo observa y responde un SOC ante actividad sospechosa dirigida a un servicio expuesto. El problema operativo es cómo reconocer intentos de acceso, distinguir una coincidencia de inteligencia de una actividad ordinaria y contener una fuente sin interrumpir la administración del entorno.

**Objetivo general.** Evaluar la detección, el enriquecimiento y la respuesta defensiva mediante un servicio SSH señuelo segmentado.

1. Separar la gestión del SOC y el endpoint Windows del acceso al señuelo.
2. Correlacionar eventos JSON de Cowrie, telemetría Windows e indicadores locales en Wazuh.
3. Verificar por separado la recepción del webhook, la entrega del aviso y el estado de bloqueo perimetral.
4. Documentar la evidencia, las discrepancias y las condiciones para repetir una validación autorizada.

El alcance comprende las VM, la estación de prueba autorizada y la red aislada del ejercicio. Una captura de Cowrie describe interacción con el señuelo. Una alerta de Wazuh describe una condición de detección. El efecto de la contención requiere evidencia adicional en el perímetro.

## Arquitectura y flujo de red

| Zona | VMware y FortiGate | Nodos principales |
| --- | --- | --- |
| WAN de prueba | Adaptador en puente, `port1` por DHCP | Estación autorizada y dirección de FortiGate variable por sesión |
| LAN de gestión | Solo anfitrión VMnet1, `port2` en `10.0.10.1/24` | UBU-SOC `ens33` en `10.0.10.10/24` y Windows Server en `10.0.10.15/24` |
| DMZ | Segmento LAN `dmz-soc`, `port3` en `172.16.10.1/24` | UBU-SOC `ens37` en `172.16.10.20/24` |
| Red de contenedores | Bridge externo de Compose `red_dmz` | Cowrie, publicado en la dirección DMZ de UBU-SOC |

```mermaid
flowchart TD
    Host["Estación autorizada"] --> Wan["FortiGate port1 · WAN"]
    Wan -->|"VIP TCP 2222"| Dmz["FortiGate port3 · DMZ"]
    Dmz --> Sensor["Cowrie · UBU-SOC ens37"]
    Sensor -->|"JSON en volumen compartido"| Manager["Wazuh Manager · UBU-SOC"]
    Win["Windows Server · LAN"] -->|"Telemetría del agente"| Manager
    Manager -->|"Webhook"| Shuffle["Shuffle · notificación"]
    Manager -->|"Active Response según regla"| Ban["FortiGate · cuarentena"]
```

VMware proporciona el plano de virtualización. En modo puente la VM participa en la red física seleccionada y queda sujeta al DHCP y al aislamiento del punto de acceso. En NAT, el hipervisor traduce las conexiones salientes y la accesibilidad entrante depende de su configuración. VMnet1 mantiene el plano de gestión en una red local al host. El segmento `dmz-soc` interconecta las VM que lo comparten en el mismo equipo físico.

Si se usan dos computadoras físicas, validar primero que estén realmente en una red autorizada con comunicación entre pares, que `port1` tenga una concesión de esa red y que la IP objetivo corresponda a la sesión actual. La visibilidad de una máquina desde su propio anfitrión no demuestra que otro equipo físico pueda alcanzarla. La prueba final de la figura 106 se atribuye a una consola Windows.

El VIP cambia el destino a la publicación TCP/2222 de Cowrie. La política WAN → DMZ conserva la dirección de origen al operar sin SNAT. La salida LAN → WAN usa NAT para un propósito distinto. La política DMZ → LAN bloquea el tránsito en FortiGate. Como Ubuntu tiene interfaces en ambas zonas, también importa verificar el reenvío y las reglas del propio host y de Docker en una revisión de aislamiento.

La ruta principal de Ubuntu usa la LAN. Para el tráfico originado en la IP DMZ, PBR selecciona la tabla 100 y el siguiente salto DMZ `172.16.10.1`. El retorno pasa así por el mismo firewall que recibió la conexión. El modo flexible de filtrado de ruta inversa y la política de encaminamiento cumplen funciones diferentes.

```bash
ip -br addr show
ip rule show
ip route show table 100
ip neigh show dev ens37
```

Los comandos muestran direcciones, selección de tablas, ruta de retorno y vecinos de la DMZ. Un vecino en estado `FAILED` orienta primero a revisar la capa 2 y la correspondencia de adaptadores.

## Verificación de componentes

### FortiGate

1. Identificar por MAC el adaptador virtual asociado a cada puerto. El orden visual en VMware puede cambiar tras añadir una NIC.
2. Confirmar DHCP en WAN, direccionamiento fijo en gestión y DMZ, y el objeto VIP efectivo. La WAN observada varía entre sesiones.
3. Revisar interfaces de entrada y salida, orden, servicio, registro y estado de NAT de cada política. Comparar el origen visto en FortiGate con `src_ip` en Cowrie.
4. Corroborar una contención autorizada mediante la lista de cuarentena y la prueba de acceso posterior registrada para la misma fuente.

```text
get system interface physical
show system interface port1
show system interface port2
show system interface port3
show firewall vip
diagnose user banned-ip list
```

Los comandos consultan el estado de enlaces, la configuración de interfaces y VIP, y la cuarentena. La lista de cuarentena prueba la presencia del registro. La denegación efectiva se comprueba con la observación de tráfico correspondiente.

### Ubuntu, Docker y Cowrie

Ubuntu centraliza UBU-SOC. Antes del despliegue, comprobar adaptadores, espacio, memoria y versiones instaladas. Los manifiestos se guardan en [Cowrie](../honeypot-cowrie/docker-compose.yml), [Wazuh](../04-siem-wazuh/docker/docker-compose.yml) y [Shuffle](../05-soar-respuesta-activa/shuffle/docker-compose.yml). El manifiesto Cowrie declara una red externa que debe existir, publica SSH en la interfaz DMZ y monta `./logs` en el directorio de registros del contenedor. Wazuh monta una ruta absoluta de ese host. Comprobar que ambos montajes apunten a la misma ubicación efectiva al cambiar el directorio de instalación.

```bash
docker compose version
docker-compose --version
docker compose config --services
docker compose ps
docker network inspect red_dmz
df -h
```

Ejecutar los comandos Compose desde el directorio del manifiesto aplicable y usar la variante instalada. Las consultas permiten comprobar servicios, estado, red y capacidad. Evitar publicar la salida completa de una configuración interpolada o de una inspección de contenedor con secretos.

Cowrie simula un servicio SSH y registra conexiones, autenticaciones y actividad en la sesión. En `cowrie.json`, usar `session` para agrupar eventos, `timestamp` para ordenar, `src_ip` para correlacionar y `eventid` para distinguir conexión, login y comando. `input` refleja lo observado por el señuelo. Los campos de autenticación pueden contener credenciales introducidas por terceros y se deben omitir de los extractos compartidos.

### Wazuh, Windows Server y CTI

| Componente | Función | Comprobación |
| --- | --- | --- |
| Wazuh Manager | Lee registros y evalúa reglas. | Confirmar que el archivo montado crece y que la definición `localfile` apunta al mismo archivo. |
| Indexer y Dashboard | Indexan y permiten consultar los eventos. | Buscar por ID de regla, ventana horaria y origen o agente. |
| Agente Windows | Envía telemetría del servidor de gestión. | Verificar conexión del agente y eventos en las figuras 021–023. |
| CDB | Compara `src_ip` con indicadores locales. | Revisar el resultado de `wazuh-logtest` registrado en la figura 027 y la lista de la figura 028. |
| FIM y VirusTotal | FIM registra cambios de archivos. VirusTotal aporta un resultado asociado al hash. | Correlacionar el evento FIM con la respuesta de inteligencia y el aviso de las figuras 032–033 y 113. |

Las [reglas versionadas](../04-siem-wazuh/rules/local_rules.xml) asignan nivel 10 a inicio de sesión (`100101`), 11 a entrada de comando (`100102`), 12 a transferencia (`100103`) y 13 a coincidencia de lista (`100104`). En una alerta, comparar `rule.id`, `rule.level`, marca horaria y campos de evento antes de inferir gravedad para el hotel.

CTI agrega contexto sobre indicadores como orígenes y hashes. MD5 y SHA-256 son huellas para comparar archivos. SHA-256 es preferible al identificar o preservar artefactos, dada la debilidad de MD5 frente a colisiones. Una IP privada puede ser válida como IOC local y carecer de reputación global útil. EICAR es un artefacto de prueba antivirus. El resultado documentado valida el flujo de detección y enriquecimiento del ejercicio.

### Shuffle y respuesta defensiva

El SIEM genera la alerta. Shuffle recibe un JSON mediante un webhook, procesa sus campos y orquesta acciones como el correo. Wazuh también tiene un camino de Active Response configurado por ID de regla. Seguir los registros del manager, el historial de ejecución de Shuffle, FortiGate y el correo para determinar qué rama actuó. El webhook, la acción de cuarentena y el aviso son estados independientes y pueden fallar por separado.

## Validaciones y evidencias

Repetir comprobaciones únicamente en el segmento autorizado. Registrar la fuente de prueba, la zona, la hora UTC y el identificador de caso. Para validar el sensor mediante una conexión manual, usar el cliente SSH de la estación que el equipo autorizó y el destino que el responsable del laboratorio confirmó para esa sesión. Una sola conexión de prueba es suficiente para comprobar el registro de conexión. Tomar una copia saneada del evento y cruzarla con las evidencias del SIEM.

| Caso | Evidencias | Interpretación |
| --- | --- | --- |
| Escucha y telemetría | Figuras 015–020 | Inicio de Cowrie, volumen compartido, paridad de registros y lectura en el manager. |
| Caso SSH desde WAN | Figuras 106–109 | Consola Windows, alerta de comando, entrada de cuarentena y correo. Confirmar la relación causal con identificadores y marcas antes de atribuir el bloqueo a una regla concreta. |
| Caso de IOC | Figuras 027–029 y 110–112 | Se observa coincidencia en prueba y alerta asociada a un evento simulado. La dirección de la muestra identifica el IOC del ejercicio. |
| Caso FIM y VirusTotal | Figuras 032–033 y 113 | Detección asociada a EICAR y aviso con regla `87105`. |
| Aislamiento y red | Figuras 010–012 y 114–125 | Interfaz DMZ, VIP, política de denegación y diagnóstico de mapeo de NIC. |

Ver las rutas de cada captura en el [índice de figuras](indice-de-figuras.md) y el desarrollo completo de los casos en [validaciones](../pruebas-validacion/README.md). Antes de cerrar una repetición, verificar que la estación autorizada conserve conectividad de gestión y guardar evidencias con los datos sensibles redactados.

## Incidencias y diferencias entre fuentes

| Hallazgo | Evidencia y estado | Comprobación para una próxima sesión |
| --- | --- | --- |
| Vecino DMZ inaccesible tras cambiar NIC | Las figuras 115–122 documentan el fallo, inventario de MAC, reasignación y recuperación. | Contrastar las MAC por ambos extremos antes de modificar DHCP o rutas. |
| SSH inicia y se congela | La memoria y el Word documentan la tabla PBR 100 y el retorno asimétrico por LAN. | Consultar la ruta efectiva desde la IP DMZ y confirmar el sentido del tráfico. |
| Compose V1 frente a V2 | La memoria registra uso de `docker-compose` tras el fallo de la variante V2. La guía muestra V2. | Usar la variante instalada y validar el manifiesto antes del arranque. |
| FortiOS CLI y renovación DHCP | La memoria enumera una sintaxis de renovación. La figura 125 registra que esa misma forma fue rechazada en una sesión. | Consultar la ayuda de la versión ejecutada y verificar el resultado antes de dar el comando por válido. |
| CDB y bloqueo del host autorizado | La memoria registra retiro del IOC de prueba y compilación al reiniciar. La guía todavía invoca `wazuh-makelists`. | Verificar la lista y los diagnósticos del manager 4.8.0. Confirmar si queda cuarentena activa tras una corrección. |
| Shuffle y correo de VirusTotal | La memoria registra que se añadió `87105` y la figura 113 muestra un correo. Las dos configuraciones versionadas omiten ese ID en el filtro del webhook. | Comparar la configuración activa del manager con el archivo versionado y repetir una comprobación autorizada. |
| Regla `100102` | El Word informa nivel 10 en el escenario de prueba. El XML de GitHub asigna nivel 11. | Anotar cuál es la revisión del XML y el nivel de la alerta capturada. |
| Bloqueo y notificación | La configuración versionada de Active Response enumera `100103,100104`. El caso SSH muestra correo `100102` y cuarentena en capturas separadas. | Revisar el ID del evento que inició la cuarentena y contrastar los registros de ambos caminos. |
| OpenSearch, workers y almacenamiento | La memoria documenta colisión del puerto 9200, remapeo a 9201, corrección del modo Swarm y recuperación de espacio. | Comprobar puertos, salud de workers y almacenamiento. Preservar evidencia antes de limpiar datos. |
| Diferencias de inventario | El ZIP carece de la guía, de los siete entregables y de los tres archivos CLI versionados en GitHub. También difieren dos configuraciones Wazuh y dos scripts de respuesta/notificación. | Usar `main` como línea base para documentación y cotejar el estado efectivo del laboratorio con las evidencias por sesión. |

## Respuesta a incidentes

1. **Detectar.** Capturar la alerta, origen, sensor, hora UTC, regla y ámbito de prueba.
2. **Analizar.** Relacionar la alerta con la sesión Cowrie o el evento FIM. Validar el IOC y descartar errores de atribución, duplicados y equipos autorizados.
3. **Contener.** Confirmar la entrada en FortiGate y su efecto. Si la IP pertenece a gestión o a un anfitrión autorizado, tramitar la recuperación desde la consola de gestión y registrar la excepción.
4. **Recuperar.** Preservar registros y estado antes de reiniciar o revertir. Confirmar conectividad de gestión, health de servicios y restablecimiento del acceso de prueba autorizado.
5. **Cerrar.** Documentar el incidente, la verificación, el equipo responsable y las mejoras. Usar el [playbook y acta](entregables-reto5/05-IRP-Playbook-Tabletop-MTTD-MTTR.md) y la [cadena de custodia](entregables-reto5/06-Informe-Forense-Cadena-Custodia.md).

Para medir MTTD, registrar inicio observable y primera detección del mismo caso. Para MTTR, definir si el fin es contención o recuperación y si el inicio es la detección o el primer evento. Calcular cada duración y promediar casos comparables. Los valores del tabletop pertenecen a su línea de tiempo. Para validarlos como métricas observadas falta emparejar timestamps de los mismos casos, con relojes sincronizados y criterio de inicio y fin consistente.

| Evidencia de comportamiento | MITRE ATT&CK | Criterio de interpretación |
| --- | --- | --- |
| Intentos repetidos de autenticación | T1110 | Una autenticación aislada no establece un patrón de fuerza bruta. |
| Entrada de comandos de shell | T1059.004 | Cowrie registra interacción con el shell simulado. |
| Transferencia de un artefacto hacia el entorno | T1105 | Confirmar dirección y contexto de la transferencia. |
| Coincidencia CDB o EICAR | Contexto de detección | Una coincidencia por IP no prueba T1078. Un hash detectado no prueba explotación T1203. Los IDs de las reglas originales se conservan para trazabilidad. |

## Limitaciones y conclusiones

Las observaciones pertenecen a un escenario virtual con WAN de prueba variable y muestras controladas. El etiquetado del IOC, el correo y el estado del firewall tienen distinto valor probatorio. Los puntos por validar en otra sesión son la persistencia de PBR tras reinicio, la configuración efectiva del webhook, la atribución de cuarentena y la sincronización de las mediciones.

Como mejoras, evaluar imágenes con versiones fijadas, rotación de registros, alertas de espacio, copias de la configuración, acotación de permisos de la API y una lista de infraestructura autorizada que requiera revisión humana antes de aplicar cuarentena. Mantener las credenciales en el mecanismo de secretos aprobado y limitar las interfaces de administración a la LAN de gestión.

La segmentación permitió observar la actividad del señuelo mediante una ruta controlada. Los casos muestran el valor de seguir cada transición por separado: evento, alerta, acción perimetral y aviso. La resolución del problema de NIC y del retorno asimétrico ilustra por qué el diagnóstico de red debe preceder a los cambios en reglas de detección.

## Glosario y referencias

| Término | Significado |
| --- | --- |
| DMZ | Segmento que aloja servicios expuestos con controles hacia la red interna. |
| VIP, DNAT y SNAT | Objeto de publicación y traducciones de destino y origen, respectivamente. |
| PBR | Selección de ruta por atributos del tráfico, como su dirección de origen. |
| SIEM y SOAR | Análisis centralizado de eventos y orquestación de acciones de seguridad, respectivamente. |
| CDB, IOC y CTI | Base de consulta por clave, indicador de compromiso e inteligencia de amenazas. |
| FIM | Monitoreo de integridad de archivos. |
| Webhook | Solicitud HTTP que entrega un evento a otro sistema. |

- [Cowrie, referencia de eventos JSON](https://github.com/cowrie/cowrie/blob/main/docs/OUTPUT.rst)
- [Wazuh, documentación](https://documentation.wazuh.com/)
- [Docker Compose, referencia](https://docs.docker.com/compose/)
- [Fortinet, documentación de FortiGate](https://docs.fortinet.com/product/fortigate)
- [Netplan, referencia](https://netplan.readthedocs.io/)
- [Broadcom, documentación](https://techdocs.broadcom.com/)
- [Shuffle, documentación](https://shuffler.io/docs)
- [VirusTotal, documentación de API](https://docs.virustotal.com/)
- [EICAR, archivo de prueba antivirus](https://www.eicar.org/download-anti-malware-testfile/)
- [MITRE ATT&CK, técnicas Enterprise](https://attack.mitre.org/techniques/enterprise/)
- [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
