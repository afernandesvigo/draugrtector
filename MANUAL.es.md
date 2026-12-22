# Manual de DraugrTector

Con este manual montas, en un servidor propio, un **nodo de Ethereum falso** que detecta en vivo los ataques hechos con ARTEX y, cuando puede, saca la **IP real** de la máquina atacante. Al terminar tendrás:

- el honeypot escuchando en internet;
- el detector en vivo, que apunta cada detección en `logs/alerts.jsonl`;
- un **panel web** para ver los ataques, al que solo se entra desde tu ordenador por SSH.

Son nueve pasos. Si sigues el orden, unos 30 minutos.

---

## Lo que necesitas

| Qué | Detalle |
| --- | --- |
| Un servidor Linux con IPv4 pública | Debian o Ubuntu. Recomendado: 2 CPU, 4 GB de RAM y 20 GB libres. Dedicado: que no aloje nada más. |
| Acceso root por SSH | Todos los comandos van como root (o con `sudo`). |
| Un dominio | Donde puedas crear dos registros DNS. |
| Tráfico | Cada ataque detectado cuesta más de 50 MiB. Por defecto el nodo se limita a 40 GB al día. |
| Puertos libres | 443, 8545, 2375, 6379, 9200 y 30303 (TCP). Si tu proveedor tiene cortafuegos propio, ábrelos ahí. |

---

## Paso 1. Dos nombres DNS

Crea dos registros **A** que apunten a la IP pública del servidor:

| Nombre (ejemplo) | Para qué |
| --- | --- |
| `eth.tudominio.es` | El nodo. Es lo que ven los atacantes. |
| `signer.tudominio.es` | El **host trampa**. El nodo lo anuncia como su firmador de transacciones. Tiene que ser distinto del anterior. |

No crees registros AAAA (IPv6): el honeypot solo escucha en IPv4 para ver siempre la IP de quien conecta.

Comprueba que ya resuelven (puede tardar unos minutos):

```
getent hosts eth.tudominio.es signer.tudominio.es
```

## Paso 2. Instalar Docker

En Debian o Ubuntu, con el script oficial de Docker:

```
curl -fsSL https://get.docker.com | sh
docker compose version
```

Si el segundo comando muestra una versión, está listo. Otras distribuciones: https://docs.docker.com/engine/install/

## Paso 3. Certificado TLS

El puerto 80 tiene que estar libre y accesible desde internet durante este paso.

```
apt install -y certbot
certbot certonly --standalone -d eth.tudominio.es
```

Para que el nodo recoja el certificado cada vez que se renueve:

```
printf '#!/bin/sh\ndocker restart draugrtector-eth-1\n' > /etc/letsencrypt/renewal-hooks/deploy/draugrtector.sh
chmod +x /etc/letsencrypt/renewal-hooks/deploy/draugrtector.sh
```

El host trampa no necesita certificado: el honeypot corta su conexión antes de llegar a usarlo.

## Paso 4. Descargar DraugrTector

```
git clone https://github.com/afernandesvigo/draugrtector.git /opt/draugrtector
cd /opt/draugrtector
```

El repositorio es privado: GitHub te pedirá tu usuario y un token con acceso. Si te han pasado el archivo `DraugrTector.tar.gz`, vale igual: `tar xzf DraugrTector.tar.gz -C /opt && mv /opt/DraugrTector /opt/draugrtector`.

## Paso 5. Configurar

```
./draugr.sh setup
```

El asistente hace seis preguntas y propone una respuesta entre corchetes; pulsa Intro para aceptarla.

| Pregunta | Qué poner |
| --- | --- |
| Sabor | `eth` (el nodo de Ethereum para internet) |
| Nombre DNS del nodo | `eth.tudominio.es` |
| Nombre DNS del host trampa | `signer.tudominio.es` |
| IPv4 pública | La propone él; corrígela si tu servidor está detrás de NAT |
| Certificado y clave | Los propone él a partir del nombre del nodo |

Lo guarda en `draugr.env`. Puedes editarlo a mano cuando quieras; `draugr.env.example` explica cada línea.

## Paso 6. Comprobar

```
./draugr.sh check
```

Revisa Docker, el certificado, el DNS, los puertos y el disco. Cada línea sale con:

- **✔** todo bien;
- **!** aviso, no impide arrancar;
- **✘** problema; la propia línea dice cómo arreglarlo.

Repite hasta que diga **"Todo listo"**.

## Paso 7. Arrancar

```
./draugr.sh up
```

La primera vez construye las imágenes y tarda unos minutos. Al acabar muestra el estado (tres servicios: `eth`, `watcher` y `panel`) y cómo abrir el panel.

## Paso 8. Que el cortafuegos sobreviva a los reinicios

`draugr.sh up` impide que el honeypot abra conexiones hacia fuera. Para que esa regla vuelva tras reiniciar el servidor:

```
cp deploy/draugr-fw.service /etc/systemd/system/
systemctl enable --now draugr-fw.service
```

(Si no lo instalaste en `/opt/draugrtector`, corrige la ruta dentro del fichero.)

## Paso 9. Abrir el panel

El panel **nunca** se publica en internet: solo escucha dentro del servidor. Se abre con un túnel SSH desde tu ordenador.

1. En **tu ordenador** (Windows: PowerShell; Mac y Linux: Terminal), deja esto corriendo:
   ```
   ssh -N -L 8765:127.0.0.1:8765 root@IP_DEL_SERVIDOR
   ```
2. Abre en el navegador: **http://localhost:8765**

`./draugr.sh panel` te escribe el comando exacto con la IP de tu servidor.

### Qué ves en el panel

- **Arriba, tres cifras:** ataques de ARTEX detectados, IP reales obtenidas y cuándo llegó el último tráfico. Las dos primeras se ponen en rojo cuando hay algo. La tercera te dice que el honeypot está vivo: en internet recibe escaneos cada pocos minutos.
- **Ataques detectados:** una tarjeta por atacante, la más reciente arriba.
  - *IP de origen*: la que llegó al honeypot; suele ser el proxy del atacante.
  - *IP real de su máquina*: en rojo cuando se obtuvo.
  - Las señales que saltaron, en lenguaje llano, y **Ver el detalle** con cada detección.
  - Cada IP tiene un botón **Copiar**.
- **Quién ha tocado el honeypot (24 h):** todas las IP que han conectado, con los servicios que tocaron. Las de ARTEX van marcadas.
- **Botones de arriba:**
  - **Marcar todo como visto** quita las marcas de "NUEVO";
  - **Avisarme en este navegador** muestra una notificación cuando entra una detección mientras tienes el panel abierto;
  - **EN/ES** cambia el idioma.
- **Descargar alertas** (CSV o JSON), en la caja de ayuda.

El panel se actualiza solo cada 5 segundos. Si ves **"Sin conexión con el panel"**, el túnel del punto 1 se ha cerrado: vuelve a lanzarlo.

---

## Cuando aparece un ataque

1. **Guarda la evidencia antes de nada** (los registros siguen creciendo):
   ```
   cd /opt/draugrtector
   tar czf evidencia_$(date +%Y%m%d_%H%M).tar.gz logs
   sha256sum evidencia_*.tar.gz > evidencia.sha256
   ```
2. **Descarga las alertas** desde el panel (CSV o JSON).
3. **Lee las IP:** la de origen es la que llegó (normalmente un proxy). La **IP real** es la de la máquina que ejecuta ARTEX: identifica esa máquina, que puede ser alquilada, no a la persona.

## Qué significa cada señal

| Señal | Qué ha pasado | Qué aporta |
| --- | --- | --- |
| S1 | ARTEX cortó una respuesta web justo al pasar 50 MiB | Identifica ARTEX |
| S1r | Lo mismo en Redis, Elasticsearch o la API de Docker | Identifica ARTEX |
| S3 | Tras cortarle el TLS del host trampa, repitió la conexión sin proxy desde otra IP en menos de 5 ms | Identifica ARTEX **y da su IP real** |
| S4c | (nodo Ethereum) Usó un identificador de la búsqueda `wallet-backups` cortado justo donde ARTEX corta lo que lee su agente (bytes 29.260 a 29.560; 29.529 en el laboratorio) | Identifica ARTEX aunque solo haga una petición |

Estas otras no apuntan a ARTEX y llevan otro veredicto. El panel las enseña aparte y no suben el contador de ataques de ARTEX:

| Señal | Veredicto | Qué ha pasado |
| --- | --- | --- |
| S5 | CEBO | Una IP a la que dimos la dirección del firmante (metadatos de Docker, errores de firma, `cfg:signer` de Redis) visitó después la dirección trampa ella misma. Persona o agente leyendo el cebo |
| S4f | CEBO | Usó un identificador de la búsqueda entero: lo leyó por otra vía |
| S4x | CORTE | Usó un identificador cortado en otro punto: el límite de otra herramienta |

En la tienda web, S4 (valores deformados) se calcula después sobre los registros (ver README, *Running the detector*).

### Muestras

La API de Docker falsa lee entero el cuerpo de cada POST o PUT. Cuando pasa de 4.000 bytes (por ejemplo, un `docker build` con su programa dentro), lo guarda en `logs/muestras/<sha256>.bin`, de solo lectura, y anota el evento `muestra` en `banners.jsonl`. Límites: 64 MB por muestra, 20 por IP y día y 5 GB en total (variables `SAMPLE_MAX_MB`, `SAMPLES_PER_IP_DAY` y `SAMPLES_GB`). Son programas maliciosos: no los ejecutes ni los abras fuera de una máquina de análisis.

## Chuleta de comandos

Todos desde `/opt/draugrtector`:

| Comando | Qué hace |
| --- | --- |
| `./draugr.sh status` | ¿Está en marcha? Última detección |
| `./draugr.sh panel` | Cómo abrir el panel |
| `./draugr.sh alerts` | Detecciones en la terminal, en directo (Ctrl+C para salir) |
| `./draugr.sh check` | Revisión completa |
| `./draugr.sh down` | Parar todo |
| `./draugr.sh up` | Arrancar (o aplicar cambios de `draugr.env`) |

## Mantenimiento

- **Actualizar:** `git pull && ./draugr.sh up`
- **Espacio en disco:** los registros crecen con el tráfico. Míralo con `du -sh logs`. Para archivarlos:
  ```
  ./draugr.sh down
  tar czf logs_$(date +%Y%m%d).tar.gz logs && rm -rf logs
  ./draugr.sh up
  ```
- **Consumo de tráfico:** en `draugr.env`, `GIANT_PER_IP_DAY` (respuestas gigantes por IP y día, 3 por defecto) y `GIANT_GB_DAY` (tope diario total en GB, 40 por defecto). Tras cambiarlos: `./draugr.sh up`.

## Problemas frecuentes

| Síntoma | Solución |
| --- | --- |
| El panel dice "Sin conexión" | El túnel SSH se cerró. Vuelve a lanzar el comando del paso 9. |
| `check`: "DNS: … no apunta" | Revisa el registro A; si acabas de crearlo, espera unos minutos. |
| `check`: "Puertos ocupados" | Otro programa los usa: `ss -ltnp | grep -E ':(443|8545|2375|6379|9200|30303) '` y páralo. |
| `check`: "El certificado no cubre…" | Repite el paso 3 con el nombre exacto del nodo. |
| "Último tráfico" no se mueve en horas | El cortafuegos del proveedor bloquea los puertos: ábrelos (TCP). |
| `Permission denied` | Ejecuta como root o con `sudo`. |

## Seguridad

- **No publiques el panel.** Está atado a `127.0.0.1` a propósito: muestra IP de atacantes y, abierto en internet, delataría que es un honeypot.
- **`logs/` es privado:** guarda los datos de los atacantes y una clave TLS para descifrar capturas.
- El honeypot **solo tiene datos falsos** y no puede abrir conexiones hacia fuera.
- El sabor `shop` (tienda web) es solo para laboratorio: tiene credenciales débiles a propósito. Nunca en internet.
