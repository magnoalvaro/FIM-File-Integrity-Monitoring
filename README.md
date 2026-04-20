# FIM (File Integrity Monitoring)

Herramienta de monitoreo de integridad de archivos desarrollada en Python con fines educativos de hacking ético.
Detecta cambios, creaciones y eliminaciones de archivos comparando contra un baseline de referencia.

-----

## Características:

    - Generación de baseline con hashes SHA-256 de archivos.
    - Detección de archivos creados, modificados y eliminados.
    - Monitoreo continuo con `watchdog`.
    - Hashing paralelo con `ThreadPoolExecutor`.
    - Registro de eventors en log con severidad (ALTA / MEDIA).
    - Exportación de reportes en JSON.
    - Filtrado configurable de extensiones y directorios ignorados.

-----

## Requisitos:

    - Python 3.10+
    - watchdog

  ```bash
  pip install watchdog
  ```

-----

## Uso:

    ```bash
    python3 fim.py [modo] [opciones]
    ```

-----

## Modo:

| Argumentos | Descripción |
| --- | --- |
| `--baseline <dir>` | Genera el baseline del directorio |
| `--monitor` | Compara el directorio contra el baseline |
| `--watch` | Monitoreo continuo en tiempo real |
| `--report` | Muestra el último reporte guardado |

## Opciones

| Argumentos | Descripción | Default |
| --- | --- | --- |
| `--threads` | Hilos para el hashing paralelo | `50` |
| `--interval` | Segundos entre logs de estado en modo watch | `60` |

-----

## Ejemplos

    ```bash
    # Genera baseline
    python3 fim.py --baseline /var/www

    # Después de un tiempo, comparar contra el baseline
    python3 fim.py --monitor /var/www

    # Monitoreo continuo en tiempo real
    python3 fim.py --watch /var/www --interval 30

    # Ver el último reporte guardado
    python3 fim.py --report
    ```

-----

### Salida esperada

    ```
  ============================================================
    Directorio  : /var/www
    Baseline    : 2026-04-01 10:00:00 (120 archivos)
    Inicio      : 2026-04-01 14:32:10
  ============================================================
    Escaneando archivos...
   
  ============================================================
    REPORTE - /var/www
  ============================================================
    Archivos escaneados : 123
    Eventos detectados  : 3
    Severidad ALTA      : 2
    Severidad MEDIA     : 1
  ============================================================
   
    [ALTA] CREATED
    Archivo   : /var/www/shell.php
    Timestamp : 2024-06-01 14:32:15
    Detalle   : Archivo nuevo detectado (1024 bytes)
    Hash act. : a3f1c2d4e5b6...
   
    [ALTA] DELETED
    Archivo   : /var/www/index.html
    Timestamp : 2024-06-01 14:32:15
    Detalle   : Archivo eliminado
    Hash ant. : b7e8f9a0c1d2...
   
    [MEDIA] MODIFIED
    Archivo   : /var/www/config.php
    Timestamp : 2024-06-01 14:32:15
    Detalle   : Hash cambió | Tamaño: 512 -> 548 bytes
    Hash ant. : c3d4e5f6a7b8...
    Hash act. : d9e0f1a2b3c4...
   
  ============================================================
    [+] Reporte guardado en fim_report.json   
    ```

-----

## Archivos generados

| Archivo | Descripción |
| --- | --- |
| `fim_baseline.json` | Snapshot de referencia |
| `fim_events.log` | Log de todos los eventos destacados |
| `fim_report.json` | Reporte del último escaneo |

-----

## Severidad de eventos

| Eventos | Severidad | Descripción |
| --- | --- | --- |
| `CREATED` | ALTA | Archivo nuevo detectado | 
| `DELETED` | ALTA | Archivo eliminado |
| `MODIFIED` | MEDIA | Hash del archivo cambió |
| `MOVED` | MEDIA | Archivo movido o renombrado |

-----

## Conceptos aplicados

| Concepto | Descripción |
| --- | --- |
| `hashlib.sha256` | Hashing de archivos para detectar modificaciones |
| `watchdog` | Monitoreo de eventos del sístema de archivos en tiempo real |
| `argparse` | Argumentos configurables desde línea de comandos |
| `@dataclass` + `asdict`| Modelado y serialización de datos a JSON |
| `ThreadPoolExecutor` | Concurrencia para escaneo rápido |
| `as_completed()` | Procesamiento de resultados en tiempo real |
| `os.walk` | Recorrido recursivo de directorios |
| `pathlib.Path` | Manejo moderno de rutas de archivos |

-----

## Estructura del proyecto

```
FIM/
│
├── fim.py
├── fim_baseline.json
├── fim_events.log
├── fim_report.json
└── README.md
```

-----

## Aviso Legal

Esta herramienta fue desarrollada **exclusivamente con fines educativos**. Utilizarla contra sistemas sin autorización expresa es **ilegal** y contrario a la ética profesional.
El autor no se responsabiliza por el uso indebido de este software.

**Usá esta herramienta solo en:**
  - Tu propia red o máquina.
  - Entornos de laboratorios (VMs, HackTheBox, TryHackMe, etc).
  - Sistemas sobre los que tienes permiso explícito por escrito.

-----

## Autor

    ```
    Nombre: Magno Álvaro
    GitHub: https://github.com/magnoalvaro
    LinkedIn: www.linkedin.com/in/álvaro-agustín-quispe-magno-888778313
