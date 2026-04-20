#!/usr/bin/env python3
"""

FIM(File Integrity Monitoring) - Herramienta de monítoreo de integridad de archivos.
Detecta cambios, creaciones y eliminaciones de archivos en tiempo real.

Módulos:
    - Baseline: Genera una base de hashes de archivos
    - Detecta cambios comparando contra el baseline
    - Registra eventos en log con severidad
    - Reporte de cambios detectados
    - Watchdog: Monitoreo continuo en tiempo real

Uso:
    python3 fim.py --baseline <directorio>
    python3 fim.py --monitor <directorio>
    python3 fim.py --watch <directorio>
    python3 fim.py --report

Ejemplo:
    python3 fim.py --baseline /etc
    python3 fim.py --monitor /var/www
    python3 fim.py --watch /home/user --interval 30
    python3 fim.py --report

Dependencia:
    pip install watchdog

ADVERTENCIA:
    Usar esta herramienta solo en sistemas propios o con permiso explícito.
    El uso indebido puede ser ilegal.

"""

import hashlib
import json
import os
import logging
import argparse
import sys
import time

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from dataclasses import dataclass, field, asdict
from datetime import datetime

BASELINE_FILE    = Path("fim_baseline.json")
LOG_FILE         = Path("fim_events.log")
REPORT_FILE      = Path("fim_reports.json")
DEFAULT_THREADS  = 50
DEFAULT_INTERVAL = 60

IGNORE_EXTENSIONS = {".pyc", ".swp", ".tmp", ".log", ".lock"}
IGNORE_DIRS = {".git", ".cache", "__pycache__", "node_modules"}

HASH_ALGO = "sha256"

SEVERITY = {
    "CREATED"  : "ALTA",
    "MODIFIED" : "MEDIA",
    "DELETED"  : "ALTA",
    "MOVED"    : "MEDIA"
}

logging.basicConfig(
    level    = logging.INFO,
    format   = "%(asctime)s [%(levelname)s] %(message)s",
    handlers = [
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("fim")

@dataclass
class FileEntry:
    path     : str
    hash     : str
    size     : int 
    modified : str
    created  : str

@dataclass
class FimEvent:
    tipo      : str
    severidad : str
    path      : str
    timestamp : str
    old_hash  : str = ""
    new_hash  : str = ""
    detail    : str = ""

@dataclass
class ScanResult:
    directory : str
    inicio    : str            = ""
    fin       : str            = ""
    total     : int            = 0
    events    : list[FimEvent] = field(default_factory=list)

    def by_severity(self, sev: str) -> list[FimEvent]:
        return [e for e in self.events if e.severidad == sev]

def hash_file(path: str) -> str:
    """Calcula el hash SHA-256 de un archivo. Lee el archivo en chunks para soportar archivos grandes."""
    h = hashlib.new(HASH_ALGO)
    try:
        with open(path, "rb") as f:
            while chunk := f.read(8192):
                h.update(chunk)
        return h.hexdigest()
    except (IOError, PermissionError):
        return ""

def get_file_entry(path: str) -> FileEntry | None:
    """Crea un FileEntry con metadata y hash de un archivo."""
    try:
        stat = os.stat(path)
        return FileEntry(
            path     = path,
            hash     = hash_file(path),
            size     = stat.st_size,
            modified = datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
            created  = datetime.fromtimestamp(stat.st_ctime).strftime("%Y-%m-%d %H:%M:%S")

        )
    except (OSError, PermissionError):
        return None

def should_ignore(path: str) -> bool:
    """Verifica si un archivo o directorio debe ser ignorado."""
    p = Path(path)
    if p.suffix in IGNORE_EXTENSIONS:
        return True
    if any(part in IGNORE_DIRS for part in p.parts):
        return True
    return False

def collect_files(directory: str) -> list[str]:
    """Recopila recursivamente todos los archivos de uen direcotorio, excluyendo los que están en las listas de ignorados."""
    files = []
    for root, dirs, filenames in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
        for filename in filenames:
            full_path = os.path.join(root, filename)
            if not should_ignore(full_path):
                files.append(full_path)
    return files

def build_snapshot(directory: str, num_threads: int = DEFAULT_THREADS) -> dict[str, FileEntry]:
    """Construye un snapshot del directorio calculando el hash de cada archivo."""
    files    = collect_files(directory)
    snapshot = {}

    with ThreadPoolExecutor(max_workers=num_threads) as e:
        futures = {e.submit(get_file_entry, f): f for f in files}
        for future in as_completed(futures):
            entry = future.result()
            if entry and entry.hash:
                snapshot[entry.path] = entry
    return snapshot

def save_baseline(snapshot: dict[str, FileEntry], directory: str) -> None:
    """Guarda el snapshot como baseline en JSON"""
    data = {
        "directory"  : directory,
        "created_at" : datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total"      : len(snapshot),
        "files"      : {path: asdict(entry) for path, entry in snapshot.items()}
    }
    with open(BASELINE_FILE, "w") as f:
        json.dump(data, f, indent=4)

    logger.info(f"Baseline creado: {len(snapshot)} archivos en '{directory}'")
    print(f"\n [+] Baseline guardado en {BASELINE_FILE}")
    print(f"[+] {len(snapshot)} archivos registrados")

def load_baseline() -> dict:
    """Carga el baseline desde el archivo JSON."""
    if not BASELINE_FILE.exists():
        print("[!] No existe baseline. Generalo primero con --baseline <directorio>")
        sys.exit(1)

    with open(BASELINE_FILE, "r") as f:
        return json.load(f)

def compare_snapshots(
    baseline : dict[str, FileEntry],
    current  : dict[str, FileEntry]
) -> list[FimEvent]:
    """Compara dos snapshots y devuleve los elementos destacados."""
    events = []
    now    = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    b_path = set(baseline.key())
    c_path = set(current.keys())

    for path in c_path - b_path:
        events.append(FimEvent(
            tipo      = "CREATED",
            severidad = SEVERITY["CREATED"],
            path      = path,
            timestamp = now,
            new_hash  = current[path].hash,
            detail    = f"Archivo nuevo detectado ({current[path].size} bytes)"
        ))

    for path in b_path - c_path:
        events.append(FimEvent(
            tipo      = "DELETED",
            severidad = SEVERITY["DELETED"],
            path      = path,
            timestamp = now,
            old_hash  = baseline[path].hash,
            detail    = f"Archivo eliminado"
        ))

    for path in b_path & c_path:
        b_entry = baseline[path]
        c_entry = current[path]
        if b_entry.hash != c_entry.hash:
            events.append(FimEvent(
                tipo      = "MODIFIED",
                severidad = SEVERITY["MODIFIED"],
                path      = path,
                timestamp = now,
                old_hash  = b_entry.hash,
                new_hash  = c_entry.hash,
                detail    = f"Hash cambió | Tamaño: {b_entry.size} -> {c_entry.size} bytes"
            ))

    return events

def run_monitor(directory: str, num_threads: int = DEFAULT_THREADS) -> ScanResult:
    """Compara el estado actual del directorio contra el baseline y registra todos los cambios detectados."""
    baseline_data = load_baseline()
    baseline      = {
        path: FileEntry(**entry)
        for path, entry in baseline_data["files"].items()
    }

    result        = ScanResult(directory=directory)
    result.inicio = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    print("=" * 60)
    print(f" Directorio : {directory}")
    print(f" Baseline   : {baseline_data['created_at']} ({len(baseline)} archivos)")
    print(f" Inicio     : {result.inicio}")
    print("=" * 60)
    print(" Escaneando archivos...")

    current       = build_snapshot(directory, num_threads)
    result.total  = len(current)
    result.events = compare_snapshots(baseline, current)

    for event in result.events:
        msg = f"[{event.tipo}] {event.path} | {event.detail}"
        if event.severidad == "ALTA":
            logger.warning(msg)
        else:
            logger.info(msg)

    result.fin = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return result

class FimEventHandler(FileSystemEventHandler):
    """Handler de eventos del sístema de archivos en timepo real."""

    def __init__(self, baseline: dict[str, FileEntry]):
        self.baseline = baseline

    def _log_event(self, tipo: str, path: str, extra: str = "") -> None:
        sev = SEVERITY.get(tipo, "MEDIA")
        msg = f"[{sev}] [{tipo}] {path}"
        if extra:
            msg += f" | {extra}"
        if sev == "ALTA":
            logger.warning(msg)
        else:
            logger.info(msg)

    def on_created(self, event) -> None:
        if not event.is_directory and not should_ignore(event.src_path):
            self._log_event("CREATED", event.src_path)

    def on_deleted(self, event) -> None:
        if not event.is_directory and not should_ignore(event.src_path):
            self._log_event("DELETED", event.src_path)

    def on_modified(self, event) -> None:
        if not event.is_directory and not should_ignore(event.src_path):
            path     = event.src_path
            old_hash = self.baseline.get(path, FileEntry(path, "", 0, "", "")).hash
            new_hash = hash_file(path)
            if old_hash and new_hash and old_hash != new_hash:
                self._log_event("MODIFIED", path, "Hash cambió")

    def on_moved(self, event) -> None:
        if not event.is_directory:
            self._log_event("MOVED", event.src_path, f"-> {event.dest_path}")

def run_watch(directory: str, interval: int) -> None:
    """Inicia el monitoreo en tiempo real utilizando wathcdog."""
    baseline_data = load_baseline()
    baseline      = {
        path: FileEntry(**entry)
        for path, entry in baseline_data["files"].items()
    }

    handler  = FimEventHandler(baseline)
    observer = Observer()
    observer.schedule(handler, directory, recursive=True)
    observer.start()

    try:
        while True:
            time.sleep(interval)
            logger.info(f"Watchdog activo | Monitoreando: {directory}")
    except KeyboardInterrupt:
        observer.stop()
        logger.info("Watchdog detenido")
        print("\n [+] Watchdog detenido")

    observer.join()

def parse_args() -> argparse.Namespace:
    """Parsea y valida los argumentos de línea de comandos."""
    parser = argparse.ArgumentParser(
        description = "FIM - Monitoreo de integridad de archivos",
        epilog      = "Ejemplo: python3 fim.py --baseline /etc"
    )

    parser.add_argument("--baseline", metavar="DIR", help="Genera el baseline del directorio")
    parser.add_argument("--monitor",  metavar="DIR", help="Compara el directorio contra el baseline")
    parser.add_argument("--watch",    metavar="DIR", help="Monitoreo continuo en tiempo real")
    parser.add_argument("--report",   action="store_true", help="Muestra el último reporte guardado")
    parser.add_argument(
        "--threads",
        type    = int,
        default = DEFAULT_THREADS,
        help    = f"Hilos para el escaneo (default: {DEFAULT_THREADS})"
    )
    parser.add_argument(
        "--interval",
        type    = int,
        default = DEFAULT_INTERVAL,
        help    = f"Segundos entre logs de estado en modo watch (default: {DEFAULT_INTERVAL})"
    )
    
    args = parser.parse_args()

    if not any([args.baseline, args.monitor, args.watch, args.report]):
        parser.print_help()
        sys.exit(1)

    return args

def save_report(result: ScanResult) -> None:
    """Guarda el reporte de eventos en JSON."""
    data = {
        "directory" : result.directory,
        "inicio"    : result.inicio,
        "fin"       : result.fin,
        "total"     : result.total,
        "events"    : [asdict(e) for e in result.events]
    }
    with open(REPORT_FILE, "w") as f:
        json.dump(data, f, indent=4)

def report(result: ScanResult) -> None:
    """Imprime el reporte final del monitoreo."""
    alta  = result.by_severity("ALTA")
    media = result.by_severity("MEDIA")

    print("\n" + "=" * 60)
    print(f" REPORTE - {result.directory}")
    print(f" Inicio  : {result.inicio}")
    print(f" Fin     : {result.fin}")
    print("=" * 60)
    print(f" Archivos escaneados : {result.total}")
    print(f" Eventos detectados  : {len(result.events)}")
    print(f" Severidad ALTA      : {len(alta)}")
    print(f" Severidad MEDIA     : {len(media)}")
    print("=" * 60)

    if not result.events:
        print("\n [+] Sin cambios detectados. Integridad confirmada.\n")
    else:
        for event in sorted(result.events, key=lambda e: e.severidad):
            print(f"\n [{event.severidad}] {event.tipo}")
            print(f" Archivo   : {event.path}")
            print(f" Timestamp : {event.timestamp}")
            print(f" Detalle   : {event.detail}")
            if event.old_hash:
                print(f" Hash anterior : {event.old_hash}")
            if event.new_hash:
                print(f" Hash actual   : {event.new_hash}")

    print("\n" + "=" * 60 + "\n")

    save_report(result)
    print(f"[+] Reporte guardado en {REPORT_FILE}\n")

if __name__ == '__main__':
    args = parse_args()

    if args.baseline:
        print(f"\n Generando baseline para: {args.baseline}")
        snapshot = build_snapshot(args.baseline, args.threads)
        save_baseline(snapshot, args.baseline)

    elif args.monitor:
        result = run_monitor(args.monitor, args.threads)
        report(result)

    elif args.watch:
        run_watch(args.watch, args.interval)

    elif args.report:
        if not REPORT_FILE.exists():
            print("[!] No hay reporte guardado todavía.")
            sys.exit(1)
        with open(REPORT_FILE) as f:
            data = json.load(f)
            print(json.dumps(data, indent=4, ensure_ascii=False))
