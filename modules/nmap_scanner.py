import re
import socket

import paramiko
from paramiko import SSHException


def run_nmap_scan(ssh_host: str, ssh_user: str, ssh_password: str, target: str, options: str = "") -> str:
    """Construye un comando nmap y lo ejecuta en una máquina Kali Linux vía SSH."""
    command = f"nmap {options} {target}"

    ssh_client = paramiko.SSHClient()
    ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        ssh_client.connect(
            hostname=ssh_host,
            username=ssh_user,
            password=ssh_password,
            timeout=10,
            banner_timeout=10,
            auth_timeout=10,
        )
        stdin, stdout, stderr = ssh_client.exec_command(command)

        output = stdout.read().decode("utf-8", errors="ignore")
        error = stderr.read().decode("utf-8", errors="ignore")

        if error:
            return f"ERROR:\n{error}\n{output}"

        return output
    except (socket.timeout, SSHException, OSError) as exc:
        return f"ERROR: No se pudo conectar a Kali Linux en {ssh_host}. Detalle: {exc}"
    finally:
        ssh_client.close()


def parse_nmap_output(output: str) -> list:
    """Convierte la salida de nmap en una lista de diccionarios.

    Cada elemento contiene: puerto, estado, servicio, version.
    """
    ports = []
    lines = output.splitlines()

    # Buscar la sección de puertos abierta en el reporte de nmap
    parsing = False
    for line in lines:
        if re.match(r"^PORT\s+STATE\s+SERVICE", line):
            parsing = True
            continue
        if parsing:
            if not line.strip():
                break

            parts = re.split(r"\s+", line, maxsplit=3)
            if len(parts) < 3:
                continue

            port_proto = parts[0]
            state = parts[1]
            service = parts[2]
            version = parts[3].strip() if len(parts) == 4 else ""

            port_match = re.match(r"^(\d+)/(tcp|udp)$", port_proto)
            port = port_match.group(1) if port_match else port_proto

            ports.append({
                "puerto": port,
                "estado": state,
                "servicio": service,
                "version": version,
            })

    return ports


def quick_scan(ssh_host: str, ssh_user: str, ssh_password: str, target: str) -> str:
    """Escaneo rápido: sólo puertos más comunes."""
    return run_nmap_scan(ssh_host, ssh_user, ssh_password, target, options="-T4 -F")


def full_scan(ssh_host: str, ssh_user: str, ssh_password: str, target: str) -> str:
    """Escaneo completo: todos los puertos con detección de servicios."""
    return run_nmap_scan(ssh_host, ssh_user, ssh_password, target, options="-p- -sV -T4")


def vuln_scan(ssh_host: str, ssh_user: str, ssh_password: str, target: str) -> str:
    """Escaneo de vulnerabilidades con scripts NSE comunes."""
    return run_nmap_scan(
        ssh_host,
        ssh_user,
        ssh_password,
        target,
        options="-sV --script vuln -T4",
    )
