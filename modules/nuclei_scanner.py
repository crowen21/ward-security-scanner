import json
import socket

import paramiko
from paramiko import SSHException


def run_nuclei_scan(
    ssh_host: str,
    ssh_user: str,
    ssh_password: str,
    target: str,
    severity: str = "medium,high,critical",
) -> str:
    """Ejecuta nuclei -u {target} -severity {severity} -jsonl en Kali vía SSH."""
    command = f"nuclei -u {target} -severity {severity} -jsonl"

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
            if "command not found" in error and "nuclei" in error.lower():
                return "ERROR: [!] Nuclei no está instalado en Kali. Instalar con: sudo apt install nuclei"
            return f"ERROR:\n{error}\n{output}"

        return output
    except (socket.timeout, SSHException, OSError) as exc:
        return f"ERROR: No se pudo conectar a Kali Linux en {ssh_host}. Detalle: {exc}"
    finally:
        ssh_client.close()


def parse_nuclei_output(output: str) -> list:
    """Parsee la salida JSONL de nuclei y retorna una lista de hallazgos."""
    findings = []

    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue

        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue

        findings.append({
            "template_id": data.get("templateID", ""),
            "nombre": data.get("info", {}).get("name", ""),
            "severidad": data.get("info", {}).get("severity", ""),
            "descripcion": data.get("info", {}).get("description", ""),
            "url_afectada": data.get("host", "") or data.get("matchedAt", ""),
        })

    return findings


def run_full_nuclei_scan(
    ssh_host: str,
    ssh_user: str,
    ssh_password: str,
    target: str,
) -> str:
    """Ejecuta un escaneo completo de nuclei con severidad low, medium, high y critical."""
    return run_nuclei_scan(
        ssh_host,
        ssh_user,
        ssh_password,
        target,
        severity="low,medium,high,critical",
    )
