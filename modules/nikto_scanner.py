import re
import socket

import paramiko
from paramiko import SSHException


def run_nikto_scan(ssh_host: str, ssh_user: str, ssh_password: str, target: str) -> str:
    """Ejecuta nikto -h {target} en una máquina Kali Linux vía SSH."""
    command = f"nikto -h {target}"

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


def parse_nikto_output(output: str) -> list:
    """Convierte la salida de nikto en una lista de hallazgos estructurados."""
    findings = []
    severity_map = {
        "critical": "alta",
        "high": "alta",
        "medium": "media",
        "moderate": "media",
        "low": "baja",
        "info": "baja",
        "unknown": "baja",
    }

    for line in output.splitlines():
        line = line.strip()
        if not line or not line.startswith("+"):
            continue

        entry = line.lstrip("+ ").strip()
        if not entry:
            continue

        # Tipo como primera palabra o categoría antes de ':'
        tipo_match = re.match(r"^([A-Za-z0-9 _-]+?):", entry)
        if tipo_match:
            tipo = tipo_match.group(1).strip()
            descripcion = entry[len(tipo) + 1 :].strip()
        else:
            tipo = "Nikto"
            descripcion = entry

        lower_desc = descripcion.lower()
        if "vulnerab" in lower_desc or "danger" in lower_desc or "critical" in lower_desc:
            severity = "alta"
        elif "ssl" in lower_desc or "medium" in lower_desc or "moderate" in lower_desc or "weak" in lower_desc:
            severity = "media"
        else:
            severity = "baja"

        for keyword, mapped in severity_map.items():
            if keyword in lower_desc:
                severity = mapped
                break

        findings.append({
            "tipo": tipo,
            "descripcion": descripcion,
            "severidad": severity,
        })

    return findings
