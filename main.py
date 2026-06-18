from modules.nmap_scanner import run_nmap_scan
from config import KALI_HOST, KALI_USER, KALI_PASSWORD


def main():
    target = "127.0.0.1"
    options = "-sS -T4"

    print("[Sentinel] Iniciando escaneo Nmap vía SSH")
    result = run_nmap_scan(
        ssh_host=KALI_HOST,
        ssh_user=KALI_USER,
        ssh_password=KALI_PASSWORD,
        target=target,
        options=options,
    )

    print("[Sentinel] Resultado del escaneo:\n")
    print(result)


if __name__ == "__main__":
    main()
