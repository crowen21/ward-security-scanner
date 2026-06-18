import json
import os
import re
import threading
import time

import customtkinter as ctk

_SPINNER_FRAMES = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
_SCAN_MESSAGES = [
    "Enumerando puertos abiertos...",
    "Fingerprinting de servicios...",
    "Analizando vectores de ataque...",
    "Buscando vulnerabilidades CVE...",
    "Inspeccionando cabeceras HTTP...",
    "Trazando rutas de red...",
    "Verificando configuraciones SSL...",
    "Recopilando evidencias...",
    "Comprobando versiones de software...",
    "Detectando tecnologías web...",
]
import paramiko

from modules.nmap_scanner import (
    full_scan,
    quick_scan,
    vuln_scan,
    parse_nmap_output,
)
from modules.nikto_scanner import parse_nikto_output, run_nikto_scan
from modules.nuclei_scanner import parse_nuclei_output, run_full_nuclei_scan, run_nuclei_scan
from modules.report_generator import generate_report


class SentinelGUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.BG_WINDOW = "#0F1117"
        self.BG_PANEL = "#13151F"
        self.BG_HEADER = "#1A1D27"
        self.BORDER = "#2A2D3A"
        self.TEXT_MAIN = "#E8EAF0"
        self.TEXT_SECOND = "#8890A4"

        self.title("Sentinel Pentesting GUI")
        self.geometry("1280x750")
        self.minsize(900, 600)
        self.configure(fg_color=self.BG_WINDOW)
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.nmap_data = []
        self.nikto_data = []
        self.nuclei_data = []
        self.scan_output = ""
        self.crit_count = 0
        self.med_count = 0
        self.low_count = 0
        self.ssh_connected = False
        self._spinner_running = False
        self._spinner_index = 0

        self._build_ui()

    def _build_ui(self):
        header_frame = ctk.CTkFrame(self, fg_color=self.BG_HEADER, border_width=0.5, border_color=self.BORDER, height=60)
        header_frame.grid(row=0, column=0, columnspan=2, sticky="ew", padx=0, pady=0)
        header_frame.grid_propagate(False)
        header_frame.grid_columnconfigure(0, weight=1)
        header_frame.grid_columnconfigure(1, weight=1)

        content_frame = ctk.CTkFrame(self, fg_color=self.BG_WINDOW, border_width=0)
        content_frame.grid(row=1, column=0, sticky="nsew")
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(0, weight=1)

        content_frame.grid_columnconfigure(0, weight=19)
        content_frame.grid_columnconfigure(1, weight=31)
        content_frame.grid_rowconfigure(0, weight=1)

        left_frame = ctk.CTkScrollableFrame(content_frame, fg_color=self.BG_PANEL, border_width=0.5, border_color=self.BORDER, corner_radius=12)
        left_frame.grid(row=0, column=0, sticky="nsew", padx=(20, 10), pady=10)
        left_frame.grid_columnconfigure(0, weight=1)

        right_frame = ctk.CTkFrame(content_frame, fg_color=self.BG_WINDOW, border_width=0.5, border_color=self.BORDER, corner_radius=12)
        right_frame.grid(row=0, column=1, sticky="nsew", padx=(10, 20), pady=10)
        right_frame.grid_rowconfigure(3, weight=1)
        right_frame.grid_columnconfigure(0, weight=1)

        header_left = ctk.CTkFrame(header_frame, fg_color=self.BG_HEADER, border_width=0)
        header_left.grid(row=0, column=0, sticky="w", padx=20, pady=10)
        logo_square = ctk.CTkLabel(header_left, text="S", fg_color="#7F77DD", text_color="#FFFFFF", width=40, height=40, corner_radius=10, font=ctk.CTkFont(size=18, weight="bold"))
        logo_square.grid(row=0, column=0, sticky="w")
        logo_text_frame = ctk.CTkFrame(header_left, fg_color=self.BG_HEADER, border_width=0)
        logo_text_frame.grid(row=0, column=1, sticky="w", padx=(12, 0))
        ctk.CTkLabel(logo_text_frame, text="Sentinel Security Scanner", font=ctk.CTkFont(size=15, weight="bold"), text_color="#FFFFFF", fg_color=self.BG_HEADER).grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(logo_text_frame, text="Security Scanner v1.0", font=ctk.CTkFont(size=11), text_color=self.TEXT_SECOND, fg_color=self.BG_HEADER).grid(row=1, column=0, sticky="w")

        self.ssh_status_label = ctk.CTkLabel(header_frame, text="🔴 Sin conexión", font=ctk.CTkFont(size=12, weight="bold"), text_color="#E24B4A", fg_color=self.BG_HEADER)
        self.ssh_status_label.grid(row=0, column=1, sticky="e", padx=20, pady=10)

        reco_label = ctk.CTkLabel(left_frame, text="RECONOCIMIENTO", text_color="#534AB7", fg_color=self.BG_PANEL, font=ctk.CTkFont(size=11, weight="bold"))
        reco_label.grid(row=0, column=0, sticky="w", padx=10, pady=(3, 2))

        ctk.CTkLabel(left_frame, text="Dominio objetivo", text_color=self.TEXT_SECOND, fg_color=self.BG_PANEL, font=ctk.CTkFont(size=9)).grid(row=1, column=0, sticky="w", padx=10, pady=(0, 1))
        self.domain_entry = ctk.CTkEntry(left_frame, placeholder_text="empresa.com", fg_color=self.BG_PANEL, text_color=self.TEXT_MAIN, height=22)
        self.domain_entry.grid(row=2, column=0, sticky="ew", padx=10, pady=(0, 3))

        recognition_buttons = ctk.CTkFrame(left_frame, fg_color=self.BG_PANEL, border_width=0)
        recognition_buttons.grid(row=3, column=0, sticky="ew", padx=10, pady=(0, 3))
        recognition_buttons.grid_columnconfigure((0, 1), weight=1)
        self.resolve_button = ctk.CTkButton(recognition_buttons, text="🔍 Resolver IP", command=self._resolve_domain, fg_color="#3C3489", hover_color="#2E266F", text_color="#CECBF6", height=24)
        self.resolve_button.grid(row=0, column=0, sticky="ew", padx=(0, 4))
        self.subdomains_button = ctk.CTkButton(recognition_buttons, text="🌐 Subdominios", command=self._search_subdomains, fg_color="#26215C", hover_color="#1f183f", text_color="#AFA9EC", height=24)
        self.subdomains_button.grid(row=0, column=1, sticky="ew", padx=(4, 0))

        self.results_text = ctk.CTkTextbox(left_frame, height=100, fg_color="#1A1D27", text_color=self.TEXT_MAIN, corner_radius=8)
        self.results_text.grid(row=4, column=0, sticky="ew", padx=10, pady=(0, 1))
        self.results_text.configure(state="disabled")

        self.results_buttons_frame = ctk.CTkFrame(left_frame, fg_color=self.BG_PANEL, border_width=0, height=1)
        self.results_buttons_frame.grid(row=5, column=0, sticky="ew", padx=10, pady=(0, 0))

        ssh_section_label = ctk.CTkLabel(left_frame, text="Configuración SSH", text_color="#534AB7", fg_color=self.BG_PANEL, font=ctk.CTkFont(size=11, weight="bold"))
        ssh_section_label.grid(row=6, column=0, sticky="w", padx=10, pady=(2, 2))

        ssh_grid = ctk.CTkFrame(left_frame, fg_color=self.BG_PANEL, border_width=0)
        ssh_grid.grid(row=7, column=0, sticky="ew", padx=10, pady=(0, 1))
        ssh_grid.grid_columnconfigure((0, 1), weight=1)
        ctk.CTkLabel(ssh_grid, text="IP", text_color=self.TEXT_SECOND, fg_color=self.BG_PANEL, font=ctk.CTkFont(size=8)).grid(row=0, column=0, sticky="w", pady=(0, 0))
        ctk.CTkLabel(ssh_grid, text="User", text_color=self.TEXT_SECOND, fg_color=self.BG_PANEL, font=ctk.CTkFont(size=8)).grid(row=0, column=1, sticky="w", pady=(0, 0))
        self.kali_ip_entry = ctk.CTkEntry(ssh_grid, placeholder_text="192.168.56.101", fg_color=self.BG_PANEL, text_color=self.TEXT_MAIN, height=20)
        self.kali_ip_entry.grid(row=1, column=0, sticky="ew", padx=(0, 4), pady=(0, 1))
        self.kali_user_entry = ctk.CTkEntry(ssh_grid, placeholder_text="kali", fg_color=self.BG_PANEL, text_color=self.TEXT_MAIN, height=20)
        self.kali_user_entry.grid(row=1, column=1, sticky="ew", padx=(4, 0), pady=(0, 1))

        ctk.CTkLabel(left_frame, text="Pass", text_color=self.TEXT_SECOND, fg_color=self.BG_PANEL, font=ctk.CTkFont(size=8)).grid(row=8, column=0, sticky="w", padx=10, pady=(0, 0))
        self.kali_pass_entry = ctk.CTkEntry(left_frame, placeholder_text="kali", show="*", fg_color=self.BG_PANEL, text_color=self.TEXT_MAIN, height=20)
        self.kali_pass_entry.grid(row=9, column=0, sticky="ew", padx=10, pady=(0, 2))

        self.test_conn_button = ctk.CTkButton(left_frame, text="🔌 Probar SSH", command=self._test_ssh_connection, fg_color="#1D9E75", hover_color="#16795d", text_color="#E1F5EE", height=24)
        self.test_conn_button.grid(row=10, column=0, sticky="ew", padx=10, pady=(0, 4))

        scan_section_label = ctk.CTkLabel(left_frame, text="ESCANEO", text_color="#534AB7", fg_color=self.BG_PANEL, font=ctk.CTkFont(size=11, weight="bold"))
        scan_section_label.grid(row=11, column=0, sticky="w", padx=10, pady=(0, 1))

        ctk.CTkLabel(left_frame, text="Objetivo", text_color=self.TEXT_SECOND, fg_color=self.BG_PANEL, font=ctk.CTkFont(size=9)).grid(row=12, column=0, sticky="w", padx=10, pady=(0, 0))
        self.target_entry = ctk.CTkEntry(left_frame, placeholder_text="ej. 10.0.0.5 o example.com", fg_color=self.BG_PANEL, text_color=self.TEXT_MAIN, height=20)
        self.target_entry.grid(row=13, column=0, sticky="ew", padx=10, pady=(0, 2))

        scan_opts = ctk.CTkFrame(left_frame, fg_color=self.BG_PANEL, border_width=0)
        scan_opts.grid(row=14, column=0, sticky="ew", padx=10, pady=(0, 2))
        scan_opts.grid_columnconfigure((0, 1), weight=1)
        self.enable_nikto = ctk.CTkCheckBox(
            scan_opts,
            text="Nikto",
            fg_color="#39FF14",
            hover_color="#32E612",
            checkmark_color="#0F1117",
            border_color="#39FF14",
            text_color=self.TEXT_SECOND,
        )
        self.enable_nikto.grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.enable_nuclei = ctk.CTkCheckBox(
            scan_opts,
            text="Nuclei",
            fg_color="#39FF14",
            hover_color="#32E612",
            checkmark_color="#0F1117",
            border_color="#39FF14",
            text_color=self.TEXT_SECOND,
        )
        self.enable_nuclei.grid(row=0, column=1, sticky="w", padx=(6, 0))

        self.quick_button = ctk.CTkButton(
            left_frame,
            text="⚡ Rápido",
            command=lambda: self._start_scan("quick"),
            fg_color="#185FA5",
            hover_color="#133f6d",
            text_color="#B5D4F4",
            height=24,
        )
        self.quick_button.grid(row=15, column=0, sticky="ew", padx=10, pady=(0, 2))

        scan_buttons = ctk.CTkFrame(left_frame, fg_color=self.BG_PANEL, border_width=0)
        scan_buttons.grid(row=16, column=0, sticky="ew", padx=10, pady=(0, 4))
        scan_buttons.grid_columnconfigure((0, 1), weight=1)
        self.full_button = ctk.CTkButton(
            scan_buttons,
            text="🛡 Completo",
            command=lambda: self._start_scan("full"),
            fg_color="#534AB7",
            hover_color="#3f338f",
            text_color="#EEEDFE",
            height=24,
        )
        self.full_button.grid(row=0, column=0, sticky="ew", padx=(0, 4))
        self.vuln_button = ctk.CTkButton(
            scan_buttons,
            text="🐛 Vuln",
            command=lambda: self._start_scan("vuln"),
            fg_color="#993C1D",
            hover_color="#7a2f16",
            text_color="#F5C4B3",
            height=24,
        )
        self.vuln_button.grid(row=0, column=1, sticky="ew", padx=(4, 0))

        ctk.CTkLabel(right_frame, text="Progreso del escaneo", text_color=self.TEXT_SECOND, fg_color=self.BG_WINDOW, font=ctk.CTkFont(size=14, weight="bold")).grid(row=0, column=0, sticky="nw", padx=16, pady=(16, 8))

        stats_frame = ctk.CTkFrame(right_frame, fg_color=self.BG_WINDOW, border_width=0)
        stats_frame.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 12))
        stats_frame.grid_columnconfigure((0, 1, 2), weight=1)

        crit_card = ctk.CTkFrame(stats_frame, fg_color="#2D1010", border_width=0.5, border_color="#791F1F", corner_radius=12, height=60)
        crit_card.grid(row=0, column=0, sticky="ew", padx=4)
        crit_card.grid_propagate(False)
        ctk.CTkLabel(crit_card, text="Críticas", text_color=self.TEXT_SECOND, fg_color="#2D1010").pack(anchor="w", padx=12, pady=(10, 0))
        self.crit_count_label = ctk.CTkLabel(crit_card, text=str(self.crit_count), text_color="#E24B4A", font=ctk.CTkFont(size=18, weight="bold"), fg_color="#2D1010")
        self.crit_count_label.pack(anchor="w", padx=12, pady=(0, 10))

        med_card = ctk.CTkFrame(stats_frame, fg_color="#1F1A0A", border_width=0.5, border_color="#854F0B", corner_radius=12, height=60)
        med_card.grid(row=0, column=1, sticky="ew", padx=4)
        med_card.grid_propagate(False)
        ctk.CTkLabel(med_card, text="Medias", text_color=self.TEXT_SECOND, fg_color="#1F1A0A").pack(anchor="w", padx=12, pady=(10, 0))
        self.med_count_label = ctk.CTkLabel(med_card, text=str(self.med_count), text_color="#EF9F27", font=ctk.CTkFont(size=18, weight="bold"), fg_color="#1F1A0A")
        self.med_count_label.pack(anchor="w", padx=12, pady=(0, 10))

        low_card = ctk.CTkFrame(stats_frame, fg_color="#0A1A10", border_width=0.5, border_color="#085041", corner_radius=12, height=60)
        low_card.grid(row=0, column=2, sticky="ew", padx=4)
        low_card.grid_propagate(False)
        ctk.CTkLabel(low_card, text="Bajas", text_color=self.TEXT_SECOND, fg_color="#0A1A10").pack(anchor="w", padx=12, pady=(10, 0))
        self.low_count_label = ctk.CTkLabel(low_card, text=str(self.low_count), text_color="#1D9E75", font=ctk.CTkFont(size=18, weight="bold"), fg_color="#0A1A10")
        self.low_count_label.pack(anchor="w", padx=12, pady=(0, 10))

        self.log_text = ctk.CTkTextbox(right_frame, fg_color="#0A0C12", text_color=self.TEXT_MAIN, corner_radius=10, height=180)
        self.log_text.grid(row=2, column=0, sticky="ew", padx=16, pady=(0, 8))
        try:
            tw = self.log_text.textbox
            tw.tag_configure('plus', foreground='#1D9E75')
            tw.tag_configure('warn', foreground='#EF9F27')
            tw.tag_configure('err', foreground='#E24B4A')
            tw.tag_configure('star', foreground='#378ADD')
            tw.tag_configure('default', foreground=self.TEXT_MAIN)
        except Exception:
            pass
        self.log_text.configure(state="disabled")

        anim_frame = ctk.CTkFrame(right_frame, fg_color="#0A0C12", corner_radius=10, border_width=0.5, border_color="#1A1D2A")
        anim_frame.grid(row=3, column=0, sticky="nsew", padx=16, pady=(0, 8))
        anim_frame.grid_rowconfigure(0, weight=1)
        anim_frame.grid_columnconfigure(0, weight=1)

        anim_inner = ctk.CTkFrame(anim_frame, fg_color="transparent", border_width=0)
        anim_inner.grid(row=0, column=0)

        self.anim_icon_label = ctk.CTkLabel(
            anim_inner, text="◈",
            font=ctk.CTkFont(family="Courier", size=40, weight="bold"),
            text_color="#1A1D2A", fg_color="transparent",
        )
        self.anim_icon_label.pack(pady=(0, 8))

        self.anim_msg_label = ctk.CTkLabel(
            anim_inner, text="Sistema en reposo",
            font=ctk.CTkFont(family="Courier", size=11),
            text_color="#252837", fg_color="transparent",
        )
        self.anim_msg_label.pack()

        self.report_button = ctk.CTkButton(right_frame, text="📄 Generar Reporte PDF", command=self._generate_report, fg_color="#7F77DD", hover_color="#6a61c6", text_color="#EEEDFE", height=34)
        self.report_button.grid(row=4, column=0, sticky="e", padx=16, pady=(0, 16))
        self.report_button.grid_remove()

    def _append_log(self, message: str):
        self.log_text.configure(state="normal")
        try:
            tw = self.log_text.textbox
            tag = 'default'
            if message.startswith('[+]'):
                tag = 'plus'
            elif message.startswith('[!]') or message.startswith('[WARN]'):
                tag = 'warn'
            elif message.startswith('[ERROR]') or message.startswith('[ERR]'):
                tag = 'err'
            elif message.startswith('[*]'):
                tag = 'star'
            tw.insert('end', f"{message}\n", tag)
        except Exception:
            self.log_text.insert("end", f"{message}\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _append_result(self, message: str):
        self.results_text.configure(state="normal")
        self.results_text.insert("end", f"{message}\n")
        self.results_text.see("end")
        self.results_text.configure(state="disabled")

    def _clear_results(self):
        self.results_text.configure(state="normal")
        self.results_text.delete("1.0", "end")
        self.results_text.configure(state="disabled")
        for child in self.results_buttons_frame.winfo_children():
            child.destroy()

    def _set_active_scan_button(self, scan_type: str):
        neon_green = "#39FF14"
        default_blue = "#0B3D91"
        default_hover = "#17418C"

        self.quick_button.configure(fg_color=neon_green if scan_type == "quick" else default_blue)
        self.full_button.configure(fg_color=neon_green if scan_type == "full" else default_blue)
        self.vuln_button.configure(fg_color=neon_green if scan_type == "vuln" else default_blue)

        self.quick_button.configure(hover_color="#9CFF7C" if scan_type == "quick" else default_hover)
        self.full_button.configure(hover_color="#9CFF7C" if scan_type == "full" else default_hover)
        self.vuln_button.configure(hover_color="#9CFF7C" if scan_type == "vuln" else default_hover)

    def _reset_scan_buttons(self):
        self._set_active_scan_button("")

    def _update_ssh_status(self, connected: bool):
        self.ssh_connected = connected
        if connected:
            self.ssh_status_label.configure(text="🟢 Kali conectado", text_color="#39FF14")
        else:
            self.ssh_status_label.configure(text="🔴 Sin conexión", text_color="#E24B4A")

    def _test_ssh_connection(self):
        kali_ip = self.kali_ip_entry.get().strip()
        kali_user = self.kali_user_entry.get().strip()
        kali_pass = self.kali_pass_entry.get().strip()

        if not kali_ip or not kali_user or not kali_pass:
            self._append_log("[ERROR] Complete IP, usuario y contraseña SSH antes de probar la conexión.")
            return

        self._append_log(f"[INFO] Probando conexión SSH a Kali {kali_ip}...")
        ssh_client = paramiko.SSHClient()
        ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            ssh_client.connect(
                hostname=kali_ip,
                username=kali_user,
                password=kali_pass,
                timeout=10,
                banner_timeout=10,
                auth_timeout=10,
            )
            stdin, stdout, stderr = ssh_client.exec_command("echo OK")
            result = stdout.read().decode("utf-8", errors="ignore").strip()
            ssh_client.close()
            if result == "OK":
                self._append_log("[OK] Conexión SSH a Kali establecida correctamente.")
                self._update_ssh_status(True)
            else:
                self._append_log(f"[OK] Conexión establecida, respuesta: {result}")
                self._update_ssh_status(True)
        except Exception as exc:
            self._append_log(f"[ERROR] Falló la conexión SSH: {exc}")
            self._update_ssh_status(False)

    def _resolve_domain(self):
        domain = self.domain_entry.get().strip()
        kali_ip = self.kali_ip_entry.get().strip()
        kali_user = self.kali_user_entry.get().strip()
        kali_pass = self.kali_pass_entry.get().strip()

        if not domain:
            self._append_result("[ERROR] Ingrese un dominio para resolver.")
            return

        if not kali_ip or not kali_user or not kali_pass:
            self._append_result("[ERROR] Complete la configuración SSH antes de resolver el dominio.")
            return

        self._clear_results()
        self._append_result(f"[INFO] Resolviendo dominio {domain}...")
        thread = threading.Thread(target=self._resolve_domain_thread, args=(kali_ip, kali_user, kali_pass, domain), daemon=True)
        thread.start()

    def _resolve_domain_thread(self, kali_ip: str, kali_user: str, kali_pass: str, domain: str):
        commands = [f"nslookup {domain}", f"host {domain}"]
        found_ips = set()

        for command in commands:
            self._append_result(f"[INFO] Ejecutando en Kali: {command}")
            result = self._exec_ssh_command(kali_ip, kali_user, kali_pass, command)
            if result.startswith("[ERROR]"):
                self._append_result(result)
                continue

            ips = self._parse_nslookup_ips(result)
            for ip in ips:
                if ip not in found_ips:
                    found_ips.add(ip)
                    self._append_result(f"[IP] {ip}")
                    self._create_use_ip_button(ip)

        if not found_ips:
            self._append_result("[WARN] No se encontró IP para el dominio.")

    def _parse_nslookup_ips(self, output: str) -> list:
        # First pass: identify the DNS server's own IPs to exclude them
        dns_ips = set()
        for line in output.splitlines():
            s = line.strip()
            low = s.lower()
            if low.startswith("server:") or (low.startswith("address:") and "#" in s):
                m = re.search(r"(?:\d{1,3}\.){3}\d{1,3}", s)
                if m:
                    dns_ips.add(m.group())

        # Second pass: extract all IPv4s that are not DNS server IPs
        ips = []
        seen = set()
        for line in output.splitlines():
            s = line.strip()
            if s.lower().startswith("server:"):
                continue
            for m in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", s):
                ip = m.group()
                if ip not in dns_ips and ip not in seen:
                    seen.add(ip)
                    ips.append(ip)
        return ips

    def _search_subdomains(self):
        domain = self.domain_entry.get().strip()
        kali_ip = self.kali_ip_entry.get().strip()
        kali_user = self.kali_user_entry.get().strip()
        kali_pass = self.kali_pass_entry.get().strip()

        if not domain:
            self._append_result("[ERROR] Ingrese un dominio para buscar subdominios.")
            return

        if not kali_ip or not kali_user or not kali_pass:
            self._append_result("[ERROR] Complete la configuración SSH antes de buscar subdominios.")
            return

        self._clear_results()
        self._append_result(f"[INFO] Buscando subdominios para {domain}...")
        thread = threading.Thread(target=self._search_subdomains_thread, args=(kali_ip, kali_user, kali_pass, domain), daemon=True)
        thread.start()

    def _search_subdomains_thread(self, kali_ip: str, kali_user: str, kali_pass: str, domain: str):
        commands = [f"sublist3r -d {domain}", f"nmap --script dns-brute {domain}"]
        found_subdomains = set()

        for command in commands:
            self._append_result(f"[INFO] Ejecutando en Kali: {command}")
            result = self._exec_ssh_command(kali_ip, kali_user, kali_pass, command)
            if result.startswith("[ERROR]"):
                self._append_result(result)
                continue

            subdomains = re.findall(r"[a-zA-Z0-9_\-]+\.{1,2}" + re.escape(domain), result)
            for subdomain in subdomains:
                if subdomain not in found_subdomains:
                    found_subdomains.add(subdomain)
                    self._append_result(f"[SUBDOMINO] {subdomain}")
                    self._create_use_ip_button(subdomain)

        if not found_subdomains:
            self._append_result("[WARN] No se encontraron subdominios.")

    def _create_use_ip_button(self, value: str):
        card = ctk.CTkFrame(self.results_buttons_frame, fg_color=self.BG_HEADER, corner_radius=8)
        card.pack(fill="x", padx=10, pady=6)
        lbl = ctk.CTkLabel(card, text=value, text_color=self.TEXT_MAIN, fg_color=self.BG_HEADER)
        lbl.pack(side="left", padx=8, pady=8)
        use_btn = ctk.CTkButton(card, text="Usar →", command=lambda v=value: self._set_target_value(v), fg_color="#1D9E75", hover_color="#16795d", text_color="#E1F5EE", width=80)
        use_btn.pack(side="right", padx=8, pady=8)

    def _set_target_value(self, value: str):
        self.target_entry.delete(0, "end")
        self.target_entry.insert(0, value)

    def _exec_ssh_command(self, kali_ip: str, kali_user: str, kali_pass: str, command: str) -> str:
        ssh_client = paramiko.SSHClient()
        ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            ssh_client.connect(
                hostname=kali_ip,
                username=kali_user,
                password=kali_pass,
                timeout=15,
                banner_timeout=15,
                auth_timeout=15,
            )
            stdin, stdout, stderr = ssh_client.exec_command(command)
            output = stdout.read().decode("utf-8", errors="ignore")
            error = stderr.read().decode("utf-8", errors="ignore")
            ssh_client.close()
            if error:
                return f"[ERROR] {error.strip()}"
            return output.strip() or "[INFO] Comando ejecutado sin salida."
        except Exception as exc:
            return f"[ERROR] Falló SSH: {exc}"

    def _start_scan(self, scan_type: str):
        kali_ip = self.kali_ip_entry.get().strip()
        kali_user = self.kali_user_entry.get().strip()
        kali_pass = self.kali_pass_entry.get().strip()
        target = self.target_entry.get().strip()

        if not kali_ip or not kali_user or not kali_pass or not target:
            self._append_log("[ERROR] Complete todos los campos antes de iniciar el escaneo.")
            return

        self.report_button.grid_remove()
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")
        self.nmap_data = []
        self.nikto_data = []
        self.nuclei_data = []
        self.scan_output = ""

        self._set_active_scan_button(scan_type)
        self._start_spinner("Iniciando escaneo...")
        thread = threading.Thread(target=self._scan_thread, args=(scan_type, kali_ip, kali_user, kali_pass, target), daemon=True)
        thread.start()

    def _scan_thread(self, scan_type: str, ssh_host: str, ssh_user: str, ssh_password: str, target: str):
        self._append_log(f"[INFO] Iniciando escaneo {scan_type} para {target}...")

        if scan_type == "quick":
            self._append_log("[INFO] Ejecutando Nmap Quick Scan...")
            output = quick_scan(ssh_host, ssh_user, ssh_password, target)
        elif scan_type == "full":
            self._append_log("[INFO] Ejecutando Nmap Full Scan...")
            output = full_scan(ssh_host, ssh_user, ssh_password, target)
        else:
            self._append_log("[INFO] Ejecutando Nmap Vulnerability Scan...")
            output = vuln_scan(ssh_host, ssh_user, ssh_password, target)

        if output.startswith("ERROR:"):
            self._append_log(output)
            self._stop_spinner(False)
            return

        self.scan_output = output
        self.nmap_data = parse_nmap_output(output)
        self._append_log(f"[OK] Nmap completado: {len(self.nmap_data)} puertos detectados.")

        if self.enable_nikto.get():
            self._append_log("[INFO] Ejecutando Nikto...")
            nikto_output = run_nikto_scan(ssh_host, ssh_user, ssh_password, target)
            if nikto_output.startswith("ERROR:"):
                self._append_log(nikto_output)
            else:
                self.nikto_data = parse_nikto_output(nikto_output)
                self._append_log(f"[OK] Nikto completado: {len(self.nikto_data)} hallazgos.")
                self._update_severity_counts()

        if self.enable_nuclei.get():
            self._append_log("[INFO] Ejecutando Nuclei...")
            nuclei_output = run_nuclei_scan(ssh_host, ssh_user, ssh_password, target)
            if nuclei_output.startswith("ERROR:"):
                self._append_log(nuclei_output)
            else:
                self.nuclei_data = parse_nuclei_output(nuclei_output)
                self._append_log(f"[OK] Nuclei completado: {len(self.nuclei_data)} hallazgos.")
                self._update_severity_counts()

        self._append_log("[INFO] Escaneo finalizado.")
        self._stop_spinner(True)
        self.report_button.grid()

    def _start_spinner(self, label: str = "Escaneando..."):
        self._spinner_running = True
        self._spinner_index = 0
        self.anim_msg_label.configure(text=label, text_color="#7F77DD")
        self._animate_spinner()

    def _stop_spinner(self, success: bool = True):
        self._spinner_running = False
        if success:
            self.anim_icon_label.configure(text="◉", font=ctk.CTkFont(family="Courier", size=40, weight="bold"), text_color="#1D9E75")
            self.anim_msg_label.configure(text="Escaneo completado  ✓", text_color="#1D9E75")
        else:
            self.anim_icon_label.configure(text="◈", font=ctk.CTkFont(family="Courier", size=40, weight="bold"), text_color="#E24B4A")
            self.anim_msg_label.configure(text="Error durante el escaneo", text_color="#E24B4A")

    def _animate_spinner(self):
        if not self._spinner_running:
            return
        idx = self._spinner_index
        frame = _SPINNER_FRAMES[idx % len(_SPINNER_FRAMES)]
        msg = _SCAN_MESSAGES[(idx // 12) % len(_SCAN_MESSAGES)]
        self.anim_icon_label.configure(
            text=frame,
            font=ctk.CTkFont(family="Courier", size=42, weight="bold"),
            text_color="#7F77DD",
        )
        self.anim_msg_label.configure(text=msg, text_color="#534AB7")
        self._spinner_index += 1
        self.after(100, self._animate_spinner)

    def _update_severity_counts(self):
        crit = 0
        med = 0
        low = 0
        for item in self.nikto_data + self.nuclei_data:
            sev = (item.get("severidad") or "").strip().lower()
            if sev in ("alta", "critical", "high"):
                crit += 1
            elif sev in ("media", "medium"):
                med += 1
            elif sev in ("baja", "low"):
                low += 1
        self.crit_count = crit
        self.med_count = med
        self.low_count = low
        self.crit_count_label.configure(text=str(crit))
        self.med_count_label.configure(text=str(med))
        self.low_count_label.configure(text=str(low))

    def _generate_report(self):
        def _run():
            try:
                target = self.target_entry.get().strip()
                reports_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
                os.makedirs(reports_dir, exist_ok=True)
                output_path = os.path.join(reports_dir, f"sentinel_report_{int(time.time())}.pdf")
                self._append_log("[INFO] Generando reporte PDF...")
                generate_report(target, self.nmap_data, self.nikto_data, self.nuclei_data, output_path)
                self._append_log(f"[OK] Reporte guardado en: {output_path}")
            except Exception as e:
                self._append_log(f"[ERROR] Fallo al generar reporte: {e}")
        threading.Thread(target=_run, daemon=True).start()


if __name__ == "__main__":
    app = SentinelGUI()
    app.mainloop()
