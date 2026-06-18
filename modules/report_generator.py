from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


COLOR_HEADER = colors.HexColor("#0B3D91")  # Azul oscuro profesional
COLOR_CRITICAL = colors.HexColor("#990000")
COLOR_HIGH = colors.HexColor("#E65C00")
COLOR_MEDIUM = colors.HexColor("#D4A017")
COLOR_LOW = colors.HexColor("#2E8B57")


def _get_style_sheet():
    styles = getSampleStyleSheet()
    if "Title" not in styles:
        styles.add(ParagraphStyle(name="Title", fontSize=26, leading=32, alignment=1, textColor=COLOR_HEADER))
    if "Subtitle" not in styles:
        styles.add(ParagraphStyle(name="Subtitle", fontSize=14, leading=18, alignment=1, textColor=colors.black))
    if "Heading" not in styles:
        styles.add(ParagraphStyle(name="Heading", fontSize=16, leading=20, textColor=COLOR_HEADER, spaceAfter=12))
    if "Normal" not in styles:
        styles.add(ParagraphStyle(name="Normal", fontSize=11, leading=14, textColor=colors.black))
    if "SmallGray" not in styles:
        styles.add(ParagraphStyle(name="SmallGray", fontSize=9, leading=12, textColor=colors.gray))
    return styles


def _severity_color(severity: str):
    severity = (severity or "").strip().lower()
    if severity in ["crítico", "critico", "critical"]:
        return COLOR_CRITICAL
    if severity in ["alto", "high"]:
        return COLOR_HIGH
    if severity in ["medio", "medium"]:
        return COLOR_MEDIUM
    return COLOR_LOW


def _format_severity_label(severity: str):
    severity = (severity or "").strip().lower()
    if severity in ["crítico", "critico", "critical"]:
        return "Crítico"
    if severity in ["alto", "high"]:
        return "Alto"
    if severity in ["medio", "medium"]:
        return "Medio"
    return "Bajo"


def _risk_level(nmap_data: list, nikto_data: list, nuclei_data: list) -> str:
    count = {"critico": 0, "alto": 0, "medio": 0, "bajo": 0}
    for item in (nikto_data or []):
        sev = _format_severity_label(item.get("severidad", ""))
        if sev == "Crítico":
            count["critico"] += 1
        elif sev == "Alto":
            count["alto"] += 1
        elif sev == "Medio":
            count["medio"] += 1
        else:
            count["bajo"] += 1
    for item in (nuclei_data or []):
        sev = _format_severity_label(item.get("severidad", ""))
        if sev == "Crítico":
            count["critico"] += 1
        elif sev == "Alto":
            count["alto"] += 1
        elif sev == "Medio":
            count["medio"] += 1
        else:
            count["bajo"] += 1
    if count["critico"] > 0:
        return "Crítico"
    if count["alto"] > 0:
        return "Alto"
    if count["medio"] > 0:
        return "Medio"
    return "Bajo"


def _counts_by_severity(nikto_data: list, nuclei_data: list):
    totals = {"Crítico": 0, "Alto": 0, "Medio": 0, "Bajo": 0}
    for item in (nikto_data or []) + (nuclei_data or []):
        label = _format_severity_label(item.get("severidad", ""))
        totals[label] = totals.get(label, 0) + 1
    return totals


def generate_report(target, nmap_data, nikto_data, nuclei_data, output_path):
    """Genera un reporte PDF completo de Sentinel."""
    scan_date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    overall_risk = _risk_level(nmap_data, nikto_data, nuclei_data)
    styles = _get_style_sheet()
    document = SimpleDocTemplate(output_path, pagesize=letter, rightMargin=0.75 * inch, leftMargin=0.75 * inch, topMargin=0.75 * inch, bottomMargin=0.75 * inch)
    elements = []

    # Portada
    elements.append(Paragraph("Sentinel Security Report", styles["Title"]))
    elements.append(Spacer(1, 0.3 * inch))
    elements.append(Paragraph(f"Fecha del escaneo: {scan_date}", styles["Subtitle"]))
    elements.append(Paragraph(f"Objetivo analizado: {target}", styles["Subtitle"]))
    elements.append(Paragraph(f"Nivel de riesgo general: <b>{overall_risk}</b>", styles["Subtitle"]))
    elements.append(Spacer(1, 0.6 * inch))
    elements.append(Paragraph("Resumen ejecutivo", styles["Heading"]))

    totals = _counts_by_severity(nikto_data, nuclei_data)
    summary_table = [
        [Paragraph("Severidad", styles["Normal"]), Paragraph("Conteo", styles["Normal"])],
        [Paragraph("Crítico", styles["Normal"]), Paragraph(str(totals["Crítico"]), styles["Normal"])],
        [Paragraph("Alto", styles["Normal"]), Paragraph(str(totals["Alto"]), styles["Normal"])],
        [Paragraph("Medio", styles["Normal"]), Paragraph(str(totals["Medio"]), styles["Normal"])],
        [Paragraph("Bajo", styles["Normal"]), Paragraph(str(totals["Bajo"]), styles["Normal"])]
    ]
    table = Table(summary_table, colWidths=[3 * inch, 1.5 * inch])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), COLOR_HEADER),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("BACKGROUND", (0, 1), (-1, 1), colors.whitesmoke),
        ("BACKGROUND", (0, 2), (-1, 2), colors.lightcoral),
        ("BACKGROUND", (0, 3), (-1, 3), colors.lightgoldenrodyellow),
        ("BACKGROUND", (0, 4), (-1, 4), colors.lightgreen),
    ]))
    elements.append(table)
    elements.append(Spacer(1, 0.4 * inch))

    # Resultados Nmap
    elements.append(Paragraph("Resultados Nmap", styles["Heading"]))
    nmap_table_data = [["Puerto", "Estado", "Servicio", "Versión"]]
    for item in (nmap_data or []):
        nmap_table_data.append([
            item.get("puerto", ""),
            item.get("estado", ""),
            item.get("servicio", ""),
            item.get("version", ""),
        ])
    if len(nmap_table_data) == 1:
        nmap_table_data.append(["No hay resultados", "", "", ""])
    nmap_table = Table(nmap_table_data, colWidths=[1.2 * inch, 1.2 * inch, 2.2 * inch, 2.2 * inch])
    nmap_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), COLOR_HEADER),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    elements.append(nmap_table)
    elements.append(Spacer(1, 0.4 * inch))

    # Resultados Nikto
    elements.append(Paragraph("Resultados Nikto", styles["Heading"]))
    if nikto_data:
        for item in nikto_data:
            severity_label = _format_severity_label(item.get("severidad", ""))
            color = _severity_color(item.get("severidad", ""))
            bullet = f"• <font color='{color.hexval()}'>[{severity_label}]</font> {item.get('descripcion', '')}"
            elements.append(Paragraph(bullet, styles["Normal"]))
            elements.append(Spacer(1, 0.08 * inch))
    else:
        elements.append(Paragraph("No hay hallazgos de Nikto.", styles["Normal"]))
    elements.append(Spacer(1, 0.4 * inch))

    # Resultados Nuclei
    elements.append(Paragraph("Resultados Nuclei", styles["Heading"]))
    nuclei_table_data = [["Template ID", "Nombre", "Severidad", "URL Afectada"]]
    for item in (nuclei_data or []):
        nuclei_table_data.append([
            item.get("template_id", ""),
            item.get("nombre", ""),
            _format_severity_label(item.get("severidad", "")),
            item.get("url_afectada", ""),
        ])
    if len(nuclei_table_data) == 1:
        nuclei_table_data.append(["No hay resultados", "", "", ""])
    nuclei_table = Table(nuclei_table_data, colWidths=[1.4 * inch, 2.3 * inch, 1.1 * inch, 2.0 * inch])
    nuclei_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), COLOR_HEADER),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    elements.append(nuclei_table)

    document.build(elements)
