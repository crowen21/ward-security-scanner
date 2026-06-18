# Sentinel - Pentesting Scanner GUI

## 1. ¿Qué es Sentinel y para qué sirve?

**Sentinel** es una herramienta de pentesting visual diseñada para facilitar escaneos de seguridad integrados. Permite:

- **Reconocimiento automático**: Resolución de IPs y búsqueda de subdominios
- **Escaneos de seguridad integrados**: 
  - Nikto (escaneo web)
  - Nuclei (detección de vulnerabilidades)
- **Gestión remota**: Conexión SSH a máquina Kali Linux
- **Generación de reportes**: Exportación a PDF
- **Interfaz moderna**: GUI visual con customtkinter, tema oscuro profesional

**Objetivo principal**: Automatizar tareas comunes de pentesting reduciendo tiempo de configuración manual.

---

## 2. Arquitectura General del Proyecto

```
Ciberseguridad Python/
├── gui.py                          # Interfaz principal (customtkinter)
├── modules/
│   ├── domain_scanner.py          # Resolución de dominios y subdominios
│   ├── nikto_scanner.py           # Integración con Nikto
│   ├── nuclei_scanner.py          # Integración con Nuclei
│   ├── ssh_manager.py             # Gestión conexiones SSH (paramiko)
│   └── report_generator.py        # Generación de reportes PDF
├── CONTEXT.md                      # Este archivo
└── README.md                       # Documentación general
```

### Stack Tecnológico

- **GUI**: customtkinter (tema oscuro moderno)
- **Conexión remota**: paramiko (SSH)
- **Reportes**: reportlab (PDF)
- **Escaneo**: Nikto, Nuclei, dig, host (comandos CLI)

---

## 3. Descripción de Cada Módulo Creado

### `modules/domain_scanner.py`
- Resolución de IPs: `dig` / `host`
- Búsqueda de subdominios: APIs públicas o wordlists
- Manejo de timeouts y excepciones
- Integración con threading para no bloquear GUI

### `modules/nikto_scanner.py`
- Ejecución remota de Nikto en Kali
- Parseo de resultados
- Mapeo de severidades (Crítica/Media/Baja)
- Streaming de output en vivo

### `modules/nuclei_scanner.py`
- Ejecución de Nuclei con templates
- Configuración de severidades
- Output en JSON para parseo
- Soporte a templates custom

### `modules/ssh_manager.py`
- Conexión con autenticación por contraseña
- Manejo de errores de conexión
- Validación de disponibilidad de Kali
- Reutilización de conexiones

### `modules/report_generator.py`
- Generación de PDF con reportlab
- Tablas de resultados por severidad
- Headers/footers personalizados
- Exportación a ruta configurable

---

## 4. Estado Actual de la GUI

### Disposición de Componentes

**Columna Izquierda (38% ancho)**: Controles y entrada de datos
- **RECONOCIMIENTO**: Domain entry, botones resolver IP/subdominios, textbox de resultados
- **SSH**: Campos para IP Kali, usuario, contraseña, botón prueba
- **ESCANEO**: Target entry, checkboxes (Nikto/Nuclei), botones escaneo

**Columna Derecha (62% ancho)**: Visualización de progreso
- **Header**: "Progreso del escaneo"
- **Tarjetas de severidad**: Críticas, Medias, Bajas (con contadores)
- **Log textbox**: Output en vivo con colores por tipo

### Indicador de Estado SSH
- **Conectado**: 🟢 "Kali conectado" (verde #39FF14)
- **Desconectado**: 🔴 "Sin conexión" (rojo #E24B4A)

### Dimensiones Actuales
- **Ventana**: 1280x750 (mín. 900x600)
- **Textbox resultados**: 15px (ultra-compacto)
- **Entry fields**: 20-22px
- **Botones**: 24px
- **Padding horizontal**: 10px

---

## 5. Colores y Estilo Definido

### Paleta Principal
```
VENTANA:      #0F1117 (negro profundo)
PANEL:        #13151F (gris muy oscuro)
HEADER:       #1A1D27 (gris oscuro)
TEXTO:        #E8EAED (blanco suave)
TEXTO_SEC:    #8B8B8B (gris medio)
ACENTO:       #534AB7 (púrpura)
```

### Colores de Botones por Función
```
🔍 Resolver IP:     #3C3489 (púrpura oscuro)
🌐 Subdominios:     #26215C (púrpura más oscuro)
🔌 Probar SSH:      #1D9E75 (verde éxito)
⚡ Rápido:          #185FA5 (azul)
🛡 Completo:        #534AB7 (púrpura)
🐛 Vulnerabilidades: #993C1D (rojo-marrón)
📄 Reporte PDF:     #7F77DD (púrpura claro)
```

### Severidades (Tarjetas)
```
CRÍTICAS:   #2D1010 (rojo muy oscuro)
MEDIAS:     #1F1A0A (naranja muy oscuro)
BAJAS:      #0A1A10 (verde muy oscuro)
```

### Emojis Unicode
- 🔍 Resolver IP
- 🌐 Subdominos
- 🔌 Probar SSH
- ⚡ Escaneo rápido
- 🛡 Escaneo completo
- 🐛 Vulnerabilidades
- 📄 Reporte PDF
- 🟢 Conectado
- 🔴 Desconectado

---

## 6. Próximos Pasos Pendientes

### Fase 1: Control de versiones
- [ ] Instalar Git: `winget install Git.Git`
- [ ] Inicializar repo: `git init`
- [ ] Crear `.gitignore` (excluir venv, __pycache__, *.pyc)
- [ ] Subir a GitHub

### Fase 2: Conectividad Kali
- [ ] Configurar VirtualBox con Kali Linux
- [ ] Establecer red NAT/Puente para conectividad
- [ ] Validar IP Kali desde Windows
- [ ] Prueba de SSH: `ssh kali@[IP]`

### Fase 3: Optimización GUI
- [ ] **Reducir área RECONOCIMIENTO a 60px** (limitar textbox resultados)
- [ ] Implementar scroll interno en textbox si es necesario
- [ ] **Área de progreso en columna derecha**: Barra visual de escaneo %

### Fase 4: Testing
- [ ] Primer escaneo real contra objetivo de prueba
- [ ] Validar parsing de resultados
- [ ] Generar reporte PDF
- [ ] Verificar integración SSH

### Fase 5: Mejoras futuras
- [ ] Historial de escaneos (base de datos SQLite)
- [ ] Configuración guardable (XML/JSON)
- [ ] Exportación a formatos adicionales (JSON, XML)
- [ ] Dashboard de vulnerabilidades por dominio

---

## 7. Comandos para Ejecutar el Proyecto

### Instalación de dependencias
```bash
# Instalar paquetes requeridos
py -m pip install reportlab paramiko customtkinter

# Opcionalmente (desarrollo)
py -m pip install black pylint
```

### Ejecución
```bash
# Cambiar a directorio del proyecto
cd "C:\Users\16306197\Desktop\Ciberseguridad Python"

# Ejecutar GUI
py gui.py
```

### Verificar instalación
```bash
# Verificar customtkinter
py -c "import customtkinter; print(customtkinter.__version__)"

# Verificar paramiko
py -c "import paramiko; print(paramiko.__version__)"

# Verificar reportlab
py -c "import reportlab; print(reportlab.__version__)"
```

---

## 8. Configuración SSH para Kali en VirtualBox

### Paso 1: Configurar VirtualBox
1. Crear máquina virtual Kali Linux
2. Asignar al menos 2GB RAM, 20GB disco
3. Configuración de red:
   - **Adaptador 1**: NAT (para internet)
   - **Adaptador 2**: Host-only (para SSH desde Windows)

### Paso 2: Configurar Kali
```bash
# En Kali, instalar SSH si no está disponible
sudo apt-get install openssh-server

# Iniciar servicio SSH
sudo systemctl start ssh
sudo systemctl enable ssh

# Verificar IP (Host-only adapter)
ip addr show

# Nota: Buscar interfaz vboxnet0 y su IP
```

### Paso 3: Obtener IP Kali
```bash
# En Kali, ejecutar:
hostname -I

# Ejemplo de salida:
# 10.0.2.15 (NAT)
# 192.168.56.101 (Host-only) ← Usar esta para SSH
```

### Paso 4: Validar desde Windows
```bash
# En PowerShell de Windows
ping 192.168.56.101

# Si responde, probar SSH (usuario: kali, password: kali)
ssh kali@192.168.56.101
```

### Paso 5: Configurar en Sentinel
En la GUI, ingresar:
- **IP Kali**: `192.168.56.101`
- **Usuario SSH**: `kali`
- **Contraseña SSH**: `kali` (o la que configuraste)
- Hacer clic en 🔌 **Probar SSH**
- Debe mostrar 🟢 **Kali conectado**

### Solución de problemas SSH

**Conexión rechazada**
```bash
# Verificar que SSH está corriendo en Kali
sudo systemctl status ssh

# Si no está, iniciar
sudo systemctl start ssh
```

**Timeout de conexión**
```bash
# Verificar que el adaptador host-only está activo
# En VirtualBox:
# File → Preferences → Network → Host-only Networks
# Asegurar que vboxnet0 existe y está activo
```

**Autenticación fallida**
```bash
# Verificar usuario/contraseña en Kali
# Usuario default: kali
# Contraseña default: kali

# Si cambió, actualizar en Sentinel
```

---

## Notas Técnicas

### Threading en GUI
Todos los escaneos se ejecutan en threads separados para no congelar la interfaz:
- Resolución de dominios: thread
- Escaneo Nikto: thread + SSH remoto
- Escaneo Nuclei: thread + SSH remoto
- Generación PDF: thread

### Formateo de Output en Log
- `[+]` = Éxito (verde)
- `[!]` = Advertencia (naranja)
- `[✱]` = Info importante (azul)
- `[x]` = Error (rojo)

### Ruta de Reportes
Por defecto, los PDFs se guardan en:
```
C:\Users\16306197\Desktop\Ciberseguridad Python\reports\
```

---

## Estado de Desarrollo

**Última actualización**: Junio 2026
**Versión**: 0.1.0-beta
**Estado**: En desarrollo activo

**Completado**:
✅ Interfaz GUI completa con customtkinter
✅ Diseño visual profesional oscuro
✅ Integración SSH paramiko
✅ Módulos base de escaneo
✅ Generador de reportes PDF

**En progreso**:
🟡 Optimización de layout (ultra-compacto)
🟡 Pruebas de conectividad Kali

**Pendiente**:
⭕ Testing real de escaneos
⭕ Historial de resultados
⭕ Dashboard mejorado

---

**Autor**: Estudiante de Ciberseguridad
**Licencia**: Educativa (uso personal/aprendizaje)
**Contribuciones**: Bienvenidas en repositorio futuro de GitHub
