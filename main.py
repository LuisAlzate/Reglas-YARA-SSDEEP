import os
import json
import datetime
import threading
import shutil
import hashlib  # Para la extracción estricta del SHA-256
from tkinter import messagebox, ttk
import customtkinter as ctk
import yara
import ssdeep
import requests  # Para la comunicación asíncrona con la API de VirusTotal
from PIL import Image, ImageTk

# Enlace óptimo con el motor gráfico nativo de Ubuntu
import matplotlib
matplotlib.use('TkAgg')  # Forza explícitamente el backend de Tkinter del sistema
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

# ================= CONFIGURACIÓN DE APIS DEL SOC =================
VT_API_KEY = "TU_API_KEY_AQUI"  # <-- Reemplaza esto con tu llave de VirusTotal
# =================================================================

# Configuración estética del entorno Dark
ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")

class AnalizadorMalwareApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("BeTek Malware Analyzer - YARA, SSDeep & VirusTotal Threat Intel")
        self.geometry("1350x850")

        # Archivos de persistencia en disco plano
        self.CONFIG_FILE = "config.json"
        self.LOG_FILE = "detecciones.log"
        self.archivo_seleccionado_tabla = None  # Para el tracking del Warning de VT
        self.cargar_configuracion()

        # Grid Layout Principal (Panel Lateral + Contenedor Operativo)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        # ================= PANEL LATERAL DE CONFIGURACIONES =================
        self.sidebar_frame = ctk.CTkFrame(self, width=300, corner_radius=0)
        self.sidebar_frame.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        
        self.title_label = ctk.CTkLabel(self.sidebar_frame, text="CONFIGURACIÓN", font=ctk.CTkFont(size=16, weight="bold"))
        self.title_label.pack(padx=20, pady=(20, 10))

        self.lbl_path_yara = ctk.CTkLabel(self.sidebar_frame, text="Ruta de Reglas YARA:")
        self.lbl_path_yara.pack(padx=20, pady=(5, 0), anchor="w")
        self.entry_path_yara = ctk.CTkEntry(self.sidebar_frame, width=260)
        self.entry_path_yara.insert(0, self.config_data["ruta_reglas_yara"])
        self.entry_path_yara.pack(padx=20, pady=5)

        self.lbl_path_secure = ctk.CTkLabel(self.sidebar_frame, text="Carpeta de Cuarentena Segura:")
        self.lbl_path_secure.pack(padx=20, pady=(5, 0), anchor="w")
        self.entry_path_secure = ctk.CTkEntry(self.sidebar_frame, width=260)
        self.entry_path_secure.insert(0, self.config_data["ruta_muestras_seguras"])
        self.entry_path_secure.pack(padx=20, pady=5)

        self.lbl_ssdeep_th = ctk.CTkLabel(self.sidebar_frame, text="Umbral Mínimo SSDeep (%):")
        self.lbl_ssdeep_th.pack(padx=20, pady=(5, 0), anchor="w")
        self.entry_ssdeep_th = ctk.CTkEntry(self.sidebar_frame, width=260)
        self.entry_ssdeep_th.insert(0, str(self.config_data["umbral_ssdeep_minimo"]))
        self.entry_ssdeep_th.pack(padx=20, pady=5)

        # Gestión Dinámica de Muestras Base SSDeep
        self.lbl_ssdeep_profiles = ctk.CTkLabel(self.sidebar_frame, text="Muestras Perfiladas SSDeep:", font=ctk.CTkFont(weight="bold"))
        self.lbl_ssdeep_profiles.pack(padx=20, pady=(15, 0), anchor="w")
        
        self.btn_add_ssdeep_sample = ctk.CTkButton(self.sidebar_frame, text="+ Agregar Muestra Base SSDeep", fg_color="#3A7FF6", command=self.agregar_muestra_ssdeep_dinamica)
        self.btn_add_ssdeep_sample.pack(padx=20, pady=5)

        self.txt_ssdeep_list = ctk.CTkTextbox(self.sidebar_frame, height=90, width=260, font=("Courier", 10))
        self.txt_ssdeep_list.pack(padx=20, pady=5)
        self.actualizar_lista_visual_ssdeep()

        self.btn_save_config = ctk.CTkButton(self.sidebar_frame, text="Guardar Cambios Generales", fg_color="green", command=self.guardar_configuracion)
        self.btn_save_config.pack(padx=20, pady=15)

        # ================= PANEL PRINCIPAL DERECHO =================
        self.main_frame = ctk.CTkFrame(self)
        self.main_frame.grid(row=0, column=1, sticky="nsew", padx=10, pady=10)
        self.main_frame.grid_columnconfigure(0, weight=1)
        self.main_frame.grid_rowconfigure(1, weight=1)

        # Encabezado Superior (Botones de Análisis + Logo BeTek)
        self.header_frame = ctk.CTkFrame(self.main_frame, fg_color="transparent")
        self.header_frame.grid(row=0, column=0, sticky="ew", padx=20, pady=10)
        self.header_frame.grid_columnconfigure(0, weight=1)

        self.actions_frame = ctk.CTkFrame(self.header_frame, fg_color="transparent")
        self.actions_frame.grid(row=0, column=0, sticky="w")

        self.btn_analizar_file = ctk.CTkButton(self.actions_frame, text="Analizar Archivo Único", command=lambda: self.iniciar_analisis(target_type="file"))
        self.btn_analizar_file.grid(row=0, column=0, padx=5)

        self.btn_analizar_dir = ctk.CTkButton(self.actions_frame, text="Analizar Directorio", command=lambda: self.iniciar_analisis(target_type="dir"))
        self.btn_analizar_dir.grid(row=0, column=1, padx=5)

        self.btn_render_charts = ctk.CTkButton(self.actions_frame, text="📊 Generar Gráficas", fg_color="#8A2BE2", command=self.renderizar_graficas_desde_log)
        self.btn_render_charts.grid(row=0, column=2, padx=5)

        self.logo_label = ctk.CTkLabel(self.header_frame, text="[ Logo ]")
        self.logo_label.grid(row=0, column=1, padx=20, sticky="e")
        self.cargar_logo_presentacion()

        # ================= PESTAÑAS DEL CENTRO DE MANDO =================
        self.tab_view = ctk.CTkTabview(self.main_frame)
        self.tab_view.grid(row=1, column=0, sticky="nsew", padx=20, pady=5)
        
        self.tab_tabla = self.tab_view.add("Resultados (Tabla)")
        self.tab_graficos = self.tab_view.add("Métricas (Gráficos)")

        # Pestaña 1: Configuración de la Tabla e Inyección de Filtros Tácticos
        self.tab_tabla.grid_columnconfigure(0, weight=1)
        self.tab_tabla.grid_rowconfigure(1, weight=1)
        
        # --- CONTENEDOR HORIZONTAL DE FILTROS Y CONTROLES DE LIMPIEZA ---
        self.filter_frame = ctk.CTkFrame(self.tab_tabla, fg_color="transparent")
        self.filter_frame.grid(row=0, column=0, sticky="w", padx=5, pady=5)

        self.btn_filter_all = ctk.CTkButton(self.filter_frame, text="📋 Mostrar Todos", width=110, fg_color="#1f538d", command=lambda: self.cargar_historial_en_tabla(filtro="todos"))
        self.btn_filter_all.grid(row=0, column=0, padx=3)

        self.btn_filter_clean = ctk.CTkButton(self.filter_frame, text="🟢 Solo Limpios", width=110, fg_color="#28a745", hover_color="#218838", command=lambda: self.cargar_historial_en_tabla(filtro="limpios"))
        self.btn_filter_clean.grid(row=0, column=1, padx=3)

        self.btn_filter_threats = ctk.CTkButton(self.filter_frame, text="🔴 Solo Amenazas", width=120, fg_color="#dc3545", hover_color="#c82333", command=lambda: self.cargar_historial_en_tabla(filtro="amenazas"))
        self.btn_filter_threats.grid(row=0, column=2, padx=3)

        # ¡NUEVO! Botón dinámico interactivo para consultar la API de VirusTotal (Inicia deshabilitado / Color Naranja)
        self.btn_vt_query = ctk.CTkButton(self.filter_frame, text="⚠️ Consultar VirusTotal (SHA-256)", fg_color="#e67e22", hover_color="#d35400", state="disabled", command=self.ejecutar_consulta_vt_asincrona)
        self.btn_vt_query.grid(row=0, column=3, padx=15)

        self.btn_hide_view = ctk.CTkButton(self.filter_frame, text="🧹 Ocultar Vista", width=110, fg_color="#4A4A4A", hover_color="#5B5B5B", command=lambda: self.cargar_historial_en_tabla(filtro="vacio"))
        self.btn_hide_view.grid(row=0, column=4, padx=(15, 3)) 

        self.btn_clear_log = ctk.CTkButton(self.filter_frame, text="🗑️ Limpiar Logs", width=110, fg_color="#5c1d24", hover_color="#721c24", command=self.limpiar_historial_log_total)
        self.btn_clear_log.grid(row=0, column=5, padx=3)

        # Diseño de la Tabla Estructurada Treeview con Tags de Color (Semáforo SOC)
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background="#2a2a2a", foreground="white", rowheight=25, fieldbackground="#2a2a2a")
        
        # Mapeo de colores del semáforo para el triage operativo
        style.map("Treeview", background=[('selected', '#1f538d')])

        columnas = ("timestamp", "nombre", "ubicacion", "yara", "ssdeep", "resultado")
        self.tabla_resultados = ttk.Treeview(self.tab_tabla, columns=columnas, show="headings")
        
        self.tabla_resultados.heading("timestamp", text="Fecha / Hora (SOC)")
        self.tabla_resultados.heading("nombre", text="Nombre Archivo")
        self.tabla_resultados.heading("ubicacion", text="Ubicación")
        self.tabla_resultados.heading("yara", text="Análisis YARA")
        self.tabla_resultados.heading("ssdeep", text="Análisis SSDeep")
        self.tabla_resultados.heading("resultado", text="Resultado / Acción")

        self.tabla_resultados.column("timestamp", width=160, anchor="center")
        self.tabla_resultados.column("nombre", width=140, anchor="w")
        self.tabla_resultados.column("ubicacion", width=220, anchor="w")
        self.tabla_resultados.column("yara", width=160, anchor="center") 
        self.tabla_resultados.column("ssdeep", width=140, anchor="center")
        self.tabla_resultados.column("resultado", width=160, anchor="w")
        
        # Tags de color para el Semáforo de Triage
        self.tabla_resultados.tag_configure("clean", background="#1e3d22", foreground="white")     # Verde oscuro
        self.tabla_resultados.tag_configure("warning", background="#784212", foreground="white")   # Naranja oscuro
        self.tabla_resultados.tag_configure("threat", background="#641e16", foreground="white")    # Rojo oscuro

        self.tabla_resultados.grid(row=1, column=0, sticky="nsew", padx=5, pady=5)
        self.tabla_resultados.bind("<<TreeviewSelect>>", self.detectar_seleccion_tabla_soc)

        # Pestaña 2: Contenedor para Lienzos Estadísticos de Matplotlib
        self.tab_graficos.grid_columnconfigure(0, weight=1)
        self.tab_graficos.grid_rowconfigure(0, weight=1)
        self.canvas_plot_frame = ctk.CTkFrame(self.tab_graficos, fg_color="#2a2a2a")
        self.canvas_plot_frame.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        self.lbl_no_charts = ctk.CTkLabel(self.canvas_plot_frame, text="Haz clic en el botón 'Generar Gráficas' superior para procesar las métricas de resultados del log.", font=ctk.CTkFont(size=13, slant="italic"))
        self.lbl_no_charts.pack(expand=True)

        # ================= CONTROL INFERIOR: EDITOR YARA INTERACTIVO =================
        self.editor_frame = ctk.CTkFrame(self.main_frame)
        self.editor_frame.grid(row=2, column=0, sticky="ew", padx=20, pady=10)
        self.editor_frame.grid_columnconfigure(0, weight=1)

        self.lbl_editor = ctk.CTkLabel(self.editor_frame, text="Editor Rápido de Reglas YARA (.yar activa)", font=ctk.CTkFont(weight="bold"))
        self.lbl_editor.grid(row=0, column=0, sticky="w", padx=10, pady=2)

        self.txt_yara_editor = ctk.CTkTextbox(self.editor_frame, height=110, font=("Courier", 12))
        self.txt_yara_editor.grid(row=1, column=0, columnspan=2, sticky="ew", padx=10, pady=5)
        self.cargar_regla_yara_en_editor()

        self.btn_save_yara = ctk.CTkButton(self.editor_frame, text="Compilar y Guardar Regla", command=self.guardar_regla_yara)
        self.btn_save_yara.grid(row=2, column=1, padx=10, pady=5, sticky="e")

        self.renderizar_graficas_desde_log()

    # ================= LOGICA DE GESTIÓN Y PERSISTENCIA PLANA =================

    def cargar_configuracion(self):
        if os.path.exists(self.CONFIG_FILE):
            with open(self.CONFIG_FILE, 'r') as f:
                self.config_data = json.load(f)
            if "muestras_ssdeep_base" not in self.config_data:
                self.config_data["muestras_ssdeep_base"] = {}
        else:
            self.config_data = {
                "ruta_reglas_yara": "reglas/",
                "ruta_muestras_seguras": "muestras_secure/",
                "umbral_ssdeep_minimo": 70,
                "muestras_ssdeep_base": {}
            }
            self.reestatizar_entorno_directorios()
            self.guardar_configuracion_json()

    def guardar_configuracion_json(self):
        with open(self.CONFIG_FILE, 'w') as f:
            json.dump(self.config_data, f, indent=4)

    def guardar_configuracion(self):
        try:
            self.config_data["ruta_reglas_yara"] = self.entry_path_yara.get()
            self.config_data["ruta_muestras_seguras"] = self.entry_path_secure.get()
            self.config_data["umbral_ssdeep_minimo"] = int(self.entry_ssdeep_th.get())
            self.guardar_configuracion_json()
            self.reestatizar_entorno_directorios()
            messagebox.showinfo("Configuración", "Cambios del archivo config.json actualizados.")
        except ValueError:
            messagebox.showerror("Error", "El umbral de SSDeep debe ser un entero.")

    def reestatizar_entorno_directorios(self):
        os.makedirs(self.config_data["ruta_reglas_yara"], exist_ok=True)
        os.makedirs(self.config_data["ruta_muestras_seguras"], exist_ok=True)

    def cargar_logo_presentacion(self):
        logo_path = "logo.png" 
        if os.path.exists(logo_path):
            try:
                img_original = Image.open(logo_path)
                img_original.thumbnail((150, 50)) 
                logo_image = ImageTk.PhotoImage(img_original)
                self.logo_label.configure(image=logo_image, text="")
                self.logo_label.image = logo_image
            except:
                self.logo_label.configure(text="[Logo Error]")
        else:
            self.logo_label.configure(text="[ BeTek Threat Intel ]", font=("Arial", 11, "bold"))

    def agregar_muestra_ssdeep_dinamica(self):
        archivo_muestra = ctk.filedialog.askopenfilename(title="Seleccionar Muestra Base Referencial")
        if archivo_muestra:
            try:
                hash_calculado = ssdeep.hash_from_file(archivo_muestra)
                nombre_archivo = os.path.basename(archivo_muestra)
                self.config_data["muestras_ssdeep_base"][nombre_archivo] = hash_calculado
                self.guardar_configuracion_json()
                self.actualizar_lista_visual_ssdeep()
                messagebox.showinfo("SSDeep Perfil", f"Firma difusa inyectada:\n{nombre_archivo}")
            except Exception as e:
                messagebox.showerror("Error SSDeep", str(e))

    def actualizar_lista_visual_ssdeep(self):
        self.txt_ssdeep_list.configure(state="normal")
        self.txt_ssdeep_list.delete("0.0", "end")
        muestras = self.config_data.get("muestras_ssdeep_base", {})
        if not muestras:
            self.txt_ssdeep_list.insert("0.0", "Sin muestras de perfil en config.json")
        else:
            for nombre, v_hash in muestras.items():
                self.txt_ssdeep_list.insert("end", f"🦠 {nombre[:20]}\n   Hash: {v_hash[:16]}...\n\n")
        self.txt_ssdeep_list.configure(state="disabled")

    def cargar_regla_yara_en_editor(self):
        self.reestatizar_entorno_directorios()
        self.regla_activa_path = os.path.join(self.config_data["ruta_reglas_yara"], "regla_base.yar")
        if not os.path.exists(self.regla_activa_path):
            contenido_defecto = 'rule Muestra_WannaCry {\n    strings:\n        $signature = "WannaCrypt"\n    condition:\n        $signature\n}'
            with open(self.regla_activa_path, 'w') as f:
                f.write(contenido_defecto)
        with open(self.regla_activa_path, 'r') as f:
            self.txt_yara_editor.insert("0.0", f.read())

    def guardar_regla_yara(self):
        contenido = self.txt_yara_editor.get("0.0", "end-1c")
        try:
            yara.compile(source=contenido)
            with open(self.regla_activa_path, 'w') as f:
                f.write(contenido)
            messagebox.showinfo("YARA", "Regla compilada y guardada sin errores.")
        except yara.SyntaxError as e:
            messagebox.showerror("Error Sintaxis YARA", str(e))

    # ================= FILTRADO DINÁMICO CON SEMÁFORO DE 3 ESTADOS =================

    def cargar_historial_en_tabla(self, filtro="vacio"):
        """Lee el log plano y clasifica visualmente las filas por colores (Semáforo)."""
        for item in self.tabla_resultados.get_children():
            self.tabla_resultados.delete(item)

        self.btn_vt_query.configure(state="disabled")
        self.archivo_seleccionado_tabla = None

        if filtro == "vacio":
            return

        if os.path.exists(self.LOG_FILE):
            try:
                with open(self.LOG_FILE, "r") as f:
                    for linea in f:
                        if linea.strip():
                            datos = json.loads(linea)
                            
                            score_ssdeep = datos.get("similitud_ssdeep_score", 0)
                            yara_match = datos.get("yara_match", False)
                            yara_reglas_detectadas = datos.get("yara_reglas", [])
                            vt_report = datos.get("vt_positives", -1)

                            # Definición de la matriz de estados del Triage
                            es_amenaza_critica = (vt_report > 0) or (score_ssdeep >= self.config_data["umbral_ssdeep_minimo"] and vt_report != 0)
                            es_warning_sospechoso = yara_match and (vt_report == -1) # Match YARA sin verificar con VT (Falso positivo potencial)

                            # Discriminador de filtros
                            if filtro == "limpios" and (es_amenaza_critica or es_warning_sospechoso):
                                continue
                            elif filtro == "amenazas" and not (es_amenaza_critica or es_warning_sospechoso):
                                continue

                            ts_crudo = datos.get("timestamp", "")
                            try:
                                dt = datetime.datetime.fromisoformat(ts_crudo)
                                ts_soc = dt.strftime("%Y-%m-%d %H:%M:%S")
                            except:
                                ts_soc = ts_crudo

                            archivo_full = datos.get("archivo_origen", "")
                            nombre_base = os.path.basename(archivo_full)
                            
                            # Configuración del Mensaje YARA
                            if yara_reglas_detectadas:
                                yara_res = f"MATCH: {yara_reglas_detectadas}"
                            elif yara_match:
                                yara_res = "MATCH: [Firma Detectada]"
                            else:
                                yara_res = "CLEAN"

                            # Configuración del Mensaje SSDeep / VT
                            if vt_report != -1:
                                ssdeep_res = f"{score_ssdeep}% | VT: {vt_report} Detecc."
                            else:
                                ssdeep_res = f"{score_ssdeep}%"

                            resultado_txt = datos.get("mitigacion_status", "Permitido")

                            # Asignar tag del semáforo operacional
                            if es_amenaza_critica:
                                tag_color = "threat"
                            elif es_warning_sospechoso:
                                tag_color = "warning"
                            else:
                                tag_color = "clean"

                            self.tabla_resultados.insert("", "end", values=(ts_soc, nombre_base, archivo_full, yara_res, ssdeep_res, resultado_txt), tags=(tag_color,))
            except Exception as e:
                messagebox.showerror("Error de Filtro", f"No se pudo estructurar el historial: {str(e)}")

    def detectar_seleccion_tabla_soc(self, event):
        """Habilita el botón de VirusTotal si el analista selecciona una fila en Warning/Naranja."""
        selected_items = self.tabla_resultados.selection()
        if not selected_items:
            return

        item = selected_items[0]
        valores = self.tabla_resultados.item(item, "values")
        tags = self.tabla_resultados.item(item, "tags")
        
        self.archivo_seleccionado_tabla = valores[2]  # Ruta completa en la columna ubicación

        # Si la celda está catalogada como sospechosa (Warning), abrimos el canal de VT
        if "warning" in tags:
            self.btn_vt_query.configure(state="normal")
        else:
            self.btn_vt_query.configure(state="disabled")

    # ================= MÓDULO INTEL: CONSULTA DE SHA-256 EN VIRUSTOTAL =================

    def ejecutar_consulta_vt_asincrona(self):
        if not self.archivo_seleccionado_tabla or not os.path.exists(self.archivo_seleccionado_tabla):
            messagebox.showerror("Intel Error", "Muestra no localizable en el sistema de archivos.")
            return

        if VT_API_KEY == "TU_API_KEY_AQUI":
            messagebox.showwarning("API Key", "Por favor ingresa tu API Key de VirusTotal en la parte superior del código.")
            return

        self.btn_vt_query.configure(state="disabled")
        # Mandamos la solicitud HTTP a hilos secundarios para proteger la fluidez del entorno gráfico
        threading.Thread(target=self.hilo_motor_api_virustotal, args=(self.archivo_seleccionado_tabla,), daemon=True).start()

    def hilo_motor_api_virustotal(self, ruta_archivo):
        try:
            # 1. Extracción criptográfica estricta del SHA-256
            sha256_hash = hashlib.sha256()
            with open(ruta_archivo, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            hash_calculado = sha256_hash.hexdigest()

            # 2. Petición al endpoint de reputación global de VirusTotal V3
            url = f"https://www.virustotal.com/api/v3/files/{hash_calculado}"
            headers = {"x-apikey": VT_API_KEY}
            
            response = requests.get(url, headers=headers, timeout=10)
            
            vt_positives = 0
            if response.status_code == 200:
                json_res = response.json()
                # Extrae el número de antivirus globales que marcan la muestra como maliciosa
                stats = json_res.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                vt_positives = stats.get("malicious", 0)
                veredicto_global = f"VirusTotal detectó {vt_positives} alertas sobre este hash."
            elif response.status_code == 404:
                veredicto_global = "Hash no registrado previamente en la base de datos global de VirusTotal (Muestra Inédita)."
                vt_positives = 0
            else:
                veredicto_global = f"Error de comunicación API (Status: {response.status_code})"
                vt_positives = -1

            # 3. Aplicar mitigación en disco si VT confirma la firma
            resultado_txt = "Permitido / Seguro (Validado VT)"
            if vt_positives > 2:  # Umbral de confirmación (Más de 2 detecciones en VT)
                nombre_base = os.path.basename(ruta_archivo)
                nombre_seguro = f"{os.path.splitext(nombre_base)[0]}_quarantine.bin"
                ruta_destino = os.path.join(self.config_data["ruta_muestras_seguras"], nombre_seguro)
                
                if not os.path.exists(ruta_destino):
                    shutil.copy(ruta_archivo, ruta_destino)
                    os.chmod(ruta_destino, 0o440)  # Remueve ejecución en Linux
                resultado_txt = "BLOQUEADO -> Cuarentena Directa por VT (.bin)"

            # 4. Actualizar la base de datos en texto plano log
            registros_actualizados = []
            if os.path.exists(self.LOG_FILE):
                with open(self.LOG_FILE, "r") as f:
                    for linea in f:
                        if linea.strip():
                            datos = json.loads(linea)
                            if datos.get("archivo_origen") == ruta_archivo:
                                # Inyectamos las métricas de reputación criptográfica
                                datos["vt_positives"] = vt_positives
                                datos["sha256"] = hash_calculado
                                if vt_positives > 2:
                                    datos["mitigacion_status"] = resultado_txt
                            registros_actualizados.append(datos)
                
                with open(self.LOG_FILE, "w") as f:
                    for reg in registros_actualizados:
                        f.write(json.dumps(reg) + "\n")

            # Volver a cargar la vista con los tags de color actualizados
            self.cargar_historial_en_tabla(filtro="todos")
            self.renderizar_graficas_desde_log()
            messagebox.showinfo("Reporte Threat Intelligence", f"Análisis SHA-256 concluído:\n\n{veredicto_global}\nEstado: {resultado_txt}")

        except Exception as e:
            messagebox.showerror("API Intel Error", f"Falla de red: {str(e)}")

    # ================= REESTABLECIMIENTO Y GRAFICACIÓN MATPLOTLIB =================

    def limpiar_historial_log_total(self):
        confirmacion = messagebox.askyesno("Confirmar Purga Absoluta", "¿Está seguro de que desea eliminar permanentemente todo el historial del archivo plano detecciones.log?\n\nEsta acción purgará el almacenamiento físico.")
        if confirmacion:
            try:
                if os.path.exists(self.LOG_FILE):
                    os.remove(self.LOG_FILE)
                for item in self.tabla_resultados.get_children():
                    self.tabla_resultados.delete(item)
                self.renderizar_graficas_desde_log()
                messagebox.showinfo("SOC Purgado", "Log operativo eliminado.")
            except Exception as e:
                messagebox.showerror("Error de Purga", str(e))

    def renderizar_graficas_desde_log(self):
        if not os.path.exists(self.LOG_FILE):
            for widget in self.canvas_plot_frame.winfo_children():
                widget.destroy()
            self.lbl_no_charts = ctk.CTkLabel(self.canvas_plot_frame, text="Haz clic en el botón 'Generar Gráficas' superior para procesar las métricas de resultados del log.", font=ctk.CTkFont(size=13, slant="italic"))
            self.lbl_no_charts.pack(expand=True)
            return

        for widget in self.canvas_plot_frame.winfo_children():
            widget.destroy()

        conteo_amenazas = 0
        conteo_limpios = 0
        scores_ssdeep = []

        try:
            with open(self.LOG_FILE, "r") as f:
                for linea in f:
                    if linea.strip():
                        datos = json.loads(linea)
                        score = datos.get("similitud_ssdeep_score", 0)
                        yara_match = datos.get("yara_match", False)
                        vt_report = datos.get("vt_positives", -1)
                        
                        scores_ssdeep.append(score)
                        # Clasificación estadística para las barras
                        if vt_report > 0 or yara_match or score >= self.config_data["umbral_ssdeep_minimo"]:
                            conteo_amenazas += 1
                        else:
                            conteo_limpios += 1

            plt.rcParams['text.color'] = 'white'
            plt.rcParams['axes.labelcolor'] = 'white'
            plt.rcParams['xtick.color'] = 'white'
            plt.rcParams['ytick.color'] = 'white'

            fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(8, 3.5), facecolor="#2a2a2a")
            
            ax1.set_facecolor("#1e1e1e")
            ax1.bar(["Limpios", "Amenazas"], [conteo_limpios, conteo_amenazas], color=["#28a745", "#dc3545"])
            ax1.set_title("Clasificación del Triage Total", fontsize=10)
            ax1.set_ylabel("Cantidad de Archivos")

            ax2.set_facecolor("#1e1e1e")
            ax2.hist(scores_ssdeep, bins=5, color="#8a2be2", edgecolor="white", range=(0, 100))
            ax2.set_title("Distribución de Similitud SSDeep", fontsize=10)
            ax2.set_xlabel("% Similitud Correlativa")

            plt.tight_layout()

            canvas = FigureCanvasTkAgg(fig, master=self.canvas_plot_frame)
            canvas._tkcanvas.pack(fill=ctk.BOTH, expand=True)

        except Exception as e:
            print(f"Error silencioso en renderizador: {str(e)}")

    # ================= ENGINE DE AUDITORÍA MULTITHREADING =================

    def iniciar_analisis(self, target_type):
        if target_type == "file":
            path_to_scan = ctk.filedialog.askopenfilename(title="Seleccionar Archivo de Muestra")
        else:
            path_to_scan = ctk.filedialog.askdirectory(title="Seleccionar Directorio de Análisis")

        if path_to_scan:
            self.tab_view.set("Resultados (Tabla)")
            hilo_escaneo = threading.Thread(target=self.proceso_analisis_motor, args=(path_to_scan, target_type))
            hilo_escaneo.daemon = True
            hilo_escaneo.start()

    def proceso_analisis_motor(self, target_path, target_type):
        try:
            reglas_compiladas = yara.compile(self.regla_activa_path)
            lista_archivos = [target_path] if target_type == "file" else []
            
            if target_type == "dir":
                for root, _, files in os.walk(target_path):
                    for file in files:
                        lista_archivos.append(os.path.join(root, file))

            for archivo in lista_archivos:
                if not os.path.isfile(archivo) or "detecciones.log" in archivo or "config.json" in archivo:
                    continue

                # 1. Correlación de Firmas Estáticas YARA
                matches_yara = reglas_compiladas.match(archivo)
                yara_flag = len(matches_yara) > 0
                lista_reglas_nombres = [m.rule for m in matches_yara] if yara_flag else []
                yara_res_txt = f"MATCH: {lista_reglas_nombres}" if yara_flag else "CLEAN"

                # 2. Correlación Algorítmica de Similitud Difusa SSDeep
                hash_actual = ssdeep.hash_from_file(archivo)
                max_score_ssdeep = 0
                cepa_mas_similar = "Ninguna"
                
                muestras_base_dict = self.config_data.get("muestras_ssdeep_base", {})
                for nombre_base, hash_base in muestras_base_dict.items():
                    score = ssdeep.compare(hash_actual, hash_base)
                    if score > max_score_ssdeep:
                        max_score_ssdeep = score
                        cepa_mas_similar = nombre_base

                ssdeep_res_txt = f"{max_score_ssdeep}%"

                # 3. Clasificación del Semáforo de Triage Inicial (Antes de VT)
                es_critico = (max_score_ssdeep >= self.config_data["umbral_ssdeep_minimo"])
                es_warning = yara_flag and not es_critico # Alerta YARA aislada = Posible Falso Positivo -> Warning Naranja

                resultado_txt = "Permitido / Seguro"
                tag_color = "clean"

                if es_critico:
                    nombre_base = os.path.basename(archivo)
                    nombre_seguro = f"{os.path.splitext(nombre_base)[0]}_quarantine.bin"
                    ruta_destino = os.path.join(self.config_data["ruta_muestras_seguras"], nombre_seguro)
                    
                    shutil.copy(archivo, ruta_destino)
                    os.chmod(ruta_destino, 0o440)  # Solo lectura
                    resultado_txt = "BLOQUEADO -> Cuarentena SSDeep (.bin)"
                    tag_color = "threat"
                elif es_warning:
                    resultado_txt = "SOSPECHOSO -> Requiere Verificación Intel (VT)"
                    tag_color = "warning"

                # Obtener marca de tiempo SOC
                dt_ahora = datetime.datetime.now()
                ts_soc_visual = dt_ahora.strftime("%Y-%m-%d %H:%M:%S")

                # Inyección directa síncrona con el tag estético
                self.tabla_resultados.insert("", "end", values=(ts_soc_visual, os.path.basename(archivo), archivo, yara_res_txt, ssdeep_res_txt, resultado_txt), tags=(tag_color,))

                # 4. Escritura enriquecida en log plano
                log_entry = {
                    "timestamp": dt_ahora.isoformat(),
                    "archivo_origen": archivo,
                    "yara_match": yara_flag,
                    "yara_reglas": lista_reglas_nombres if yara_flag else [],
                    "ssdeep_hash_actual": hash_actual,
                    "similitud_ssdeep_score": max_score_ssdeep,
                    "vt_positives": -1,  # -1 significa que no ha sido consultado en la API aún
                    "sha256": "",
                    "mitigacion_status": resultado_txt
                }
                with open(self.LOG_FILE, "a") as log_file:
                    log_file.write(json.dumps(log_entry) + "\n")

            messagebox.showinfo("Análisis Concluido", "El procesamiento continuo del lote ha finalizado con éxito.")
            self.renderizar_graficas_desde_log()

        except Exception as e:
            messagebox.showerror("Error Motor", str(e))

if __name__ == "__main__":
    app = AnalizadorMalwareApp()
    app.mainloop()