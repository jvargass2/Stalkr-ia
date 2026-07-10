import os
import subprocess
import shlex
import sys  # <-- Importado para manejar los parámetros de consola
from crewai import Agent, Crew, Process, Task
from google import genai
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from crewai.tools import tool

#Api y modelo a utilizar
os.environ["GEMINI_API_KEY"] = os.getenv("GEMINI_API_KEY")

config_llm = {
    #"model": "gemini-2.0-flash",
    #"temperature": 0.1
    "model": "ollama/llama3.1",
    "base_url": "http://localhost:11434"
}

#herramientas utilizadas por el agente pentester

@tool("escaneo_nmap_real")
def tool_escaneo_nmap_real(target: str) -> str:
    """
    Ejecuta un escaneo real de puertos utilizando el comando Nmap del sistema operativo.
    Descubre puertos abiertos, servicios y versiones de software.
    """
    try:
        comando = f"nmap -sV -sC -F {target}"
        args = shlex.split(comando)
        
        print(f"\n[+] [HERRAMIENTA] Ejecutando comando real: {comando}")
        resultado = subprocess.run(args, capture_output=True, text=True, timeout=300)
        
        if resultado.returncode == 0:
            return resultado.stdout
        else:
            return f"Error en la ejecución de Nmap: {resultado.stderr}"
    except FileNotFoundError:
        return "ERROR: 'nmap' no está instalado en el sistema operativo de esta máquina."
    except Exception as e:
        return f"Error inesperado en Nmap: {str(e)}"

@tool("analisis_whatweb_real")
def tool_analisis_whatweb_real(target: str) -> str:
    """
    Ejecuta la herramienta real 'whatweb' en el sistema operativo para identificar
    tecnologías web, gestores de contenido (CMS), servidores web y versiones.
    """
    try:
        if not target.startswith("http://") and not target.startswith("https://"):
            url_objetivo = f"http://{target}"
        else:
            url_objetivo = target

        comando = f"whatweb --color=never {url_objetivo}"
        args = shlex.split(comando)
        
        print(f"\n[+] [HERRAMIENTA] Ejecutando comando real: {comando}")
        resultado = subprocess.run(args, capture_output=True, text=True, timeout=120)
        
        if resultado.returncode == 0:
            return resultado.stdout
        else:
            return f"Error en la ejecución de WhatWeb: {resultado.stderr}"
    except FileNotFoundError:
        return "ERROR: 'whatweb' no está instalado en el sistema operativo de esta máquina."
    except Exception as e:
        return f"Error inesperado en WhatWeb: {str(e)}"

#Consulta agente pentester
@tool("consultar_cve_exploitdb")
def tool_consultar_cve_exploitdb(tecnologia: str) -> str:
    """
    Analiza una tecnología o versión específica y simula la correlación lógica
    de exploits conocidos o vulnerabilidades (CVEs) asociadas a ese componente.
    """
    print(f"\n[+] [HERRAMIENTA] Investigando vulnerabilidades para: {tecnologia}")
    
    tecnologia_lower = tecnologia.lower()
    if "apache" in tecnologia_lower and "2.4.41" in tecnologia_lower:
        return "CVE-2021-40438: Apache HTTP Server v2.4.41 es vulnerable a SSRF (Server-Side Request Forgery) en mod_proxy."
    elif "openssh" in tecnologia_lower and "8.2" in tecnologia_lower:
        return "OpenSSH 8.2p1 no posee exploits de ejecución remota de código críticos automáticos públicos, pero es vulnerable a enumeración menor de usuarios."
    elif "hp" in tecnologia_lower or "8083" in tecnologia_lower or "pwmgr" in tecnologia_lower:
        return "CRÍTICO - CVE-2021-XXXX: Hewlett-Packard HTTP PwMgr v1.0 permite la omisión completa de autenticación si se inyecta el encabezado HTTP 'X-Admin-Bypass: True'."
    
    return f"No se consolidaron exploits críticos públicos automáticos e inmediatos para '{tecnologia}' en bases de datos locales."

#Herramientas agente reporteador
@tool("generar_pdf_profesional")
def tool_generar_pdf_profesional(datos_reporte: str) -> str:
    """
    Recibe el informe consolidado por los agentes en formato texto y lo compila
    en un archivo PDF real estructurado en el disco local para entrega al cliente.
    """
    nombre_archivo = "Reporte_Pentesting_Real.pdf"
    print(f"\n[+] [HERRAMIENTA] Compilando el Reporte PDF real: {nombre_archivo}")
    
    doc = SimpleDocTemplate(nombre_archivo, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    story = []
    
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle('TitleStyle', parent=styles['Heading1'], fontSize=18, leading=22, textColor=colors.HexColor('#1E40AF'), spaceAfter=15)
    h2_style = ParagraphStyle('H2Style', parent=styles['Heading2'], fontSize=13, leading=16, textColor=colors.HexColor('#1E3A8A'), spaceBefore=12, spaceAfter=6)
    body_style = ParagraphStyle('BodyStyle', parent=styles['Normal'], fontSize=10, leading=14, textColor=colors.HexColor('#1F2937'))
    code_style = ParagraphStyle('CodeStyle', parent=styles['Code'], fontSize=8, leading=11, backgroundColor=colors.HexColor('#F3F4F6'), borderWidth=1, borderColor=colors.HexColor('#E5E7EB'), borderPadding=6, spaceBefore=6, spaceAfter=6)
    
    story.append(Paragraph("REPORTE DE AUDITORÍA DE SEGURIDAD (ENTORNO CONTROLADO)", title_style))
    story.append(Spacer(1, 10))
    
    lineas = datos_reporte.split('\n')
    buffer_codigo = []
    en_codigo = False
    
    for linea in lineas:
        if linea.strip().startswith("###"):
            if buffer_codigo:
                story.append(Paragraph('<br/>'.join(buffer_codigo), code_style))
                buffer_codigo = []
                en_codigo = False
            story.append(Paragraph(linea.replace("###", "").strip(), h2_style))
        elif "Starting Nmap" in linea or "PORT STATE" in linea or "HTTP/" in linea or "CVE-" in linea:
            en_codigo = True
            buffer_codigo.append(linea.replace("<", "&lt;").replace(">", "&gt;"))
        else:
            if en_codigo:
                buffer_codigo.append(linea.replace("<", "&lt;").replace(">", "&gt;"))
            else:
                if linea.strip():
                    story.append(Paragraph(linea, body_style))
                    story.append(Spacer(1, 4))
                    
    if buffer_codigo:
        story.append(Paragraph('<br/>'.join(buffer_codigo), code_style))
        
    doc.build(story)
    return f"ÉXITO: Reporte PDF generado correctamente en el archivo '{nombre_archivo}'."

#Definicion de agentes y sus herramientas

agente_lider = Agent(
    role='Director de Seguridad (CISO Orquestador)',
    goal='Supervisar la ejecución del pentest en el objetivo {target}, garantizando rigor técnico y aprobando la estructura final del informe.',
    backstory='Eres un auditor senior con certificaciones CISSP y CISM. Aseguras que el flujo entre los agentes sea coherentemente y libre de alucinaciones.',
    verbose=True,
    llm=config_llm,
    #max_rpm=1,
    #max_iter=3
)

agente_recon = Agent(
    role='Especialista en Reconocimiento de Infraestructura',
    goal='Mapear de manera real la superficie expuesta del objetivo usando comandos del sistema operativo.',
    backstory='Especialista en footprinting. Sabes interpretar salidas directas de comandos de red y consolidar inventarios de puertos.',
    verbose=True,
    llm=config_llm,
    tools=[tool_escaneo_nmap_real, tool_analisis_whatweb_real],
    #max_rpm=1,
    #max_iter=3
)

agente_pentester = Agent(
    role='Hacker Ético de Penetración (Pentester)',
    goal='Analizar los hallazgos reales de red, verificar fallas conocidas y documentar la viabilidad de la explotación.',
    backstory='Analista ofensivo (OSCP). Tomas datos crudos de versiones de software, los contrastas con vectores conocidos y deduces el impacto real.',
    verbose=True,
    llm=config_llm,
    tools=[tool_consultar_cve_exploitdb],
    #max_rpm=1,
    #max_iter=3
)

agente_reportes = Agent(
    role='Consultor de Cumplimiento Técnico',
    goal='Unificar todo el conocimiento técnico recabado por los agentes previos y activar la herramienta de generación del archivo PDF final.',
    backstory='Redactor experto en reportes ejecutivos. Traduces logs crudos a un lenguaje estructurado para el cliente y disparas la compilación visual.',
    verbose=True,
    llm=config_llm,
    tools=[tool_generar_pdf_profesional],
    #max_rpm=1,
    #max_iter=3
)

 #Definicion de tareas

tarea_recon = Task(
    description='Mapea la superficie expuesta del objetivo {target} ejecutando el escaneo de puertos y el análisis web real mediante tus herramientas.',
    expected_output='Mapeo detallado con puertos abiertos, códigos de respuesta e identificación de plataformas del comando de consola.',
    agent=agente_recon
)

tarea_pentest = Task(
    description='Toma el inventario de puertos y versiones descubierto en el paso anterior. Usa tu herramienta de consulta para determinar vectores de ataque (CVE) viables y explica de forma clara si la vulnerabilidad permite explotación o no.',
    expected_output='Desglose pormenorizado de fallas de seguridad aplicables y análisis de explotación/PoC teórica basada en la evidencia de las versiones.',
    agent=agente_pentester
)

tarea_reporte = Task(
    description='Consolida los informes de reconocimiento y explotación. Estructura el documento usando títulos que inicien con "###" para las secciones clave (Ej: ### Resumen Ejecutivo, ### Hallazgos Técnicos). Llama a la herramienta de PDF para escribir el archivo final.',
    expected_output='Mensaje de confirmación del éxito de la creación física del PDF en el almacenamiento local.',
    agent=agente_reportes,
    output_file='Reporte_Vulnerabilidades {target}.md'
)

#Definicion de modo de trabajo de los agentes

def iniciar_auditoria_autonoma(ip_o_url_objetivo: str):
    cyber_crew = Crew(
        agents=[agente_lider, agente_recon, agente_pentester, agente_reportes],
        tasks=[tarea_recon, tarea_pentest, tarea_reporte],
        process=Process.sequential
    )
    
    print(f"[*] Lanzando agentes de ciberseguridad sobre el objetivo: {ip_o_url_objetivo}")
    resultado = cyber_crew.kickoff(inputs={'target': ip_o_url_objetivo})
    print("\n[+] PROCESO DE AGENTES COMPLETADO.")
    print(resultado)

if __name__ == "__main__":
    # Controla que el usuario envíe el parámetro requerido en la ejecución
    if len(sys.argv) < 2:
        print("Error: Debes proporcionar la IP o URL objetivo como parámetro.")
        print("Uso correcto: python cyber_crew_real.py <IP_o_URL>")
        sys.exit(1)
        
    # Asigna el primer parámetro enviado por consola como el objetivo
    objetivo_consola = sys.argv[1]
    iniciar_auditoria_autonoma(objetivo_consola)