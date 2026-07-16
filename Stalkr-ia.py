import os
import json
import subprocess
import shlex
import sys
import xml.etree.ElementTree as ET
from typing import List, Optional

from crewai import Agent, Crew, Process, Task
from pydantic import BaseModel, Field
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors
from crewai.tools import tool

# If using Gemini, export the gemini api key in your local machine
# os.environ["GEMINI_API_KEY"] = os.getenv("GEMINI_API_KEY")

# NOTA SOBRE CONSISTENCIA:
# temperature=0.0 ayuda, pero no elimina la variabilidad por si solo. Si tu backend
# de Ollama la soporta, fijar un "seed" ayuda a que el muestreo sea reproducible
# entre corridas con el mismo input. Si tu version de litellm/crewai ignora esta
# clave, no genera error, simplemente no tiene efecto.
llm_config = {
    # "model": "gemini-2.0-flash",
    "model": "ollama/llama3.1",
    "base_url": "http://localhost:11434",
    "temperature": 0.0,
    "seed": 42,
}

# ---------------------------------------------------------------------------
# MODELOS DE DATOS (fuerzan una estructura fija en la salida de cada Task,
# en vez de dejar que el LLM decida el formato de texto libre cada vez)
# ---------------------------------------------------------------------------

class PortInfo(BaseModel):
    port: int
    protocol: str = "tcp"
    state: str = "unknown"
    service: str = ""
    product: Optional[str] = None
    version: Optional[str] = None


class WebTech(BaseModel):
    port: int
    url: str
    technologies: List[str] = Field(default_factory=list)


class ReconOutput(BaseModel):
    target: str
    ports: List[PortInfo] = Field(default_factory=list)
    web_technologies: List[WebTech] = Field(default_factory=list)


class VulnFinding(BaseModel):
    technology: str
    edb_id: Optional[str] = None
    title: str
    severity: str = "Unknown"


class PentestOutput(BaseModel):
    vulnerabilities: List[VulnFinding] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# TOOLS - ahora devuelven JSON estructurado en vez de texto crudo de consola.
# Esto es lo que mas reduce la variabilidad: el LLM ya no tiene que "leer" e
# interpretar una tabla de nmap o un log de whatweb, solo relaya JSON.
# ---------------------------------------------------------------------------

@tool("real_nmap_scan")
def tool_real_nmap_scan(target: str) -> str:
    """
    Executes a real port scan using Nmap and returns a structured JSON string
    with the discovered ports, services and versions (parsed from Nmap's XML
    output, not from the human-readable console text).
    """
    try:
        command = f"nmap -sV -sC -oX - {target}"
        args = shlex.split(command)

        print(f"\n[+] [TOOL] Executing command: {command}")
        result = subprocess.run(args, capture_output=True, text=True, timeout=300)

        if result.returncode != 0 or not result.stdout.strip():
            return json.dumps({"error": f"Nmap execution failed: {result.stderr}"})

        root = ET.fromstring(result.stdout)
        ports = []
        for host in root.findall("host"):
            ports_el = host.find("ports")
            if ports_el is None:
                continue
            for port_el in ports_el.findall("port"):
                state_el = port_el.find("state")
                service_el = port_el.find("service")
                ports.append({
                    "port": int(port_el.get("portid")),
                    "protocol": port_el.get("protocol", "tcp"),
                    "state": state_el.get("state") if state_el is not None else "unknown",
                    "service": service_el.get("name") if service_el is not None else "",
                    "product": service_el.get("product") if service_el is not None else None,
                    "version": service_el.get("version") if service_el is not None else None,
                })

        return json.dumps({"target": target, "ports": ports}, indent=2)
    except FileNotFoundError:
        return json.dumps({"error": "'nmap' is not installed on this operating system."})
    except ET.ParseError as e:
        return json.dumps({"error": f"Could not parse Nmap XML output: {str(e)}"})
    except Exception as e:
        return json.dumps({"error": f"Unexpected error in Nmap: {str(e)}"})


@tool("real_whatweb_analysis")
def tool_real_whatweb_analysis(target: str, port: str = None) -> str:
    """
    Executes the real 'whatweb' tool and returns a structured JSON string
    with the technologies detected on that port (parsed from whatweb's JSON
    log output, not from the colored console text).
    """
    try:
        clear_target = target.replace("http://", "").replace("https://", "")
        if port and port.strip() not in ["80", "443", ""]:
            target_url = f"http://{clear_target}:{port.strip()}"
        else:
            target_url = f"http://{clear_target}"

        command = f"whatweb --color=never --log-json=- {target_url}"
        args = shlex.split(command)

        print(f"\n[+] [TOOL] Analizing web technologies in: {target_url}")
        result = subprocess.run(args, capture_output=True, text=True, timeout=120)

        if result.returncode != 0 or not result.stdout.strip():
            return json.dumps({"error": f"Whatweb error on {target_url}: {result.stderr}"})

        lines = [l for l in result.stdout.splitlines() if l.strip()]
        data = json.loads(lines[0]) if lines else {}
        technologies = list(data.get("plugins", {}).keys())

        return json.dumps({
            "port": int(port) if port else None,
            "url": target_url,
            "technologies": technologies,
        }, indent=2)
    except FileNotFoundError:
        return json.dumps({"error": "Whatweb not installed in the host"})
    except json.JSONDecodeError:
        return json.dumps({"error": f"Could not parse whatweb JSON output for {target}"})
    except Exception as e:
        return json.dumps({"error": f"Unexpected error in Whatweb: {str(e)}"})


@tool("CVE_ExploitDB_Query")
def tool_query_cve_exploitdb(technology: str) -> str:
    """
    Searches for real exploits in the local Searchsploit database and returns
    a structured JSON string with the matches found (parsed from searchsploit's
    --json output, not from the free-form console table).
    Arguments:
        technology (str): The name of the software or version to search for (e.g., 'Apache 2.4').
    """
    print(f"\n[+] [TOOL] Searching for real exploits in Searchsploit for: {technology}")

    try:
        command = f"searchsploit --json {technology}"
        args = shlex.split(command)

        result = subprocess.run(args, capture_output=True, text=True, timeout=60)

        if not result.stdout.strip():
            return json.dumps({"technology": technology, "findings": []})

        data = json.loads(result.stdout)
        raw_results = data.get("RESULTS_EXPLOIT", [])
        findings = [
            {
                "technology": technology,
                "edb_id": r.get("EDB-ID"),
                "title": r.get("Title"),
                "severity": "Unknown",
            }
            for r in raw_results
        ]
        return json.dumps({"technology": technology, "findings": findings}, indent=2)
    except FileNotFoundError:
        return json.dumps({"error": "The 'searchsploit' command is not installed. Run 'sudo apt install exploitdb'."})
    except json.JSONDecodeError:
        return json.dumps({"technology": technology, "findings": [], "note": "No parseable results"})
    except Exception as e:
        return json.dumps({"error": f"Error querying the exploits database: {str(e)}"})


def tool_generate_professional_pdf(recon: ReconOutput, pentest: PentestOutput, executive_summary: str, target: str) -> str:
    """
    Builds the final PDF deterministically from structured data (ReconOutput /
    PentestOutput), instead of parsing free-form LLM text with heuristics.
    This guarantees the same layout and completeness on every run.
    """
    filename = "Real_Pentesting_Report.pdf"
    print(f"\n[+] [TOOL] Compiling the real PDF Report: {filename}")

    doc = SimpleDocTemplate(filename, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
    story = []

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle('TitleStyle', parent=styles['Heading1'], fontSize=18, leading=22, textColor=colors.HexColor('#1E40AF'), spaceAfter=15)
    h2_style = ParagraphStyle('H2Style', parent=styles['Heading2'], fontSize=13, leading=16, textColor=colors.HexColor('#1E3A8A'), spaceBefore=12, spaceAfter=6)
    body_style = ParagraphStyle('BodyStyle', parent=styles['Normal'], fontSize=10, leading=14, textColor=colors.HexColor('#1F2937'))

    story.append(Paragraph("SECURITY AUDIT REPORT (CONTROLLED ENVIRONMENT)", title_style))
    story.append(Paragraph(f"Target: {target}", body_style))
    story.append(Spacer(1, 10))

    story.append(Paragraph("Executive Summary", h2_style))
    story.append(Paragraph(executive_summary or "N/A", body_style))
    story.append(Spacer(1, 8))

    story.append(Paragraph("Open Ports", h2_style))
    if recon.ports:
        table_data = [["Port", "Proto", "State", "Service", "Product", "Version"]]
        for p in recon.ports:
            table_data.append([str(p.port), p.protocol, p.state, p.service, p.product or "-", p.version or "-"])
        t = Table(table_data, hAlign="LEFT", colWidths=[40, 40, 50, 80, 130, 80])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor('#1E3A8A')),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor('#E5E7EB')),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(t)
    else:
        story.append(Paragraph("No open ports were reported.", body_style))
    story.append(Spacer(1, 8))

    story.append(Paragraph("Web Technologies", h2_style))
    if recon.web_technologies:
        for w in recon.web_technologies:
            techs = ", ".join(w.technologies) if w.technologies else "No plugins detected"
            story.append(Paragraph(f"Port {w.port} ({w.url}): {techs}", body_style))
            story.append(Spacer(1, 2))
    else:
        story.append(Paragraph("No web technologies were analyzed.", body_style))
    story.append(Spacer(1, 8))

    story.append(Paragraph("Vulnerability Log", h2_style))
    if pentest.vulnerabilities:
        table_data = [["Technology", "EDB-ID", "Title", "Severity"]]
        for v in pentest.vulnerabilities:
            table_data.append([v.technology, v.edb_id or "-", v.title, v.severity])
        t = Table(table_data, hAlign="LEFT", colWidths=[80, 50, 260, 60])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor('#1E3A8A')),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor('#E5E7EB')),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        story.append(t)
    else:
        story.append(Paragraph("No public exploits were found in the local exploit database for the detected technologies.", body_style))

    doc.build(story)
    return f"SUCCESS: PDF Report successfully generated in file '{filename}'."


# ---------------------------------------------------------------------------
# Agents definitions and configs
# ---------------------------------------------------------------------------

lead_agent = Agent(
    role='Security Director',
    goal='Oversee the pentest execution on the target {target}, guaranteeing technical rigor and approving the final report structure.',
    backstory='You are a senior auditor with CISSP and CISM certifications. You ensure that the workflow between agents is coherent and free of hallucinations.',
    verbose=True,
    llm=llm_config,
)

recon_agent = Agent(
    role='Infrastructure Reconnaissance Specialist',
    goal='Map the exposed surface of the target using real operating system commands and return it strictly as structured data, never inventing ports or services that were not returned by the tools.',
    backstory='Footprinting specialist. You relay the JSON produced by your tools into the required schema without adding, omitting, or renaming fields.',
    verbose=True,
    llm=llm_config,
    tools=[tool_real_nmap_scan, tool_real_whatweb_analysis],
    max_rpm=4,
    max_iter=3,
)

pentester_agent = Agent(
    role='Ethical Penetration Hacker (Pentester)',
    goal='Query the exploit database for every technology found in recon and return the findings strictly as structured data, never inventing CVEs or exploits that were not returned by the tool.',
    backstory='Offensive analyst (OSCP). You relay the JSON produced by your tool into the required schema without adding, omitting, or renaming fields.',
    verbose=True,
    llm=llm_config,
    tools=[tool_query_cve_exploitdb],
    max_rpm=4,
    max_iter=3,
)

reporting_agent = Agent(
    role='Technical Compliance Consultant',
    goal='Write a short, factual executive summary (3-5 sentences, plain text, no markdown headers) based only on the recon and pentest findings already gathered.',
    backstory='Expert executive report writer. You never invent data; you only summarize what was already found by the other agents.',
    verbose=True,
    llm=llm_config,
    tools=[],
)

# ---------------------------------------------------------------------------
# Task definitions
# ---------------------------------------------------------------------------

recon_task = Task(
    description='''
    1. Perform a port scan on the target {target} using 'real_nmap_scan'. The tool returns JSON.
    2. From that JSON, identify every port whose service is http/https or that looks like a web server (including non-standard ports).
    3. For EACH such web port, call 'real_whatweb_analysis' with the target and that exact port.
    4. Return ONLY the consolidated data matching the required schema: target, ports (from step 1, all of them, not just web ports), and web_technologies (from step 3). Do not summarize in prose, do not omit any port returned by the tool.''',
    expected_output='A JSON object matching the ReconOutput schema (target, ports, web_technologies) with every port and technology exactly as returned by the tools.',
    agent=recon_agent,
    output_pydantic=ReconOutput,
)

pentest_task = Task(
    description='''
    Using the ports and services from the recon step, call 'CVE_ExploitDB_Query' once for each distinct technology/version found (e.g. "Apache 2.4.51", "Samba 4.6.2").
    Do not skip any technology. Consolidate all findings returned by the tool.
    Return ONLY the consolidated data matching the required schema. If a technology has no findings, simply omit it from the list (do not invent a "no vulnerabilities" entry with fake text).''',
    expected_output='A JSON object matching the PentestOutput schema (vulnerabilities) with every finding exactly as returned by the tool.',
    agent=pentester_agent,
    output_pydantic=PentestOutput,
)

reporting_task = Task(
    description='Write a short executive summary (3-5 sentences, plain text, no markdown, no headers, no bullet lists) describing what was found for target {target}: number of open ports, notable services, and whether public exploits were found. Base it strictly on the recon and pentest results already gathered, do not invent details.',
    expected_output='A short plain-text executive summary paragraph, 3-5 sentences.',
    agent=reporting_agent,
)

# ---------------------------------------------------------------------------
# Agent workflow definition
# ---------------------------------------------------------------------------

def start_autonomous_audit(target_ip_or_url: str):
    cyber_crew = Crew(
        agents=[lead_agent, recon_agent, pentester_agent, reporting_agent],
        tasks=[recon_task, pentest_task, reporting_task],
        process=Process.sequential,
    )

    print(f"[*] Launching cybersecurity agents against target: {target_ip_or_url}")
    result = cyber_crew.kickoff(inputs={'target': target_ip_or_url})
    print("\n[+] AGENT PROCESS COMPLETED.")

    # Pull the structured outputs directly instead of re-parsing free text.
    tasks_output = result.tasks_output
    recon_output: ReconOutput = tasks_output[0].pydantic or ReconOutput(target=target_ip_or_url)
    pentest_output: PentestOutput = tasks_output[1].pydantic or PentestOutput()
    executive_summary = tasks_output[2].raw or ""

    print("[*] Force creation PDF from principal script (deterministic build)")
    pdf_message = tool_generate_professional_pdf(recon_output, pentest_output, executive_summary, target_ip_or_url)
    print(f"[+] {pdf_message}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Error: You must provide the target IP or URL as a parameter.")
        print("Correct usage: python cyber_crew_real.py <IP_or_URL>")
        sys.exit(1)

    console_target = sys.argv[1]
    start_autonomous_audit(console_target)
