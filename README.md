# Autonomous Pentesting Agent (Stalkr-ia)

## What it does

This script runs an automated, multi-agent security assessment against a target (IP or URL) that you control, and produces a structured PDF report at the end.

It uses **CrewAI** to coordinate four AI agents, each with a specific role:

| Agent | Role |
|---|---|
| Security Director | Oversees the workflow, no tools |
| Infrastructure Reconnaissance Specialist | Runs port scans and web tech detection |
| Ethical Penetration Hacker | Searches known public exploits for detected technologies |
| Technical Compliance Consultant | Writes a short executive summary |

The heavy lifting (actual scanning) is done by **real security tools** invoked from the OS — `nmap`, `whatweb`, and `searchsploit` — not by the LLM. The LLM's job is to orchestrate the sequence and consolidate structured results, not to invent findings.

## How it works

1. **Recon step** — `nmap -sV -sC -oX -` scans the target and returns open ports, services, and versions (parsed from Nmap's XML output). For every web-like port found, `whatweb --log-json=-` identifies the technologies running on it (CMS, web server, frameworks, etc).
2. **Exploit lookup step** — for each technology/version found in recon, `searchsploit --json` queries the local Exploit-DB mirror for known public exploits.
3. **Reporting step** — the reporting agent writes a short plain-text executive summary based only on the data gathered above (no invented details).
4. **PDF generation** — the script builds the final PDF (`Real_Pentesting_Report.pdf`) directly from the structured data (open ports table, web technologies list, vulnerability table) plus the executive summary. The layout is fixed and does not depend on how the LLM phrases anything, which keeps the report consistent across runs.

Steps 1 and 2 return **JSON**, not raw console text, and steps 1 and 2's Tasks enforce a fixed output schema (`output_pydantic`). This is what keeps results stable between scans — the LLM relays structured data instead of freely reformatting console output.

## Required libraries and tools

### Python packages
```
pip install crewai google-genai reportlab
```
(`xml.etree.ElementTree`, `json`, `subprocess`, `shlex`, `sys`, `os` are part of the Python standard library — no install needed.)

### System / OS tools (must be installed and on PATH)
| Tool | Purpose | Install (Debian/Ubuntu) |
|---|---|---|
| `nmap` | Port scanning | `sudo apt install nmap` |
| `whatweb` | Web technology fingerprinting | `sudo apt install whatweb` |
| `searchsploit` | Local Exploit-DB search | `sudo apt install exploitdb` |

### LLM backend
- **Ollama** running locally (`http://localhost:11434`) with a model pulled, e.g.:
  ```
  ollama pull qwen3:8b
  ```
- Or Gemini via `GEMINI_API_KEY`, if you switch `llm_config` back to a Gemini model.

## Usage

```bash
python Stalkr-ia.py <IP_or_URL>
```

Example:
```bash
python Stalkr-ia.py 192.168.1.10
```

The final report is written to `Real_Pentesting_Report.pdf` in the working directory.

---
## Next updates
Add new tools.

More options for reports formats.

Agents loops and more thinking on vulnerabilities.

Explotation with human approve. (Dangerous)


## Troubleshooting — common errors

| Error / Symptom | Likely Cause | Fix |
|---|---|---|
| `ERROR: 'nmap' is not installed on this operating system.` | `nmap` not on PATH | `sudo apt install nmap` and confirm with `nmap --version` |
| `ERROR: Whatweb not installed in the host` | `whatweb` missing | `sudo apt install whatweb` |
| `ERROR: The 'searchsploit' command is not installed...` | `exploitdb` package missing | `sudo apt install exploitdb`, then `searchsploit -u` to update the database |
| `Could not parse Nmap XML output` | Nmap scan was killed/incomplete, or target blocked the scan mid-way (firewall, rate limiting) | Re-run with a longer `timeout`, or scan fewer ports (`-p 1-1000`) to reduce scan time |
| Whatweb JSON parse errors / empty technologies list | Target port didn't respond as HTTP, or a proxy/WAF returned an unexpected response | Verify manually: `curl -I http://target:port`; confirm the port really serves HTTP |
| `searchsploit` returns no results for everything | Local Exploit-DB mirror is outdated | Run `searchsploit -u` periodically to refresh the database |
| Agents produce different port/vulnerability counts between runs | Network conditions changed between scans (firewall, load, DNS), not a bug in the script | Compare the raw JSON tool output between runs before assuming the LLM misbehaved |
| CrewAI errors like `Failed to convert output to pydantic model` | LLM output didn't match the expected schema (more likely with smaller/weaker models) | Use a model with strong tool-calling/JSON reliability (e.g. Qwen3 8B, Llama 3 Groq Tool Use) instead of a general-purpose chat model |
| Ollama connection refused | Ollama service not running | Start it with `ollama serve` (or restart the desktop app), and confirm `http://localhost:11434` is reachable |
| PDF file looks empty or missing sections | `tasks_output[i].pydantic` was `None` because the agent failed validation | Check the CrewAI console logs for the raw agent output right before the PDF step, and confirm the model supports structured/tool-calling output |
| `PermissionError` when writing the PDF | No write permission in the current directory | Run the script from a directory where you have write access, or change `filename` in `tool_generate_professional_pdf` to an absolute writable path |

