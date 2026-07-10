# Sistema Autónomo de Simulación de Pentesting Certificado (Multi-Agente) con Gemini o llama3.1+

Este proyecto implementa un conjunto de agentes inteligentes orquestados que automatizan las fases esenciales de un análisis de vulnerabilidades y pruebas de penetración en entornos controlados de laboratorio. 

## 1. Arquitectura Avanzada del Sistema

El sistema opera bajo un flujo secuencial supervisado de forma lógica por un **Agente Director de Seguridad**, delegando las operaciones técnicas en tres agentes hiperespecializados:

```
                 [ Agente LIDER ]
                         │
        ┌────────────────┼────────────────┐
        ▼                ▼                ▼
  [ Agente 1: RECON ]  [ Agente 2: PENTESTER ]  [ Agente 3: REPORTES ]
   - Mapeo de Red       - Consulta de CVEs       - Consolidación
   - Huella Digital     - Viabilidad Exploit     - Compilación PDF
```

### DOCUMENTACION EN CONSTRUCCION


## X. EXCLUSIÓN DE RESPONSABILIDAD Y AVISO LEGAL (DISCLAIMER)

**IMPORTANTE - LEER ANTES DE EJECUTAR:** El uso de este software para escanear, auditar o atacar infraestructuras sin un consentimiento explícito, por escrito y firmado digitalmente por los propietarios legítimos de los activos está estrictamente prohibido y constituye un delito informático tipificado bajo legislaciones internacionales (como la Computer Fraud and Abuse Act en EE. UU. o leyes equivalentes de delitos informáticos en Latinoamérica y Europa). 

Este sistema ha sido diseñado exclusivamente como una herramienta educativa y de automatización para profesionales de seguridad (Red Teams) operando en laboratorios controlados o bajo contratos explícitos de Pentesting autorizados. El desarrollador no asume ninguna responsabilidad por el mal uso, daños colaterales o ramificaciones legales derivadas del empleo inapropiado de este código.
