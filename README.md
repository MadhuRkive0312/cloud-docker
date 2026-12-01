# ContainerGuard
### Docker Runtime Security and Container Forensics

## Project Description
ContainerGuard is a Docker security and digital forensics project designed to detect suspicious container activities, identify vulnerabilities, and collect forensic evidence during security incidents.

## Features
- **Runtime Monitoring:** Detects suspicious activities using Falco and six custom rules.
- **Vulnerability Scanning:** Uses Trivy to identify vulnerabilities and exposed secrets.
- **Container Hardening:** Evaluates security configurations using CIS Docker Benchmark.
- **Digital Forensics:** Collects container logs, process trees, filesystem changes, network information and metadata.
- **Evidence Integrity:** Uses SHA-256 hashing to verify collected evidence.
- **Incident Reporting:** Generates HTML forensic reports using Python and Jinja2.
- **Security Dashboard:** Displays alerts, scan results and forensic reports through Flask.

## Technologies Used
- Docker & Docker Compose
- Falco
- Trivy
- Python
- Flask
- Jinja2
- Linux / WSL Ubuntu
- SHA-256

## Project Workflow
1. Deploy containerized workloads using Docker Compose.
2. Monitor runtime activities using Falco.
3. Detect suspicious behaviour through custom rules.
4. Scan images and configurations using Trivy.
5. Assess container security using CIS benchmarks.
6. Collect and preserve forensic evidence.
7. Verify evidence integrity using SHA-256.
8. Generate incident reports and display results through the Flask dashboard.

## Project Outcome
ContainerGuard provides an integrated approach to Docker runtime monitoring, vulnerability assessment and digital forensic investigation, helping identify security threats while preserving reliable incident evidence.

## Author
**Madhusmita Halder**

M.Sc. Digital Forensics and Information Security  
National Forensic Sciences University, Bhubaneswar
