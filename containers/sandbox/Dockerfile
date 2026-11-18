# ANUBIS - imagem do sandbox (camada ④). Base Kali com o arsenal dos agentes.
# Skeleton: lista representativa; fixe versões e otimize camadas ao implementar a fase 1.
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

# Arsenal base (recon, web, scanners). Ferramentas Go/JS extras entram via go install / npm.
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap masscan \
      nuclei sqlmap ffuf gobuster dirsearch wapiti whatweb wafw00f \
      curl wget git jq ripgrep \
      python3 python3-pip python3-venv \
      nodejs npm \
    && rm -rf /var/lib/apt/lists/*

# TODO(fase 1): subfinder, naabu, httpx, katana, dnsx (ProjectDiscovery via go install);
#               dalfox; playwright + browsers; trufflehog, gitleaks; trivy; jwt_tool; interactsh-client.

WORKDIR /work
CMD ["/bin/bash"]
