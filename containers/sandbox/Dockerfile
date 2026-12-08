# ANUBIS - imagem do sandbox (camada 4). Base Ubuntu 24.04 slim: menor, com
# Python 3.12 (estavel para o toolset) e apt amplo. Multi-stage:
#   1) gobuild (golang:bookworm): compila/baixa os binarios Go e standalone -> /out.
#      O cache de build do Go fica aqui e e descartado.
#   2) runtime (ubuntu:24.04): instala o toolset via apt/pip/npm/gem + COPIA os
#      binarios prontos. Cobre recon/web/scan/secrets/SAST/AD/cloud/OSINT.
# Templates do nuclei baixam no 1o boot (update-intel.sh).

# =============================================================================
# Estagio 1: binarios Go + standalone em /out (descartavel).
# =============================================================================
FROM golang:1.25-bookworm AS gobuild

ENV GOBIN=/out \
    GOFLAGS=-buildvcs=false \
    GOTOOLCHAIN=auto \
    PATH=/out:/usr/local/go/bin:/root/go/bin:$PATH

RUN printf 'Acquire::Retries "8";\nAcquire::http::Timeout "30";\nAcquire::https::Timeout "30";\n' > /etc/apt/apt.conf.d/80-robust \
    && apt-get update && apt-get install -y --no-install-recommends \
      build-essential libpcap-dev git curl jq unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /out

# ProjectDiscovery via pdtm (binarios prontos). O que faltar cai para `go install`.
RUN set -eux; \
    go install github.com/projectdiscovery/pdtm/cmd/pdtm@latest; \
    (pdtm -ia || true); \
    for pair in \
      "nuclei:github.com/projectdiscovery/nuclei/v3/cmd/nuclei" \
      "httpx:github.com/projectdiscovery/httpx/cmd/httpx" \
      "subfinder:github.com/projectdiscovery/subfinder/v2/cmd/subfinder" \
      "naabu:github.com/projectdiscovery/naabu/v2/cmd/naabu" \
      "katana:github.com/projectdiscovery/katana/cmd/katana" \
      "dnsx:github.com/projectdiscovery/dnsx/cmd/dnsx" \
      "interactsh-client:github.com/projectdiscovery/interactsh/cmd/interactsh-client" \
    ; do \
      bin=${pair%%:*}; pkg=${pair#*:}; \
      if [ -x "/root/.pdtm/go/bin/$bin" ]; then cp -f "/root/.pdtm/go/bin/$bin" "/out/$bin"; \
      else go install "$pkg@latest" || true; fi; \
    done; \
    { url=$(curl -s https://api.github.com/repos/projectdiscovery/cvemap/releases/latest | jq -r '.assets[]?.browser_download_url' | grep -iE 'linux_amd64\.zip$' | head -1); \
      [ -n "$url" ] && curl -fsSL "$url" -o /tmp/cvemap.zip && unzip -o /tmp/cvemap.zip -d /tmp/cv \
        && install -m0755 "$(find /tmp/cv -type f -name cvemap | head -1)" /out/cvemap \
        && rm -rf /tmp/cvemap.zip /tmp/cv; } \
      || go install github.com/projectdiscovery/cvemap/cmd/cvemap@latest; \
    go install github.com/ffuf/ffuf/v2@latest; \
    go install github.com/OJ/gobuster/v3@latest; \
    go install github.com/jaeles-project/gospider@latest; \
    go install github.com/hahwul/dalfox/v2@latest; \
    go install golang.org/x/vuln/cmd/govulncheck@latest; \
    go install github.com/ropnop/kerbrute@latest; \
    for b in nuclei httpx subfinder naabu katana dnsx interactsh-client cvemap ffuf gobuster gospider dalfox govulncheck; do \
      [ -x "/out/$b" ] || { echo "faltou: $b" >&2; exit 1; }; \
    done

# Recon de bug bounty (Go, leves).
RUN for t in \
      github.com/lc/gau/v2/cmd/gau@latest \
      github.com/tomnomnom/waybackurls@latest \
      github.com/hakluke/hakrawler@latest \
      github.com/tomnomnom/anew@latest \
      github.com/tomnomnom/qsreplace@latest \
      github.com/tomnomnom/unfurl@latest \
      github.com/tomnomnom/gf@latest \
      github.com/PentestPad/subzy@latest \
    ; do go install "$t" || true; done

# opengrep (binario) + regras offline da comunidade.
RUN curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash \
    && ( cp -f "$(command -v opengrep)" /out/opengrep 2>/dev/null \
         || cp -f "$(find /root/.opengrep -type f -name opengrep | head -n1)" /out/opengrep ) \
    && /out/opengrep --version >/dev/null \
    && git clone --depth 1 https://github.com/opengrep/opengrep-rules /opt/opengrep-rules \
    && rm -rf /opt/opengrep-rules/.git

# kubectl, feroxbuster, amass (binarios prontos).
RUN set -eux; \
    curl -fsSL "https://dl.k8s.io/release/$(curl -fsSL https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl" -o /out/kubectl && chmod +x /out/kubectl; \
    ( fx=$(curl -s https://api.github.com/repos/epi052/feroxbuster/releases/latest | jq -r '.assets[]?.browser_download_url' | grep -iE 'x86_64-linux-feroxbuster.*\.tar\.gz$' | head -1); \
      curl -fsSL "$fx" -o /tmp/fx.tgz && tar -xzf /tmp/fx.tgz -C /tmp && install -m0755 /tmp/feroxbuster /out/feroxbuster && rm -f /tmp/fx.tgz ) || echo "AVISO: feroxbuster"; \
    ( am=$(curl -s https://api.github.com/repos/owasp-amass/amass/releases/latest | jq -r '.assets[]?.browser_download_url' | grep -iE 'linux_amd64\.tar\.gz$' | head -1); \
      curl -fsSL "$am" -o /tmp/am.tgz && mkdir -p /tmp/amx && tar -xzf /tmp/am.tgz -C /tmp/amx && install -m0755 "$(find /tmp/amx -type f -name amass | head -1)" /out/amass && rm -rf /tmp/am.tgz /tmp/amx ) || echo "AVISO: amass"

# Segredos/supply-chain + caido: gitleaks, trufflehog, trivy (binarios de release)
# e caido-cli. Best-effort; o smoke test confirma presenca.
RUN set -eux; \
    dlrel() { repo="$1"; pat="$2"; bin="$3"; \
      u=$(curl -s "https://api.github.com/repos/$repo/releases/latest" | jq -r '.assets[]?.browser_download_url' | grep -iE "$pat" | head -1); \
      [ -n "$u" ] || { echo "sem asset p/ $bin ($repo)" >&2; return 0; }; \
      curl -fsSL "$u" -o /tmp/a.tgz && mkdir -p /tmp/ax && tar -xzf /tmp/a.tgz -C /tmp/ax \
      && install -m0755 "$(find /tmp/ax -type f -name "$bin" | head -1)" "/out/$bin"; \
      rm -rf /tmp/a.tgz /tmp/ax; }; \
    dlrel gitleaks/gitleaks 'linux_x64\.tar\.gz$' gitleaks; \
    dlrel trufflesecurity/trufflehog 'linux_amd64\.tar\.gz$' trufflehog; \
    dlrel aquasecurity/trivy 'Linux-64bit\.tar\.gz$' trivy; \
    ca=0.60.0; \
    ( curl -fsSL "https://caido.download/releases/v${ca}/caido-cli-v${ca}-linux-x86_64.tar.gz" -o /tmp/c.tgz \
      && mkdir -p /tmp/cx && tar -xzf /tmp/c.tgz -C /tmp/cx \
      && install -m0755 "$(find /tmp/cx -type f -name 'caido-cli*' | head -1)" /out/caido-cli \
      && rm -rf /tmp/c.tgz /tmp/cx ) || echo "AVISO: caido-cli" >&2

# Hurl (hurl.dev): HTTP reproduzivel (o apt `hurl` do Debian/Ubuntu e outro projeto).
ARG HURL_VERSION=6.1.1
RUN set -eux; \
    dl() { curl -fsSL "https://github.com/Orange-OpenSource/hurl/releases/download/$1/hurl-$1-x86_64-unknown-linux-gnu.tar.gz" -o /tmp/hurl.tgz; }; \
    ( dl "${HURL_VERSION}" || { v=$(curl -s https://api.github.com/repos/Orange-OpenSource/hurl/releases/latest | jq -r .tag_name); dl "$v"; } ) \
    && tar -xzf /tmp/hurl.tgz -C /tmp \
    && install -m0755 "$(find /tmp -type f -name hurl | head -1)" /out/hurl \
    && install -m0755 "$(find /tmp -type f -name hurlfmt | head -1)" /out/hurlfmt 2>/dev/null || true; \
    rm -rf /tmp/hurl.tgz /tmp/hurl-*

# =============================================================================
# Estagio 2: imagem final (runtime) - Ubuntu 24.04.
# =============================================================================
FROM ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_BREAK_SYSTEM_PACKAGES=1 \
    PIP_NO_CACHE_DIR=1 \
    CHROME_PATH=/usr/bin/google-chrome \
    NUCLEI_TEMPLATES=/root/nuclei-templates \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    NODE_PATH=/usr/local/lib/node_modules \
    PATH=/usr/local/bin:/root/.local/bin:/usr/local/go/bin:$PATH

# --- Base + toolset do apt do Ubuntu (universe) --------------------------------
# scanners/web/net: nmap masscan nikto sqlmap | brute: hydra medusa ncrack hashcat
# john | AD/net: smbclient ldap-utils krb5-user ssh-audit sshpass arp-scan
# netdiscover fping | OSINT: dnsrecon fierce | libs py (3.12): impacket scapy
# paramiko | runtime libs do naabu/hurl: libpcap0.8t64 libxml2 libcurl4.
# golang-go: mantido p/ o govulncheck analisar codigo Go em runtime.
# build-essential + headers: wheels Python nativas E npm (node-gyp).
# Resiliencia: nao depender de um mirror so. Retries/timeouts + lista de mirrors
# (kernel.org edge primeiro, depois os canonicos archive/security). Se um estiver
# fora, o apt cai para o proximo em vez de falhar o build. HTTP e seguro aqui: a
# integridade dos pacotes vem da assinatura GPG (Signed-By), nao do transporte.
RUN set -eux; \
    printf 'Acquire::Retries "5";\nAcquire::http::Timeout "25";\nAcquire::https::Timeout "25";\n' > /etc/apt/apt.conf.d/80-robust; \
    printf 'http://mirrors.edge.kernel.org/ubuntu/\nhttp://archive.ubuntu.com/ubuntu/\n' > /etc/apt/anubis-mirrors.txt; \
    printf 'Types: deb\nURIs: mirror+file:/etc/apt/anubis-mirrors.txt\nSuites: noble noble-updates noble-backports noble-security\nComponents: main restricted universe multiverse\nSigned-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg\n' > /etc/apt/sources.list.d/ubuntu.sources
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl wget vim git jq ripgrep unzip xz-utils gnupg \
      dnsutils whois netcat-openbsd iputils-ping net-tools telnet iptables \
      nmap masscan ncat ndiff nikto sqlmap dirsearch wapiti whatweb wafw00f arjun \
      hydra medusa ncrack hashcat john \
      smbclient ldap-utils krb5-user \
      ssh-audit sshpass arp-scan netdiscover fping \
      dnsrecon fierce \
      python3 python3-pip python3-venv python3-setuptools python3-dev pipx \
      python3-impacket python3-scapy python3-paramiko \
      ruby ruby-dev \
      golang-go \
      libpcap0.8t64 libxml2 libcurl4 \
      build-essential libssl-dev libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Google Chrome (headless p/ agent-browser/evidencia): o chromium do Ubuntu e snap,
# que nao roda em container -> usamos o .deb oficial do Google.
RUN set -eux; \
    curl -fsSL https://dl.google.com/linux/linux_signing_key.pub | gpg --dearmor -o /usr/share/keyrings/google-chrome.gpg; \
    echo "deb [arch=amd64 signed-by=/usr/share/keyrings/google-chrome.gpg] http://dl.google.com/linux/chrome/deb/ stable main" > /etc/apt/sources.list.d/google-chrome.list; \
    apt-get update && apt-get install -y --no-install-recommends google-chrome-stable; \
    rm -rf /var/lib/apt/lists/*; \
    ln -sf /usr/bin/google-chrome /usr/bin/chromium

# Evidencia de TERMINAL REAL: xterm (emulador) + scrot (screenshot do X) + fontes mono.
# Xvfb ja esta instalado; com estes a tool `screenshot` abre um xterm rodando a saida
# REAL do comando no display virtual e fotografa a JANELA do terminal (prova nao
# fabricada, igual a uma pessoa). Sem eles, a tool cai para o render HTML do mesmo output.
RUN set -eux; \
    apt-get update && apt-get install -y --no-install-recommends \
      xterm scrot fonts-dejavu-core x11-utils; \
    rm -rf /var/lib/apt/lists/*; \
    command -v xterm >/dev/null && command -v scrot >/dev/null

# Cloud CLIs + IaC: gcloud (Google Cloud CLI, repo apt oficial cloud-sdk, que nao
# depende de codename) e Terraform (zip oficial do releases.hashicorp.com, mais
# previsivel que o apt em Ubuntu noble). Cobrem as skills cloud/gcp e tooling/terraform.
RUN set -eux; \
    curl -fsSL https://packages.cloud.google.com/apt/doc/apt-key.gpg | gpg --dearmor -o /usr/share/keyrings/cloud.google.gpg; \
    echo "deb [signed-by=/usr/share/keyrings/cloud.google.gpg] https://packages.cloud.google.com/apt cloud-sdk main" > /etc/apt/sources.list.d/google-cloud-sdk.list; \
    apt-get update && apt-get install -y --no-install-recommends google-cloud-cli; \
    rm -rf /var/lib/apt/lists/*; \
    gcloud --version >/dev/null
ARG TERRAFORM_VERSION=1.10.5
RUN set -eux; \
    v="${TERRAFORM_VERSION}"; \
    [ -n "$v" ] || v=$(curl -fsSL https://checkpoint-api.hashicorp.com/v1/check/terraform | jq -r .current_version); \
    curl -fsSL "https://releases.hashicorp.com/terraform/${v}/terraform_${v}_linux_amd64.zip" -o /tmp/tf.zip; \
    unzip -o /tmp/tf.zip -d /usr/local/bin && rm -f /tmp/tf.zip; \
    terraform version >/dev/null

# Metasploit Framework (msfconsole): installer oficial do rapid7-omnibus, que
# adiciona o repo apt e instala o pacote com o ruby embutido. Cobre tooling/metasploit.
RUN set -eux; \
    curl -fsSL https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb -o /tmp/msfinstall; \
    chmod +x /tmp/msfinstall; \
    /tmp/msfinstall; \
    rm -f /tmp/msfinstall; \
    rm -rf /var/lib/apt/lists/*; \
    command -v msfconsole >/dev/null

# Binarios prontos do estagio de build.
COPY --from=gobuild /out/ /usr/local/bin/
COPY --from=gobuild /opt/opengrep-rules /opt/opengrep-rules
RUN ln -sf /usr/local/bin/opengrep /usr/local/bin/semgrep \
    && ln -sf /usr/local/bin/httpx /usr/local/bin/httpx-toolkit \
    && for b in nuclei subfinder naabu katana dnsx interactsh-client cvemap ffuf \
         gobuster gospider dalfox govulncheck opengrep kubectl hurl; do \
         command -v "$b" >/dev/null || { echo "binario ausente apos COPY: $b" >&2; exit 1; }; \
       done

# --- CLIs/bibliotecas Python (SAST/AD/cloud/OSINT). Python 3.12 do Ubuntu. --------
RUN set -eux; \
    pip3 install --no-cache-dir --ignore-installed dnspython || true; \
    pip3 install --no-cache-dir --ignore-installed \
      requests "httpx[http2]" beautifulsoup4 lxml pyjwt cryptography \
      hypothesis pwntools mitmproxy bandit || true; \
    for pkg in certipy-ad bloodhound-ce ldapdomaindump bloodyAD coercer \
               awscli scoutsuite prowler kube-hunter; do \
      pip3 install --no-cache-dir "$pkg" || true; \
    done; \
    ( (pipx install bbot && ln -sf /root/.local/bin/bbot /usr/local/bin/bbot) || true ); \
    ( (pipx install theHarvester && ln -sf /root/.local/bin/theHarvester /usr/local/bin/theHarvester) || true ); \
    ( (pipx install pacu && ln -sf /root/.local/bin/pacu /usr/local/bin/pacu) \
      || pip3 install --no-cache-dir --ignore-installed pacu || true ); \
    ( git clone --depth 1 https://github.com/ticarpi/jwt_tool /opt/jwt_tool \
      && rm -rf /opt/jwt_tool/.git \
      && pip3 install --no-cache-dir -r /opt/jwt_tool/requirements.txt \
      && printf '#!/bin/sh\nexec python3 /opt/jwt_tool/jwt_tool.py "$@"\n' > /usr/local/bin/jwt_tool \
      && chmod +x /usr/local/bin/jwt_tool ) || true; \
    pip3 install --no-cache-dir --ignore-installed "setuptools<81" || true; \
    rm -rf /root/.cache

# NetExec (nxc): nao esta no apt do Ubuntu -> pipx do git oficial.
RUN ( pipx install git+https://github.com/Pennyw0rth/NetExec \
      && ln -sf /root/.local/bin/nxc /usr/local/bin/nxc \
      && ln -sf /root/.local/bin/netexec /usr/local/bin/netexec ) || true
# Compat de nome: as skills chamam `certipy` (o pacote instala `certipy-ad`).
RUN { c=$(command -v certipy-ad) && ln -sf "$c" /usr/local/bin/certipy; } 2>/dev/null || true

# enum4linux-ng: NAO esta no PyPI -> git + shim.
RUN git clone --depth 1 https://github.com/cddmp/enum4linux-ng /opt/enum4linux-ng \
      && rm -rf /opt/enum4linux-ng/.git \
      && ( pip3 install --no-cache-dir -r /opt/enum4linux-ng/requirements.txt || true ) \
      && printf '#!/bin/sh\nexec python3 /opt/enum4linux-ng/enum4linux-ng.py "$@"\n' > /usr/local/bin/enum4linux-ng \
      && chmod +x /usr/local/bin/enum4linux-ng || echo "AVISO: enum4linux-ng"

# responder (git), testssl (git), wpscan (gem). enumerate-iam (git).
RUN git clone --depth 1 https://github.com/lgandx/Responder /opt/responder \
      && rm -rf /opt/responder/.git \
      && printf '#!/bin/sh\nexec python3 /opt/responder/Responder.py "$@"\n' > /usr/local/bin/responder \
      && chmod +x /usr/local/bin/responder || true; \
    git clone --depth 1 https://github.com/drwetter/testssl.sh /opt/testssl \
      && rm -rf /opt/testssl/.git \
      && ln -sf /opt/testssl/testssl.sh /usr/local/bin/testssl.sh \
      && ln -sf /opt/testssl/testssl.sh /usr/local/bin/testssl || true; \
    git clone --depth 1 https://github.com/andresriancho/enumerate-iam /opt/enumerate-iam || true; \
    gem install --no-document wpscan || true

# Node 22 do tarball oficial: o node do apt do Ubuntu e 18, e @ast-grep/cli exige
# >=20 e agent-browser >=22. Instalado em /usr/local (node/npm no PATH).
ARG NODE_VERSION=22.12.0
RUN set -eux; \
    curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" -o /tmp/node.tar.xz; \
    tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --no-same-owner; \
    rm -f /tmp/node.tar.xz; \
    node --version; npm --version

# --- Node: ast-grep, agent-browser e utilitarios JS de recon/SAST ---------------
RUN npm install -g @ast-grep/cli agent-browser \
    && command -v ast-grep >/dev/null && command -v agent-browser >/dev/null
RUN for p in retire eslint js-beautify jshint tree-sitter-cli; do npm install -g "$p" || true; done; \
    npm cache clean --force || true

# Playwright + Chromium: browser automation determinista (navegacao, formularios,
# screenshots de PoC). O Chromium pinado do Playwright vai para PLAYWRIGHT_BROWSERS_PATH
# (/ms-playwright); --with-deps instala as libs de SO via apt. Cobre tooling/playwright.
RUN set -eux; \
    npm install -g playwright; \
    playwright install --with-deps chromium; \
    playwright --version; \
    node -e "require('playwright')"; \
    rm -rf /var/lib/apt/lists/* /root/.npm

# --- Arsenal de privilege escalation local de host (Linux + Windows) ------------
# Servido pelo agente ao alvo a partir de /opt/privesc. Scripts (linpeas/LES2) e
# binarios prontos (winPEAS, pspy, familia Potato, GhostPack) vindos de releases
# oficiais do GitHub, com versao pinada por ARG e fallback para a release mais
# recente da API (mesmo idioma de HURL/Terraform acima). Best-effort por item: a
# imagem nao quebra se um release estiver fora do ar; o smoke test confirma presenca.
# Cobre as skills tech/linux-privesc, tech/windows-privesc e tooling/peass|pspy|potato.
ARG PEASS_VERSION=20251103-27f43e01
ARG PSPY_VERSION=v1.2.1
ARG PRINTSPOOFER_VERSION=v1.0
ARG GODPOTATO_VERSION=V1.20
ARG JUICYPOTATONG_VERSION=v1.1
RUN set -eux; \
    mkdir -p /opt/privesc; \
    # getrel: baixa um asset de um release pinado; se falhar, cai para releases/latest da API.
    getrel() { repo="$1"; tag="$2"; asset="$3"; out="$4"; \
      curl -fsSL "https://github.com/$repo/releases/download/$tag/$asset" -o "$out" && return 0; \
      u=$(curl -s "https://api.github.com/repos/$repo/releases/latest" | jq -r --arg a "$asset" '.assets[]? | select(.name==$a) | .browser_download_url' | head -1); \
      [ -n "$u" ] && curl -fsSL "$u" -o "$out"; }; \
    # PEASS-ng: linpeas.sh (Linux) + winPEAS (x64, bat, ps1). Nomes de asset estaveis por release.
    getrel peass-ng/PEASS-ng "${PEASS_VERSION}" linpeas.sh     /opt/privesc/linpeas.sh     || echo "AVISO: linpeas.sh"; \
    getrel peass-ng/PEASS-ng "${PEASS_VERSION}" winPEASx64.exe /opt/privesc/winPEASx64.exe || echo "AVISO: winPEASx64.exe"; \
    getrel peass-ng/PEASS-ng "${PEASS_VERSION}" winPEAS.bat    /opt/privesc/winPEAS.bat    || echo "AVISO: winPEAS.bat"; \
    getrel peass-ng/PEASS-ng "${PEASS_VERSION}" winPEAS.ps1    /opt/privesc/winPEAS.ps1    || echo "AVISO: winPEAS.ps1"; \
    # pspy: pspy64 e pspy32 (estaticos, sem libc) para monitorar cron/processos sem root.
    getrel DominicBreuker/pspy "${PSPY_VERSION}" pspy64 /opt/privesc/pspy64 || echo "AVISO: pspy64"; \
    getrel DominicBreuker/pspy "${PSPY_VERSION}" pspy32 /opt/privesc/pspy32 || echo "AVISO: pspy32"; \
    # Familia Potato (SeImpersonate/SeAssignPrimaryToken -> SYSTEM): PrintSpoofer, GodPotato, JuicyPotatoNG.
    getrel itm4n/PrintSpoofer "${PRINTSPOOFER_VERSION}" PrintSpoofer64.exe /opt/privesc/PrintSpoofer64.exe || echo "AVISO: PrintSpoofer64.exe"; \
    getrel BeichenDream/GodPotato "${GODPOTATO_VERSION}" GodPotato-NET4.exe /opt/privesc/GodPotato-NET4.exe || echo "AVISO: GodPotato-NET4.exe"; \
    ( getrel antonioCoco/JuicyPotatoNG "${JUICYPOTATONG_VERSION}" JuicyPotatoNG.zip /tmp/jpng.zip \
      && unzip -o /tmp/jpng.zip -d /tmp/jpng \
      && install -m0644 "$(find /tmp/jpng -iname 'JuicyPotatoNG.exe' | head -1)" /opt/privesc/JuicyPotatoNG.exe \
      && rm -rf /tmp/jpng.zip /tmp/jpng ) || echo "AVISO: JuicyPotatoNG"; \
    # GhostPack (upstream nao publica binario): mirror compilado de referencia (Seatbelt, SharpUp).
    for b in Seatbelt.exe SharpUp.exe; do \
      curl -fsSL "https://github.com/r3motecontrol/Ghostpack-CompiledBinaries/raw/master/$b" -o "/opt/privesc/$b" || echo "AVISO: $b"; \
    done; \
    # linux-exploit-suggester (LES2): casa `uname -r` com CVEs de kernel.
    curl -fsSL "https://raw.githubusercontent.com/The-Z-Labs/linux-exploit-suggester/master/linux-exploit-suggester.sh" \
      -o /opt/privesc/linux-exploit-suggester.sh || echo "AVISO: linux-exploit-suggester.sh"; \
    chmod +x /opt/privesc/linpeas.sh /opt/privesc/linux-exploit-suggester.sh \
             /opt/privesc/pspy64 /opt/privesc/pspy32 2>/dev/null || true

# wesng (Windows Exploit Suggester - Next Generation): nao esta no PyPI -> git + shim
# `wes`. Atualiza a base de CVEs no build (best-effort). Cobre a skill windows-privesc.
RUN git clone --depth 1 https://github.com/bitsadmin/wesng /opt/wesng \
      && rm -rf /opt/wesng/.git \
      && printf '#!/bin/sh\nexec python3 /opt/wesng/wes.py "$@"\n' > /usr/local/bin/wes \
      && chmod +x /usr/local/bin/wes \
      && ( python3 /opt/wesng/wes.py --update || true ) || echo "AVISO: wesng"

# --- Wordlists: SecLists (enxuto) + rockyou + SambaTu (BR). ----------------------
# sparse-checkout so das pastas mais usadas (Passwords, Discovery web/DNS, Usernames,
# Fuzzing) -> corta ~2GB do repo completo sem perder o essencial de brute/fuzz/dns.
RUN git clone --depth 1 --filter=blob:none --sparse https://github.com/danielmiessler/SecLists /usr/share/seclists \
      && git -C /usr/share/seclists sparse-checkout set \
           Passwords/Common-Credentials Passwords/Leaked-Databases Passwords/Default-Credentials \
           Discovery/Web-Content Discovery/DNS Usernames Fuzzing \
      && rm -rf /usr/share/seclists/.git \
      && ( [ -f /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz ] \
           && tar -xzf /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt.tar.gz \
                -C /usr/share/seclists/Passwords/Leaked-Databases/ || true ) \
    || echo "AVISO: SecLists nao clonado"
# SambaTu (HideMeBr): wordlists BR focadas.
RUN git clone --depth 1 https://github.com/HideMeBr/SambaTu /usr/share/wordlists/sambatu \
      && rm -rf /usr/share/wordlists/sambatu/.git || echo "AVISO: SambaTu nao clonado"

# Boot: atualiza templates do nuclei em segundo plano a cada start.
# ``sed`` tira CR do shebang: se o script for copiado com line-ending CRLF (checkout
# no Windows), o kernel tenta exec ``/bin/sh\r`` e o container morre com
# "no such file or directory". Normaliza para LF antes de tornar executavel.
COPY update-intel.sh /usr/local/bin/anubis-update-intel
RUN sed -i 's/\r$//' /usr/local/bin/anubis-update-intel \
    && chmod +x /usr/local/bin/anubis-update-intel

# httpx: o pip (``httpx[http2]`` na toolchain Python) registra um /usr/local/bin/httpx
# (cliente Python da lib httpx) que SOBRESCREVE o httpx Go do ProjectDiscovery copiado
# la em cima. Re-afirma o binario Go por ULTIMO, para o ``httpx`` do PATH ser o scanner
# (a lib Python continua em site-packages para quem faz ``import httpx``).
COPY --from=gobuild /out/httpx /usr/local/bin/httpx

WORKDIR /work
ENTRYPOINT ["/usr/local/bin/anubis-update-intel"]
CMD ["/bin/bash"]
