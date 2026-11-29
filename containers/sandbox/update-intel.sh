#!/bin/sh
# Boot do sandbox: atualiza as bases de inteligencia em segundo plano (sem bloquear
# o container) e entrega o controle ao comando. Best-effort - falha de rede nao
# derruba o sandbox. Para pular, defina ANUBIS_SKIP_INTEL_UPDATE=1.
if [ "${ANUBIS_SKIP_INTEL_UPDATE:-0}" != "1" ]; then
  {
    nuclei -update-templates -silent 2>/dev/null || true
    trivy --download-db-only --quiet 2>/dev/null || true
  } &
fi
exec "$@"
