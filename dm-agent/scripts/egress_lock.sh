#!/usr/bin/env bash
# Barrera DURA de red (Linux, nftables). Bloquea que el usuario 'dmagent' hable con
# nada que no sea: loopback, los CIDR de laboratorio y los endpoints de las APIs de IA.
# Ejecuta el agente y las herramientas como ese usuario:  sudo -u dmagent python -m dm_agent ...
# Edita LAB_CIDRS y AI_HOSTS. REVISA antes de aplicar; requiere root. No lo he podido
# probar en tu máquina.
set -euo pipefail
USER_NAME="${AGENT_USER:-dmagent}"
LAB_CIDRS="${LAB_CIDRS:-127.0.0.0/8}"                # laboratorio autorizado
AI_HOSTS="${AI_HOSTS:-integrate.api.nvidia.com api.groq.com}"  # solo APIs de IA
AI_IPS=""
for h in $AI_HOSTS; do AI_IPS+=" $(getent ahostsv4 "$h" | awk '{print $1}' | sort -u | tr '\n' ' ')"; done
UID_N="$(id -u "$USER_NAME")"
nft add table inet dmagent 2>/dev/null || true
nft flush table inet dmagent
nft add chain inet dmagent out '{ type filter hook output priority 0; policy accept; }'
for c in $LAB_CIDRS; do nft add rule inet dmagent out meta skuid "$UID_N" ip daddr "$c" accept; done
for ip in $AI_IPS; do nft add rule inet dmagent out meta skuid "$UID_N" ip daddr "$ip" tcp dport 443 accept; done
nft add rule inet dmagent out meta skuid "$UID_N" udp dport 53 accept   # DNS (restringe a tu resolvedor si puedes)
nft add rule inet dmagent out meta skuid "$UID_N" counter drop
echo "Reglas aplicadas para el usuario $USER_NAME (uid $UID_N). Verifica: nft list table inet dmagent"
echo "AVISO: las IP de las APIs de IA pueden cambiar; vuelve a ejecutar el script periódicamente."
