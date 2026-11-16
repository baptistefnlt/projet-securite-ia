#!/usr/bin/env bash
# =============================================================================
#  install.sh — Lab local « IA et cybersécurité »
#  Projet de sécurité M2 MIAGE-SID (F. Pascale) — B. Fumeron-Lecomte, M. Sahraoui Doukkali
#
#  Installe et configure, sur une machine Debian 12 / Ubuntu 22.04+ (VM conseillée) :
#    1. les paquets de base
#    2. Docker + Docker Compose
#    3. DVWA (application volontairement vulnérable), accessible UNIQUEMENT en local
#    4. Semgrep (analyse statique « classique ») + ses règles PHP, hors ligne
#    5. Ollama + un modèle de code local (aucune donnée n'est envoyée en ligne)
#    6. des tests de bon fonctionnement
#
#  Usage :   ./install.sh                         (modèle par défaut)
#            MODELE=qwen2.5-coder:3b ./install.sh (machine plus faible, plan B)
#
#  Le script est idempotent : on peut le relancer sans risque.
#  Journal complet : install.log (dans le dossier du kit).
# =============================================================================
set -euo pipefail

# ---------------------------------------------------------------------------
# 0. Paramètres
# ---------------------------------------------------------------------------
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # dossier du kit
MODELE="${MODELE:-qwen2.5-coder:7b}"     # modèle Ollama orienté code (~4,7 Go)
DVWA_PORT="${DVWA_PORT:-4280}"           # DVWA sur http://127.0.0.1:4280
SEMGREP_VERSION="1.185.0"                # version testée, figée pour la reproductibilité
DVWA_URL="http://127.0.0.1:${DVWA_PORT}"

exec > >(tee -a "${LAB_DIR}/install.log") 2>&1
etape() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()    { printf '\033[1;32m    OK\033[0m %s\n' "$*"; }
alerte(){ printf '\033[1;33m    ATTENTION\033[0m %s\n' "$*"; }
echec() { printf '\033[1;31m    ÉCHEC\033[0m %s\n' "$*"; exit 1; }

[[ $EUID -eq 0 ]] && echec "Lancez le script avec votre utilisateur (pas root) : il utilise sudo quand il le faut."

# ---------------------------------------------------------------------------
# 1. Vérifications de la machine et paquets de base
# ---------------------------------------------------------------------------
etape "1/6 Vérification de la machine et paquets de base"
. /etc/os-release
case "${ID}" in debian|ubuntu) ok "Système : ${PRETTY_NAME}" ;;
  *) echec "Système non prévu (${PRETTY_NAME}). Utilisez une VM Debian 12 ou Ubuntu 22.04+." ;; esac

RAM_GO=$(awk '/MemTotal/ {printf "%d", $2/1024/1024}' /proc/meminfo)
DISQUE_GO=$(df -BG --output=avail "${LAB_DIR}" | tail -1 | tr -dc '0-9')
ok "Mémoire : ${RAM_GO} Go — disque libre : ${DISQUE_GO} Go"
(( RAM_GO < 7 ))     && alerte "Moins de 8 Go de RAM : prenez MODELE=qwen2.5-coder:3b (plan B)."
(( DISQUE_GO < 15 )) && echec "Il faut au moins 15 Go libres (images Docker + modèle)."

sudo apt-get update -qq
sudo apt-get install -y -qq git curl ca-certificates python3 python3-venv jq iproute2 >/dev/null
ok "git, curl, python3, jq installés"

# ---------------------------------------------------------------------------
# 2. Docker + Docker Compose
#    Script officiel get.docker.com : adapté à un lab, pas à la production.
# ---------------------------------------------------------------------------
etape "2/6 Docker"
if ! command -v docker >/dev/null 2>&1; then
  curl -fsSL https://get.docker.com | sudo sh
  sudo usermod -aG docker "${USER}"   # effectif à la prochaine connexion
fi
sudo systemctl enable --now docker >/dev/null 2>&1 || true
DOCKER="sudo docker"                   # sudo : évite de devoir se reconnecter
${DOCKER} compose version >/dev/null || echec "Docker Compose introuvable."
ok "$(${DOCKER} --version)"

# ---------------------------------------------------------------------------
# 3. DVWA — application volontairement vulnérable (seule cible autorisée)
#    - le code source est cloné pour être analysé (dossier DVWA/)
#    - l'application tourne dans Docker, publiée sur 127.0.0.1 UNIQUEMENT :
#      elle n'est jamais joignable depuis le réseau (règle d'éthique du projet,
#      cf. article 323-1 du Code pénal : on ne teste que notre propre lab).
#    - niveau de sécurité par défaut : low (pour la vérification d'exploitabilité)
# ---------------------------------------------------------------------------
etape "3/6 DVWA"
if [[ -d "${LAB_DIR}/DVWA/.git" ]]; then
  git -C "${LAB_DIR}/DVWA" pull -q --ff-only || alerte "Mise à jour de DVWA impossible, on garde la version locale."
else
  git clone -q --depth 1 https://github.com/digininja/DVWA.git "${LAB_DIR}/DVWA"
fi
ok "Sources DVWA : commit $(git -C "${LAB_DIR}/DVWA" log -1 --format='%h du %cs')"

cat > "${LAB_DIR}/dvwa-compose.yml" <<EOF
# Généré par install.sh — DVWA isolé : port publié sur 127.0.0.1 seulement.
name: lab-dvwa
services:
  dvwa:
    image: ghcr.io/digininja/dvwa:latest
    environment:
      - DB_SERVER=db
      - DEFAULT_SECURITY_LEVEL=low
    depends_on: [db]
    ports:
      - "127.0.0.1:${DVWA_PORT}:80"
    restart: unless-stopped
  db:
    image: docker.io/library/mariadb:10
    environment:
      - MYSQL_ROOT_PASSWORD=dvwa
      - MYSQL_DATABASE=dvwa
      - MYSQL_USER=dvwa
      - MYSQL_PASSWORD=p@ssw0rd
    volumes:
      - dvwa-db:/var/lib/mysql
    restart: unless-stopped
volumes:
  dvwa-db:
EOF
${DOCKER} compose -f "${LAB_DIR}/dvwa-compose.yml" up -d --quiet-pull

printf '    Attente du démarrage de DVWA'
for _ in $(seq 1 60); do
  curl -fs -o /dev/null "${DVWA_URL}/login.php" && break
  printf '.'; sleep 2
done; echo
curl -fs -o /dev/null "${DVWA_URL}/login.php" || echec "DVWA ne répond pas sur ${DVWA_URL}."

# Création de la base (équivaut au bouton « Create / Reset Database » de setup.php).
# setup.php est protégé par un jeton anti-CSRF : on le récupère d'abord.
COOKIES="$(mktemp)"
JETON=$(curl -fs -c "${COOKIES}" "${DVWA_URL}/setup.php" \
        | grep -o "name='user_token' value='[^']*'" | head -1 | cut -d"'" -f4 || true)
if [[ -n "${JETON}" ]]; then
  curl -fs -b "${COOKIES}" -c "${COOKIES}" -o /dev/null \
       --data "create_db=Create+%2F+Reset+Database&user_token=${JETON}" "${DVWA_URL}/setup.php" \
    && ok "Base DVWA créée" || alerte "Créez la base à la main : ${DVWA_URL}/setup.php"
else
  alerte "Jeton introuvable : créez la base à la main sur ${DVWA_URL}/setup.php"
fi
rm -f "${COOKIES}"

# Contrôle d'isolement : le port ne doit écouter que sur 127.0.0.1
if ss -ltnH "sport = :${DVWA_PORT}" | awk '{print $4}' | grep -qv '^127\.0\.0\.1:'; then
  echec "DVWA écoute sur une autre adresse que 127.0.0.1 : arrêt par sécurité."
fi
ok "DVWA isolé sur ${DVWA_URL} (admin / password)"

# ---------------------------------------------------------------------------
# 4. Semgrep — l'outil d'analyse « classique » (règles écrites à l'avance)
#    Installé dans un environnement Python dédié (.venv). Les règles PHP sont
#    clonées en local : l'analyse se fait hors ligne, sans envoi de code.
# ---------------------------------------------------------------------------
etape "4/6 Semgrep"
[[ -d "${LAB_DIR}/.venv" ]] || python3 -m venv "${LAB_DIR}/.venv"
"${LAB_DIR}/.venv/bin/pip" install -q --upgrade pip
"${LAB_DIR}/.venv/bin/pip" install -q "semgrep==${SEMGREP_VERSION}"
if [[ -d "${LAB_DIR}/semgrep-rules/.git" ]]; then
  git -C "${LAB_DIR}/semgrep-rules" pull -q --ff-only || true
else
  git clone -q --depth 1 https://github.com/semgrep/semgrep-rules.git "${LAB_DIR}/semgrep-rules"
fi
ok "Semgrep $("${LAB_DIR}/.venv/bin/semgrep" --version) — règles PHP : commit $(git -C "${LAB_DIR}/semgrep-rules" log -1 --format='%h du %cs')"

# ---------------------------------------------------------------------------
# 5. Ollama + modèle local
#    Ollama écoute par défaut sur 127.0.0.1:11434 : le modèle tourne sur la
#    machine, aucun code ni résultat n'est envoyé à un service en ligne.
# ---------------------------------------------------------------------------
etape "5/6 Ollama et modèle ${MODELE}"
if ! command -v ollama >/dev/null 2>&1; then
  curl -fsSL https://ollama.com/install.sh | sh
fi
if ! curl -fs http://127.0.0.1:11434/api/version >/dev/null; then
  sudo systemctl enable --now ollama >/dev/null 2>&1 || (nohup ollama serve >/dev/null 2>&1 &)
  sleep 5
fi
curl -fs http://127.0.0.1:11434/api/version >/dev/null || echec "Ollama ne répond pas sur 127.0.0.1:11434."
[[ "${OLLAMA_HOST:-}" == 0.0.0.0* ]] && alerte "OLLAMA_HOST=0.0.0.0 expose Ollama au réseau : à retirer."
ollama pull "${MODELE}"
ok "Ollama $(curl -fs http://127.0.0.1:11434/api/version | jq -r .version), modèle ${MODELE} prêt"

# ---------------------------------------------------------------------------
# 6. Tests de bon fonctionnement
# ---------------------------------------------------------------------------
etape "6/6 Tests"
curl -fs "${DVWA_URL}/login.php" | grep -qi "dvwa" && ok "DVWA répond" || echec "DVWA ne répond pas."
[[ -f "${LAB_DIR}/DVWA/vulnerabilities/sqli/source/low.php" ]] && ok "Sources DVWA présentes" || echec "Sources DVWA absentes."
REPONSE=$(curl -fs http://127.0.0.1:11434/api/generate \
  -d "{\"model\":\"${MODELE}\",\"prompt\":\"Réponds uniquement par le mot OK.\",\"stream\":false,\"options\":{\"temperature\":0}}" \
  | jq -r .response)
[[ -n "${REPONSE}" ]] && ok "Le modèle répond : ${REPONSE:0:40}" || echec "Le modèle ne répond pas."

cat <<EOF

=============================================================================
 Lab prêt.
   DVWA         : ${DVWA_URL}   (admin / password, niveau low)
   Ollama       : http://127.0.0.1:11434   modèle ${MODELE}
   Semgrep      : ${LAB_DIR}/.venv/bin/semgrep

 Étape suivante (analyse complète, ~1 à 2 h sur CPU) :
   cd ${LAB_DIR} && nohup .venv/bin/python analyse.py --modele ${MODELE} > analyse.log 2>&1 &
 Puis : .venv/bin/python compare.py

 Arrêter DVWA : sudo docker compose -f ${LAB_DIR}/dvwa-compose.yml down
=============================================================================
EOF
