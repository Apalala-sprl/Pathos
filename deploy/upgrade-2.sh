#!/bin/sh
# Pathos — passage d'une installation 1.x (SQLite) à la 2.x (PostgreSQL), en une commande,
# dans le dossier qui contient docker-compose.yml et .env :
#
#   docker run --rm @IMAGE@ upgrade > upgrade.sh && sh upgrade.sh
#
# Étapes : arrêt de Pathos 1.x, copie de /data, nouveau docker-compose.yml (Pathos + PostgreSQL),
# mot de passe de la base, migration vérifiée des données (`migrate-sqlite`), démarrage.
# Rien n'est effacé : l'ancien compose, l'ancien .env et la copie de /data sont gardés à côté,
# et la base SQLite n'est jamais modifiée. Relancer le script après un échec est sans risque.
# PATHOS_UPGRADE_REPLACE=1 : la base PostgreSQL déjà remplie (migration précédente, 2.x démarrée
# à vide) est sauvegardée avec pg_dump, puis remplacée par les données de la 1.x.
set -eu

IMAGE="${PATHOS_UPGRADE_IMAGE:-@IMAGE@}"
VOLUME=pathos-data
STAMP=$(date +%Y%m%d-%H%M%S)

say() { printf '\n==> %s\n' "$*"; }
# Compose et .env 1.x d'origine : ceux de ce passage, ou ceux d'un passage précédent interrompu.
OLD=
ENV_OLD=".env.1x-$STAMP"
rollback() {
  [ -n "$OLD" ] || return 0
  cat >&2 <<EOF

Retour à la 1.x (la base SQLite est intacte) :
  docker compose down
  cp $OLD docker-compose.yml
  cp $ENV_OLD .env
  docker compose up -d
EOF
}
die() {
  printf '\nÉCHEC : %s\n' "$*" >&2
  rollback
  exit 1
}

[ -f docker-compose.yml ] || die "pas de docker-compose.yml ici : placez-vous dans le dossier de l'installation Pathos"
[ -f .env ] || die "pas de .env ici : placez-vous dans le dossier de l'installation Pathos"
docker compose version >/dev/null 2>&1 || die "docker compose (v2) est requis"
docker volume inspect "$VOLUME" >/dev/null 2>&1 || die "volume $VOLUME introuvable : rien à migrer (nouvelle installation : suivez le README)"

say "Image cible : $IMAGE"
docker pull -q "$IMAGE" >/dev/null || die "impossible de tirer $IMAGE"
docker pull -q postgres:17-alpine >/dev/null || die "impossible de tirer postgres:17-alpine"

# Pathos 1.x écrit dans pathos.db : arrêté avant la copie, pour une copie cohérente.
say "Arrêt de Pathos"
docker stop pathos >/dev/null 2>&1 || true

say "Copie de sécurité de /data dans pathos-1x-data-$STAMP"
probe="pathos-upgrade-$STAMP"
docker create --name "$probe" -v "$VOLUME:/data:ro" postgres:17-alpine true >/dev/null
if ! docker cp "$probe:/data" "pathos-1x-data-$STAMP" >/dev/null; then
  docker rm "$probe" >/dev/null
  die "copie de /data impossible"
fi
docker rm "$probe" >/dev/null
[ -f "pathos-1x-data-$STAMP/pathos.db" ] || die "pas de pathos.db dans le volume $VOLUME : rien à migrer"

if grep -q 'postgres' docker-compose.yml; then
  say "docker-compose.yml contient déjà PostgreSQL : gardé tel quel"
  # Passage précédent interrompu : son compose 1.x (le plus récent) et son .env 1.x (le plus ancien).
  # shellcheck disable=SC2012
  OLD=$(ls -t docker-compose.yml.1x-* 2>/dev/null | head -n 1)
  # shellcheck disable=SC2012
  ENV_OLD=$(ls -t .env.1x-* 2>/dev/null | tail -n 1)
  [ -n "$ENV_OLD" ] || ENV_OLD=".env.1x-$STAMP"
else
  say "Nouveau docker-compose.yml (l'ancien : docker-compose.yml.1x-$STAMP)"
  OLD="docker-compose.yml.1x-$STAMP"
  cp docker-compose.yml "$OLD"
  docker run --rm "$IMAGE" compose > docker-compose.yml.new || die "génération du compose impossible"
  mv docker-compose.yml.new docker-compose.yml
fi

# Montages ajoutés à la main dans le compose 1.x (CA d'entreprise, certificats…) : reportés
# sous le volume des données de Pathos, sans doublon.
if [ -n "$OLD" ] && [ -f "$OLD" ]; then
  grep -E '^[[:space:]]+- [^#]*:/' "$OLD" | grep -v -E 'pathos-(data|pgdata):/' |
    grep -v -x -F -f docker-compose.yml > upgrade-mounts.tmp || true
  if [ -s upgrade-mounts.tmp ]; then
    awk 'NR == FNR { m[++n] = $0; next }
         { print }
         /^[[:space:]]+- pathos-data:\/data/ { for (i = 1; i <= n; i++) print m[i] }' \
      upgrade-mounts.tmp docker-compose.yml > docker-compose.yml.new
    mv docker-compose.yml.new docker-compose.yml
    while IFS= read -r line; do say "Montage repris de l'ancien compose :$line"; done < upgrade-mounts.tmp
  fi
  rm -f upgrade-mounts.tmp
fi

# Une CA déclarée dans .env doit être montée : sans elle, Pathos refuse de démarrer.
ca=$(sed -n 's/^PATHOS_EXTRA_CA_FILE=//p' .env | tail -n 1 | tr -d "\"'\r")
if [ -n "$ca" ] && ! grep -E "^[[:space:]]+- [^#]*:$ca(:ro)?[\"']?[[:space:]]*$" docker-compose.yml >/dev/null; then
  die "PATHOS_EXTRA_CA_FILE=$ca dans .env, mais docker-compose.yml ne monte pas ce fichier. Ajoutez sous « - pathos-data:/data » la ligne « - /chemin/sur/l-hote/ca.pem:$ca:ro », puis relancez : sh upgrade.sh"
fi

say "PATHOS_IMAGE=$IMAGE dans .env (l'ancien : .env.1x-$STAMP)"
cp .env ".env.1x-$STAMP"
grep -v '^PATHOS_IMAGE=' .env > .env.new || true
printf 'PATHOS_IMAGE=%s\n' "$IMAGE" >> .env.new
cat .env.new > .env
rm -f .env.new

if [ -s db-password ]; then
  say "Mot de passe de la base : db-password existant gardé"
else
  say "Mot de passe de la base : db-password créé"
  docker run --rm "$IMAGE" gen-key > db-password || die "génération du mot de passe impossible"
fi
# Lu par Pathos (uid 65532) et PostgreSQL ; le dossier, lui, doit rester privé.
chmod 644 db-password

say "Démarrage de PostgreSQL"
docker compose up -d db || die "PostgreSQL ne démarre pas"
i=0
until docker compose exec -T db pg_isready -U pathos -d pathos >/dev/null 2>&1; do
  i=$((i + 1))
  [ "$i" -le 60 ] || die "PostgreSQL ne répond pas après 2 minutes (docker compose logs db)"
  sleep 2
done

replace=
if [ "${PATHOS_UPGRADE_REPLACE:-}" = 1 ]; then
  say "Sauvegarde de la base PostgreSQL actuelle dans pathos-2x-avant-remplacement-$STAMP.dump"
  docker compose exec -T db pg_dump -Fc -U pathos pathos > "pathos-2x-avant-remplacement-$STAMP.dump" ||
    die "sauvegarde PostgreSQL impossible : rien n'est remplacé"
  replace=--replace
fi

say "Migration des données (vérifiée table par table)"
set +e
docker compose run --rm --no-deps pathos migrate-sqlite $replace
code=$?
set -e
case "$code" in
  0) ;;
  1) die "migration refusée avant toute écriture (message ci-dessus). Si la base PostgreSQL contient déjà une migration précédente ou une 2.x démarrée à vide, et que la 1.x fait foi : PATHOS_UPGRADE_REPLACE=1 sh upgrade.sh (elle est d'abord sauvegardée avec pg_dump)" ;;
  *) die "migration interrompue (code $code) : rien n'est gardé dans PostgreSQL, relancez le script" ;;
esac

say "Démarrage de Pathos 2"
docker compose up -d || die "démarrage impossible (docker compose logs pathos)"
i=0
while :; do
  state=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' pathos 2>/dev/null || echo absent)
  [ "$state" = healthy ] && break
  i=$((i + 1))
  [ "$i" -le 60 ] || die "Pathos n'est pas sain après 2 minutes, état $state (docker compose logs pathos)"
  sleep 2
done

cat <<EOF

Pathos 2 est démarré sur PostgreSQL, avec les données de la 1.x.
Gardés à côté : docker-compose.yml.1x-$STAMP, .env.1x-$STAMP, pathos-1x-data-$STAMP/ (contient la clé
d'instance si elle était générée : à garder privé, puis à supprimer une fois la 2.x validée).
Si vous aviez modifié l'ancien compose (CA d'entreprise, ports, réseau), reportez-le :
  diff docker-compose.yml.1x-$STAMP docker-compose.yml
EOF
rollback
