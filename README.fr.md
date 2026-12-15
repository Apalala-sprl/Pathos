# Pathos

**Vulnérabilités AWS Inspector des images ECR réellement déployées** — triage, différentiel, dette.
Par [Apalala SRL](https://www.apalala.be). *English version: [README.md](README.md).*

Inspector remonte des centaines de CVE, dont la plupart concernent des images ECR qui ne
tournent plus. Par défaut, Pathos ne garde que les findings des images **utilisées** :
en cours d'exécution sur ECS/EKS (`ecrImageInUseCount ≥ 1`) ou derrière une **fonction
Lambda** (qu'Inspector ne compte pas, Pathos les résout lui-même). Il peut aussi tout
importer. Il répond à trois questions :

1. quelles CVE touchent ce qui tourne réellement ;
2. lesquelles sont **nouvelles** depuis le scan précédent ;
3. combien il en reste **à trier ou à mitiger** (la dette), le reste étant atténué, faux
   positif, non exploitable ou accepté.

| Vue | Contenu |
|---|---|
| **Tableau de bord** | indicateurs de l'organisation (CVE ouvertes, non triées, dette, part triée, dette avec exploit ou correctif, composants SBOM vulnérables) avec cibles |
| **Vulnérabilités** | synthèse (tuiles, répartition par sévérité), filtres (dont *non traitées* : non triées ou encore à mitiger), labels, tri, triage en ligne, fiche latérale par CVE (description avec bouton de copie, scores, paquets et chemins, images, historique des décisions, liens EUVD/NVD) |
| **Images** | une ligne par image déployée, détail par artéfact porteur (war, jar, binaire, paquet OS) avec versions et chemins ; rapport imprimable / PDF |
| **Chemins** | liste à plat image × chemin × paquet × CVE, filtrable (`WEB-INF/lib`, sans chemin…) |
| **Différentiel** | nouvelles / disparues / variation d'usage entre les deux derniers scans réussis |
| **Dette** | compteur, progression, file de triage rapide classée par urgence |
| **Rapport de traitement** | toutes les décisions de triage d'une période (CVE, entités, actifs, décision, auteur, justification), imprimable / PDF |
| **Machines** | serveurs balayés sur les réseaux privés ou déclarés à la main, leurs conteneurs et images, paquets vérifiés sur OSV.dev ou par Trivy, schéma d'architecture Mermaid |
| **Scans** | région AWS et périmètre (images utilisées / toutes), historique, scan manuel ; scan planifié et rattrapage au démarrage |
| **Projets** | liens entre dépôts ECR et projets SonarQube, GitLab ou Gitea, ajoutés à la main depuis la liste des images et celle des projets visibles |
| **Code** | parcourir le code des projets liés (arborescence, README et Markdown avec schémas Mermaid dessinés, fichiers) et y chercher sur plusieurs critères : texte, chemin, extension, import, fonction appelée |
| **Diagnostic** | rapport expurgé (configuration, scans, journal récent) à télécharger, copier ou envoyer au support |
| **Administration** | organisations, membres, profils de droits, annuaires LDAP / Active Directory et OIDC, jetons d'API, journal d'audit signé ; accès AWS (SSO, clés de secours STS, environnement du conteneur) ; connexions SonarQube, GitLab, Gitea et Microsoft Defender ; tests réseau (proxy, DNS, TCP, HTTP depuis le conteneur, aussi `pathos net-check`). Réservée aux administrateurs, via l'icône engrenage |

## Déploiement (client)

Prérequis : Docker Engine, le plugin `docker compose` v2 et un accès sortant à
`ghcr.io` (directement ou via le proxy du démon Docker). L'image est **publique** :
aucun compte ni `docker login`. Elle contient aussi ses fichiers de déploiement :

```bash
mkdir pathos && cd pathos
docker run --rm ghcr.io/apalala-sprl/pathos:2.1.1 compose     > docker-compose.yml
docker run --rm ghcr.io/apalala-sprl/pathos:2.1.1 env-example > .env
```

Créez le mot de passe de la base (lu par le service `db` et par Pathos, uid 65532 ; gardez
le dossier privé) :

```bash
docker run --rm ghcr.io/apalala-sprl/pathos:2.1.1 gen-key > db-password && chmod 644 db-password
```

Dans `.env` (où `PATHOS_IMAGE` est déjà épinglée sur la version tirée), renseignez au minimum :

- `PATHOS_SECRET_KEY` — `docker run --rm ghcr.io/apalala-sprl/pathos:2.1.1 gen-key` ;
- `PATHOS_ADMIN_PASSWORD` — 12 caractères minimum (sinon un mot de passe aléatoire
  est écrit dans `/data/initial-admin-password`) ;
- l'accès AWS (voir ci-dessous).

```bash
docker compose pull
docker compose up -d
docker compose ps           # « healthy » après ~15 s
```

L'interface écoute sur `127.0.0.1:8090`. Pour un accès réseau, placez-la derrière un
reverse proxy TLS et définissez `PATHOS_PUBLIC_URL=https://…` (cookies `Secure`, HSTS)
et `PATHOS_TRUST_PROXY=true`.

### Accès AWS

Droits en lecture seule : `inspector2:ListFindings`, et pour les images des fonctions Lambda
`lambda:ListFunctions`, `lambda:ListAliases`, `lambda:GetFunction` (sans eux, le scan aboutit
avec un avertissement, sans les images Lambda).

La **région** et le **périmètre** (images utilisées ou toutes) se choisissent dans l'onglet
*Scans* ; `PATHOS_AWS_REGION` ne donne que la région par défaut. Une image est « utilisée »
si Inspector la voit tourner sur ECS/EKS, ou si une fonction Lambda de la région l'exécute
(version non publiée ou version pointée par un alias). Les nouveautés et le différentiel
comparent toujours deux scans de même région et même périmètre.

Pour chaque scan, Pathos choisit les identifiants dans l'ordre :

1. **IAM Identity Center (SSO)** — `PATHOS_SSO_START_URL`, `PATHOS_SSO_REGION`,
   `PATHOS_SSO_ACCOUNT_ID`, `PATHOS_SSO_ROLE_NAME`. La connexion se fait depuis l'UI
   (code + lien à valider dans le navigateur). Aucune CLI AWS ni montage de `~/.aws`.
2. **Clés de secours** — clés STS temporaires collées dans *Administration › Accès AWS*,
   validées par `sts:GetCallerIdentity`.
3. **Environnement** — chaîne AWS standard : rôle de tâche ECS, rôle d'instance EC2,
   web identity EKS, variables `AWS_*`.

Derrière un proxy d'entreprise : `HTTPS_PROXY` / `NO_PROXY`. Si le proxy intercepte TLS,
montez la CA et indiquez `PATHOS_EXTRA_CA_FILE` (voir `docker-compose.yml`).

Pour un SonarQube, un GitLab ou un Gitea au certificat auto-signé ou d'une autorité inconnue, chaque
connexion a une case *Ne pas vérifier le certificat du serveur* (décochée par défaut, signalée
« non vérifié » sur la page et journalisée à l'enregistrement). Sans vérification, quiconque se
place sur le chemin peut lire le jeton : ajouter l'autorité à `PATHOS_EXTRA_CA_FILE` reste
préférable.

### SonarQube

Pathos relie chaque dépôt ECR aux projets SonarQube (Server ou Cloud) qui le produisent,
puis vérifie dans leur code si une librairie vulnérable est réellement utilisée.

1. *Administration › SonarQube* : URL du serveur (et organisation pour SonarQube Cloud) et
   **jeton utilisateur**, vérifiés auprès du serveur avant d'être enregistrés ; le jeton est
   chiffré avec la clé d'instance et jamais renvoyé.
2. *Projets* : choisir une image et un projet dans les deux listes, puis « Lier ».

Droits du jeton, en lecture seule, idéalement d'un compte de service : **Browse** sur les
projets à relier, et **See Source Code** pour l'analyse d'usage. Aucun droit
d'administration ni d'analyse ; un jeton de projet ou d'analyse globale ne suffit pas (il
ne liste pas les projets). Proxy et CA d'entreprise s'appliquent comme pour AWS.

### GitLab

Seconde source pour lire le code, indépendante de SonarQube (utile s'il ne répond pas ou
n'indexe pas un projet). *Administration › GitLab* : URL du serveur et jeton d'accès,
vérifiés puis chiffrés. Les projets GitLab apparaissent ensuite à côté des projets
SonarQube dans *Projets* ; l'analyse d'usage lit leur branche par défaut.

Droits du jeton, en lecture seule : de préférence un **jeton d'accès de groupe** (compte
robot dédié), portée **`read_api`** uniquement, rôle **Reporter** sur les projets (*Guest* ne
lit pas le code d'un projet privé). GitLab impose une date d'expiration : renouvelez le jeton
à temps (erreur 401 sinon).

### Gitea

Troisième source pour lire le code, à côté de SonarQube et GitLab (Gitea ou Forgejo).
*Administration › Gitea* : adresse web du serveur (par exemple `https://git.exemple.be`, pas
celle de l'API) et jeton d'accès, vérifiés puis chiffrés. Les dépôts Gitea apparaissent
ensuite dans *Projets* ; l'analyse d'usage lit leur branche par défaut. Les dépôts archivés
et vides sont ignorés.

Droits du jeton, en lecture seule : de préférence un compte de service membre en lecture des
organisations ou équipes concernées, jeton aux seules portées **`read:repository`** et
**`read:user`** (*Paramètres › Applications › Générer un jeton*).

Un serveur Gitea saisi dans *Administration › GitLab* répond 404 : les deux API diffèrent.

### Microsoft Defender

Import en lecture seule des vulnérabilités vues par Microsoft Defender : **machines**
(serveurs et postes, Defender Vulnerability Management) et **images de conteneur**
(Defender for Cloud, lues par Azure Resource Graph). *Administration › Microsoft Defender* :
tenant Entra ID, identifiant d'application et secret client ; Pathos demande un jeton à
Entra ID avant de les enregistrer, puis chiffre le secret. *Tester* vérifie chaque source
et nomme le droit manquant.

Droits minimaux de l'application : permissions d'application **`Machine.Read.All`** et
**`Vulnerability.Read.All`** (API *WindowsDefenderATP*, consentement administrateur) pour
les machines ; rôle **Reader** sur chaque abonnement Azure choisi pour les images
(Defender for Containers activé, et le connecteur AWS de Defender pour ECR). À l'expiration
du secret, Pathos suspend la synchronisation et l'affiche.

Le **périmètre des machines** choisit ce qui entre dans les revues : groupes et étiquettes
Defender, type (serveur, poste), système, motifs de nom (`*`, `?`), inclusions et
exclusions explicites. Critères combinés par ET, valeurs d'un critère par OU, l'exclusion
l'emporte. Un aperçu compte les machines retenues ; sans règle, l'import de tout le parc
doit être confirmé.

Les constats rejoignent ceux d'Inspector, avec leur source : la table compte les machines à
côté des images et filtre par type d'actif ; la fiche liste les machines (logiciel, version,
correctif) ; la décision par occurrence s'applique à chaque machine. Une image vue par
Inspector et Defender (même empreinte) garde une ligne par CVE. Le CVSS de Defender rejoint
les sources de scores. Synchronisation après chaque scan et à la demande ; une source en
échec garde ses constats précédents (avec leur date de lecture) sans bloquer l'autre. Hôtes :
`login.microsoftonline.com`, `api.security.microsoft.com`, `management.azure.com` (tests
réseau). `PATHOS_DEFENDER=false` coupe le connecteur.

**Analyse d'usage.** Dans la fiche d'une vulnérabilité, *Usage dans le code* lit via l'API
SonarQube ou GitLab les sources des projets liés aux images touchées et les analyse avec
[ast-grep](https://ast-grep.github.io) (tree-sitter). Verdict par paquet : *fonction appelée*
(une fonction vulnérable que vous nommez, dans un fichier qui importe le paquet), *appel
possible* (import non vérifiable), *importée*, *déclarée non importée* (manifeste seul),
*absente du code* (image de base ou dépendance transitive), *paquet système*. Chaque
occurrence renvoie à la ligne dans SonarQube ou GitLab ; les appels du même nom dans des
fichiers qui n'importent pas le paquet sont listés à part. Les fonctions vulnérables sont
pré-remplies depuis OSV.dev (Go, Rust) et la GitHub Advisory Database. Un **index du code**
par projet (imports, appels, manifestes) n'est relu que si le code change (nouvelle analyse
SonarQube, nouveau commit GitLab) ; une case de la fiche force la relecture complète.

**Explorateur de code.** La page *Code* parcourt le code des projets liés depuis l'index :
arborescence, README et Markdown affichés (HTML brut neutralisé, rien n'est chargé d'ailleurs,
blocs `` ```mermaid `` dessinés en schémas), fichiers
avec numéros de ligne et lien vers SonarQube ou GitLab. La recherche multicritère combine
texte (casse ou non), chemin, extensions, module importé et fonction appelée ; tous les
critères donnés doivent être vérifiés. *Mettre à jour* rafraîchit l'index en arrière-plan.

**Couches.** Chaque paquet vulnérable est rangé dans une couche : *OS* (paquets du système
de l'image), *conteneur* (image de base, runtimes et serveurs : JDK, Tomcat, Node.js, PHP…)
ou *application* (code et dépendances de l'application), pour confier chaque constat à
l'équipe qui peut le corriger. Pathos décide d'après le type de paquet, le chemin du
fichier et l'origine de la couche d'image, et affiche sa raison sur chaque paquet. L'origine
des couches se lit dans les manifestes ECR après chaque scan, sans télécharger de couche :
une couche partagée par des images de plusieurs dépôts vient d'une image de base. Listes,
fiches d'image et exports CSV se filtrent et se comptent par couche. Un administrateur
corrige une classification par une règle (*Administration › Couches* : dépôt, préfixe de
chemin ou type de paquet → couche), appliquée aussitôt, sans nouveau scan.

**Liens suggérés.** *Projets › Calculer les suggestions* compare ce que contiennent les
images (coordonnées Maven des archives, noms et chemins des fichiers) avec les manifestes
(`pom.xml`, `build.gradle`, `package.json`, `go.mod`, `composer.json`, `Cargo.toml`) et le
Dockerfile de chaque projet SonarQube ou GitLab lisible. Chaque lien probable est montré
avec son score et ses preuves ; rien n'est lié sans accord, et une suggestion refusée n'est
plus proposée. Les coordonnées Maven viennent de l'analyse des binaires.

**Analyse des binaires.** Quand Inspector situe une librairie Java vulnérable dans une
archive d'application (`/app/app.jar/BOOT-INF/lib/x.jar`, `portal.war/WEB-INF/lib/x.jar`),
la fiche CVE propose *Analyser les binaires* : Pathos télécharge depuis ECR la couche de
l'image qui contient l'archive, l'extrait et lit le bytecode de chaque classe. Il indique
les classes de l'application qui utilisent la librairie, les membres appelés (méthode et
ligne source), les fonctions vulnérables nommées trouvées, et les autres librairies
embarquées qui s'en servent. L'attribution est exacte : on cherche les paquets du jar
embarqué lui-même. Une couche n'est lue qu'une fois (cache). Les archives du serveur ou de
l'image de base (`tomcat/lib/catalina.jar`) ne contiennent pas d'application et sont
signalées comme telles. Les couches transitent par `/data/work` (4 Go maximum par couche) ;
gzip et non compressées, pas zstd. Droits : `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer`.

**Lambda et conteneurs.** Les Lambda déployées en **zip** apparaissent comme images
`lambda/<fonction>`. Pour chaque image, Pathos liste les **conteneurs ECS** qui l'exécutent
(droits `ecs:ListClusters`, `ecs:ListTasks`, `ecs:DescribeTasks` ; sinon le scan le signale
et continue). Les pods EKS sont comptés par Inspector mais pas listés. Langages : JavaScript/TypeScript, Python,
Java/Kotlin/Scala, Go, C#, PHP, Ruby, Rust. Les appels sont reconnus par leur nom, sans
résolution des types : des indices solides, pas une preuve.

**Pré-traitement automatique.** En tête de chaque fiche CVE, Pathos propose une décision à
partir de ce qu'il sait déjà, sans LLM, avec un taux de confiance. Pour chaque image ou machine :
où le paquet a été trouvé (ECS, Lambda, machine), sa couche (OS, conteneur, application), ce qui
a été cherché, s'il a été trouvé et la proposition. Règles : plateforme visée par la CVE absente
de la cible (90 % avec « only », 75 % sinon) ; paquet du noyau dans une image de conteneur
(90 %) ; analyse des binaires : fonction vulnérable appelée → à mitiger (90 %), librairie
embarquée et utilisée par aucune classe → non exploitable (85 %) ; serveur web d'une image lancée
seulement par Lambda (70 %, 55 % s'il est embarqué) ; analyse du code source : appelée (85 %),
importée (55 %), absente (45 % : le code ajouté à la compilation n'y est pas). Une preuve d'usage
l'emporte toujours ; la CVE n'est proposée « non exploitable » que si toutes ses occurrences sont
écartées, à la confiance de la moins sûre. *Administration › Options* fixe un seuil (0 : jamais,
par défaut) au-delà duquel la proposition devient la décision, signée « Pathos (pré-traitement) »,
après chaque scan et chaque analyse ; une décision humaine n'est jamais remplacée, une décision
automatique qui ne tient plus repasse dans la dette.

## Organisations, profils et annuaires

Un même Pathos sert plusieurs organisations (clients, filiales). Chacune a ses connecteurs,
ses scans, son triage, son index de code et ses membres, invisibles des autres. La base
l'impose (sécurité au niveau des lignes) : chaque requête ne voit que les lignes de
l'organisation de la demande, et une demande sans organisation ne voit rien. Une installation
existante devient l'*organisation par défaut*.

- **Administrateurs de la plateforme** (*Administration › Organisations*) : créent les
  organisations et nomment leur premier administrateur ; ils ne voient les données d'une
  organisation qu'en devenant membre. Suspendre une organisation déconnecte ses membres et
  arrête ses scans planifiés.
- **Administrateurs d'organisation** (*Administration › Organisation*) : membres et profils,
  entités (départements, équipes, projets), connexion par annuaire.
- **Profils** : *lecture* ou *écriture* par domaine (vulnérabilités et triage, code, scans,
  connecteurs, machines, administration de l'organisation). Fournis : *Lecteur*, *Analyste*,
  *Administrateur d'organisation* ; profils personnalisés possibles. Les droits sont vérifiés
  par le serveur à chaque page et appel d'API ; les menus les suivent.
- **Entités** : les dépôts d'images se rattachent à une entité par leur nom ou un préfixe
  (`acme/*`) ; le filtre *Entité* des vulnérabilités les suit, et un membre limité à une
  entité ne voit que ses actifs.
- **Annuaires** : par organisation, LDAP / Active Directory (`ldaps://`, ou `ldap://` avec
  StartTLS ; certificat toujours vérifié, autorité privée dans `PATHOS_EXTRA_CA_FILE`) et OIDC
  (Keycloak, Entra ID : code d'autorisation avec PKCE ; adresse de retour
  `<PATHOS_PUBLIC_URL>/auth/oidc/callback`). Les correspondances de groupes donnent les
  profils ; le compte est créé à la première connexion et ses profils recalculés à chaque
  connexion. Sans groupe correspondant, aucun accès. Les mots de passe d'annuaire ne sont
  jamais conservés.
- **Changer d'organisation** : un membre de plusieurs organisations choisit l'organisation
  active dans l'en-tête.

**Machines.** *Machines* liste les machines de l'organisation : balayées sur les réseaux
privés (TCP sur les ports 22, 80, 443, 445, 3389 et 5985, nom par DNS inverse, certificat TLS ou
NetBIOS ; /20 au plus) ou déclarées à la main (celles sur Internet uniquement à la main). Avec un
compte d'accès (mot de passe, ou clé Ed25519 générée par Pathos dont la clé publique va dans
`authorized_keys`, ou importée ; scellés), Pathos se connecte en SSH, épingle la clé d'hôte à la
première connexion et refuse ensuite toute autre clé, et relève (sans jamais écrire) l'OS, les
paquets (dpkg, rpm, apk) et les conteneurs (`docker ps`). Les vulnérabilités viennent de Trivy
s'il est installé sur la machine, sinon des sources de l'organisation (OSV.dev : Debian, Ubuntu,
Alpine, Rocky, Alma). La page montre une table repliable Machine › Conteneur › Image, reliée aux
SBOM des images, et un schéma d'architecture Mermaid. Les machines Windows se joignent par
OpenSSH pour Windows.

**Applications.** *Applications* regroupe ce qui forme une application : projets de code,
dépôts d'images (nommément ou par règle de préfixe comme `portal/*`), conteneurs, machines (une
à une, ou toutes les machines d'un groupe Defender) et SBOM. Une application porte une
**importance** (1 à 10) et une **exposition** (Internet, Internet restreint, Intranet, Réseau
restreint, Air gap) ; le code, les images, les conteneurs et les machines qui y sont rattachés
en héritent (l'application la plus à risque quand il y en a plusieurs), et chacun peut les
**surcharger** : un conteneur publié derrière un mandataire passe en Internet restreint, une
machine mise en Air gap plafonne ses conteneurs. Un élément qu'aucune application n'atteint
porte ses **valeurs propres**, sinon le défaut de l'organisation (5, Internet, réglable sur
*Administration › Organisation*) avec la mention « à classer ». Chaque valeur affichée dit
d'où elle vient. La fiche d'une application montre son arbre Code › Image › Conteneur ›
Machine, ses CVE ouvertes et le lien vers la liste des vulnérabilités filtrée sur elle
(`/?application=<id>`, export compris). Chaque classement, lien ou surcharge est inscrit au
journal d'audit avec l'ancienne et la nouvelle valeur. Les droits relèvent d'un domaine
*Applications* ; surcharger un conteneur ou une machine relève du domaine *Machines*.

**Facteur de risque.** La liste des vulnérabilités a une colonne **Risque** (0–100), triable
et filtrable, après l'EPSS : pour chaque occurrence (dépôt d'images ou machine Defender),
l'importance et l'exposition effectives de l'élément où elle est évaluée (les conteneurs qui
exécutent l'image, leur maximum ; sinon l'image ; la machine) sont combinées au CVSS affiché :
`100 × (I/10) × (C/Cmax) × CVSS/10` par défaut, si bien qu'une MEDIUM sur une application
critique exposée sur Internet passe devant une HIGH sur un outil interne en air gap. Le score
d'une CVE est le maximum de ses occurrences ouvertes (de toutes, en grisé, quand toutes sont
traitées), dans l'entité, l'étiquette ou l'application choisie. L'infobulle l'explique
(occurrence, élément, valeurs et leur origine, coefficient, gravité, formule, produit brut
I × C). Un score qui repose sur la classification par défaut de l'organisation porte la
mention « défaut » : `risk_min` ne le masque jamais, un bandeau compte ces CVE et renvoie vers
`?context=default`. Les administrateurs de l'organisation choisissent la formule (produit ou
somme pondérée), les poids, un coefficient par exposition (5, 4, 3, 2, 1 par défaut), la part
du CVSS et le tri par défaut (sévérité ou risque) sur *Administration › Organisation*, avec un
aperçu ; chaque changement est audité. L'export CSV ajoute `risque`, `risque_actif` et
`risque_par_defaut` ; `GET /api/v1/cves` et la fiche d'une CVE donnent le score et, par
occurrence, l'élément, les valeurs et leur origine. La page *Images* montre les valeurs
effectives de chaque dépôt, avec un lien pour le classer ou le rattacher.

**Tableau de bord et étiquettes.** Le *Tableau de bord* montre les indicateurs de
l'organisation (CVE ouvertes, non triées, dette, part triée, dette avec exploit ou correctif,
nouvelles CVE, composants SBOM vulnérables), chacun limité à une sévérité ou une étiquette, avec
une cible ; les administrateurs d'organisation les choisissent et les ordonnent, et
`GET /api/v1/kpis` rend les mêmes valeurs. Des étiquettes `clé=valeur` se posent sur les dépôts
d'images, applications et machines (les tags des machines Defender sont lus comme étiquettes)
et filtrent la liste des vulnérabilités.

**Jetons d'API et SBOM depuis la CI.** Chaque organisation crée des jetons d'API nommés avec
des portées (`vulns:read`, `vulns:write`, `scans:write`, `code:read`, `sbom:write`), une
expiration facultative, révocables à tout moment (*Administration › Jetons d'API*) ; la valeur
n'est montrée qu'une fois, seule son empreinte est gardée. La description OpenAPI 3.1 est
servie sur `/api/v1/openapi.json`. Une étape de CI envoie le SBOM CycloneDX de ce qu'elle a
construit ; Pathos le range sous l'actif, en garde l'historique et vérifie les composants
contre les sources de l'organisation (OSV.dev par défaut, *Administration › Sources*). Exemple
Gitea Actions / GitHub Actions :

```yaml
- name: SBOM vers Pathos
  run: |
    trivy image --format cyclonedx -o sbom.json "$IMAGE:$TAG"
    curl -fsS -X POST "$PATHOS_URL/api/v1/sbom?asset=$IMAGE&kind=image&version=$TAG"       -H "Authorization: Bearer ${{ secrets.PATHOS_TOKEN }}" -H "Content-Type: application/json"       --data-binary @sbom.json
```

**Journal d'audit signé.** Chaque connexion (réussie ou non), page, appel d'API, modification
et refus est écrit au journal d'audit : une chaîne par organisation (plus une pour la
plateforme), chaque ligne portant l'empreinte de la précédente et une signature Ed25519 de la
sienne. La clé de signature est créée au premier démarrage et scellée par la clé d'instance ;
la clé publique est affichée dans *Administration › Journal*, avec l'export (JSON Lines) et le
bouton *Vérifier la chaîne*. Une ligne modifiée, supprimée ou insérée directement dans la base
est signalée avec son numéro. En ligne de commande :
`docker compose exec pathos pathos audit-verify` (code 1 en cas de rupture).

Quand Pathos se connecte à PostgreSQL en superutilisateur (le défaut de l'image `postgres`),
ses requêtes passent par le rôle sans privilège `pathos_tenant` créé par le schéma, pour que
la sécurité au niveau des lignes s'applique.

## Configuration

| Variable | Défaut | Rôle |
|---|---|---|
| `PATHOS_AWS_REGION` | `eu-west-3` | région par défaut (modifiable dans l'onglet *Scans*) |
| `PATHOS_SCAN_INTERVAL_HOURS` | `24` | planification (`0` = désactivée) |
| `PATHOS_SECRET_KEY(_FILE)` | généré dans `/data/secret.key` | clé de chiffrement des secrets stockés |
| `PATHOS_ADMIN_USER` / `PATHOS_ADMIN_PASSWORD(_FILE)` | `admin` / aléatoire | premier compte |
| `PATHOS_API_TOKEN(_FILE)` | — | jeton Bearer pour `/api/v1/*` (≥ 32 caractères) |
| `PATHOS_PUBLIC_URL` | — | en `https://`, active cookies `Secure` et HSTS |
| `PATHOS_COOKIE_SECURE`, `PATHOS_HSTS` | selon `PUBLIC_URL` | forçage explicite |
| `PATHOS_TRUST_PROXY` | `false` | lire `X-Forwarded-For` (limitation des connexions) |
| `PATHOS_SESSION_HOURS` | `12` | durée de session |
| `PATHOS_EXTRA_CA_FILE` | — | CA PEM supplémentaire (proxy, autorité privée de la base) |
| `PATHOS_DATABASE_URL` | fournie par `docker-compose.yml` | `postgres://compte@hôte:port/base?sslmode=…`, sans mot de passe |
| `PATHOS_DATABASE_PASSWORD_FILE` | `/run/secrets/db-password` | mot de passe de la base (ou `PATHOS_DATABASE_PASSWORD`) |
| `PATHOS_DATABASE_POOL` | `8` | connexions (1 à 64) |
| `PATHOS_DATABASE_TIMEOUT_SECONDS` | `10` | délai de connexion et de requête (1 à 300) |
| `PATHOS_START_EMPTY` | `false` | démarrer sur une base vide malgré un `pathos.db` 1.x présent |
| `PATHOS_LISTEN` | `0.0.0.0:8090` | écoute dans le conteneur |
| `PATHOS_LOG`, `PATHOS_LOG_FORMAT` | `info`, texte | `json` pour un collecteur |
| `PATHOS_SUPPORT_EMAIL` | — | adresse proposée sur la page *Diagnostic* (lien `mailto:`) |
| `PATHOS_SUPPORT_URL` | — | portail de tickets proposé sur la page *Diagnostic* (https) |
| `PATHOS_DEFENDER` | `true` | connecteur Microsoft Defender autorisé ; `false` : aucun appel à Microsoft |
| `PATHOS_ADVISORY_LOOKUP` | `true` | recherche des fonctions vulnérables publiées pour une CVE sur OSV.dev et la GitHub Advisory Database (identifiant de CVE uniquement, cache d'une semaine), pour pré-remplir l'analyse d'usage ; et des scores CVSS / EPSS sur ENISA (EUVD), cve.org et FIRST, après chaque scan pour les nouvelles CVE ou à la demande ; et toutes les versions corrigées des paquets de la CVE, une par branche, sur OSV.dev (fiche CVE) |
| `PATHOS_UPDATE_CHECK` | `true` | vérification quotidienne des versions publiées sur ghcr.io (noms de tags uniquement) ; les administrateurs voient un avis si une version plus récente existe |

Toute variable secrète accepte la forme `_FILE` (secrets Docker / Compose).

## Sécurité

- **Authentification obligatoire** : comptes locaux (Argon2id), sessions serveur
  (jeton 256 bits, seul son SHA-256 est stocké), cookie `HttpOnly; SameSite=Strict`,
  `Secure` et préfixe `__Host-` en HTTPS. Limitation : 10 échecs / 15 min par IP.
- **CSRF** : jeton par session exigé sur toute requête modifiante, plus contrôle d'origine.
- **Secrets au repos** chiffrés (XChaCha20-Poly1305) : jetons SSO, clés de secours.
  Jamais renvoyés par l'UI ni l'API. Une clé d'instance différente est détectée au démarrage.
- **En-têtes** : CSP stricte sans script ni style inline, `frame-ancestors 'none'`,
  `nosniff`, `no-referrer`, COOP/CORP, HSTS en HTTPS ; pages authentifiées non mises en cache.
- **Exports CSV** protégés contre l'injection de formules.
- **Conteneur** : distroless sans shell, utilisateur 65532, système de fichiers en lecture
  seule, aucune capacité, `no-new-privileges`, ressources bornées. ~66 Mo.
- **Accès AWS** en lecture seule (`inspector2:ListFindings`).

## Exploitation

```bash
docker compose logs -f --tail=100 pathos
docker compose exec pathos pathos user list
printf '%s' 'nouveau mot de passe long' | docker compose exec -T pathos pathos user set-password admin
docker compose exec -T pathos pathos user delete ancien-compte
```

**Sauvegarde** — le triage est la donnée précieuse. Sauvegardez la base **et** la clé
d'instance (`PATHOS_SECRET_KEY` ou `/data/secret.key`), sans laquelle les secrets sont illisibles :

```bash
docker compose exec -T db pg_dump -Fc -U pathos pathos > pathos-$(date +%F).dump
```

Restauration dans une base vide :

```bash
docker compose stop pathos
docker compose exec -T db pg_restore -U pathos -d pathos --clean --if-exists < pathos-AAAA-MM-JJ.dump
docker compose start pathos
```

**Passage de la 1.x (SQLite) à la 2.0 (PostgreSQL), en une commande**, dans le dossier
qui contient `docker-compose.yml` et `.env` :

```bash
docker run --rm ghcr.io/apalala-sprl/pathos:2.1.1 upgrade > upgrade.sh && sh upgrade.sh
```

Le script arrête la 1.x, copie `/data` à côté, écrit le `docker-compose.yml` de la 2.x (Pathos +
PostgreSQL), règle `PATHOS_IMAGE`, crée `db-password`, lance la migration vérifiée, démarre Pathos
et attend qu'il soit sain. L'ancien compose, l'ancien `.env` et la copie de `/data` restent à
côté, et le script affiche comment revenir en arrière. Le relancer est sans risque ; si
PostgreSQL contient déjà une migration précédente et que la 1.x fait foi,
`PATHOS_UPGRADE_REPLACE=1 sh upgrade.sh` la sauvegarde d'abord avec `pg_dump`, puis la remplace.
Les volumes montés dans l'ancien compose (CA d'entreprise, certificats) sont repris ; un
`PATHOS_EXTRA_CA_FILE` qu'aucun volume ne fournit arrête le script avec la ligne à ajouter. Les
autres modifications (ports, réseaux) sont à reporter à la main : le script affiche la commande `diff`. Une 1.x démarrée sur une image 2.x avec son ancien
compose (sans base) s'arrête tout de suite et affiche cette commande.

**À la main** — gardez la même clé d'instance,
prenez le `docker-compose.yml` de la 2.0 (commande `compose`), créez `db-password`, puis :

```bash
docker compose up -d db
docker compose run --rm pathos migrate-sqlite
docker compose up -d
```

`migrate-sqlite` copie toutes les tables en une transaction et compare les deux côtés
(nombre de lignes, SHA-256 des lignes en ordre de clé) avant de valider ; une ligne par
table. Code 0 : migrée et consignée ; 1 : refus avant écriture (cible non vide, autre clé
d'instance, schéma inconnu) ; 2 : échec pendant la copie, rien n'est gardé. `--replace`
écrase une 2.0 déjà démarrée à vide ; `--from <fichier>` lit un autre fichier. Tant que la
base est vide et `pathos.db` présent, la 2.0 refuse de démarrer (`PATHOS_START_EMPTY=true`
pour passer outre). Le fichier SQLite n'est jamais modifié.

**Retour arrière** : arrêtez la 2.0 et relancez l'image 1.9.3 sur le même volume
`pathos-data` : elle retrouve sa base SQLite telle qu'avant la migration (sans ce qui a été
fait en 2.0).

**Base PostgreSQL gérée par vos soins** : `PATHOS_DATABASE_URL=postgres://pathos@pg.exemple.be:5432/pathos?sslmode=verify-full`
(jamais de mot de passe dans l'URL) et `PATHOS_DATABASE_PASSWORD_FILE`. Un hôte distant
n'est joint qu'en TLS vérifié ; une autorité privée va dans `PATHOS_EXTRA_CA_FILE`. Le
compte doit pouvoir créer des tables dans sa base (droit `CREATE`), sans être
superutilisateur. Le mot de passe n'apparaît nulle part : journal, diagnostic et
administration n'affichent que `compte@hôte:port/base (mode TLS)`.

**Exports** : `/api/v1/export/triage.csv` et `.json` (session ou `Authorization: Bearer`),
liste des CVE filtrée depuis la page *Vulnérabilités*.

**Diagnostic / support** : la page *Diagnostic* produit un rapport (version, configuration
sans secrets, derniers scans et erreurs, état des identifiants, 400 dernières lignes du
journal). Secrets, identifiants de clés, jetons, numéros de compte AWS et adresses e-mail
sont masqués ; rien n'est envoyé automatiquement : le rapport se télécharge ou se copie,
puis se joint à un e-mail (`PATHOS_SUPPORT_EMAIL`) ou à un ticket (`PATHOS_SUPPORT_URL`).
Interface inaccessible :

```bash
docker compose exec -T pathos pathos diagnostic > pathos-diagnostic.txt   # sans le journal
docker compose logs --tail=500 pathos > pathos-logs.txt
```

**Mise à jour** : changez la version dans `PATHOS_IMAGE`, puis `docker compose pull && docker compose up -d`.

## Développement

```bash
cargo test                     # tests : transformations, agrégats, triage, auth, CSRF, admin, SonarQube
cargo clippy --all-targets -- -D warnings
docker build -t pathos:dev .
docker run --rm -v pathos-demo:/data pathos:dev demo-seed      # données fictives
docker run --rm -p 127.0.0.1:8090:8090 -v pathos-demo:/data -e PATHOS_ADMIN_PASSWORD=demo-pathos-2026 pathos:dev
```

Pile : axum 0.8, askama (gabarits compilés), PostgreSQL (postgres + r2d2, sécurité au niveau des lignes), SDK AWS Rust
(rustls + aws-lc), reqwest (SonarQube), JavaScript vanilla sans build.

## Licence

Pathos est distribué sous la [PolyForm Shield License 1.0.0](LICENSE.md). Copyright Apalala SRL.
Usage libre, y compris en entreprise et en production ; interdit de s'en servir pour
proposer un produit ou service concurrent d'Apalala. Le texte de la licence fait foi.
