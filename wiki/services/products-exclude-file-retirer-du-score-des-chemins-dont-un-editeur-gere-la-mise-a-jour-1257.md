---
id: 1257
title: "PRODUCTS / --exclude-file : retirer du score des chemins dont un éditeur gère la mise à jour"
status: done
who: "luc.duchosal"
due_date: 
updated_at: 2026-12-02T14:39:50
classified_at: 2026-12-02T10:47:01
classified_by: "key:7fb06ba1-e6a3-42cd-bb9b-f5170d50c484"
section: services
section_title: "Services"
---

# #1257 — PRODUCTS / --exclude-file : retirer du score des chemins dont un éditeur gère la mise à jour

**TL;DR** — OpenSSL embarqué dans des composants Microsoft et des caches gonflait le score `products` : nouvelle option `--exclude-file` qui retire un produit seulement si tous ses chemins sont couverts par une règle `<glob produit> <glob chemin>`, avec perfdata `excluded`/`excluded_count` et UNKNOWN sur fichier invalide. Livré en **1.4.35** (PyPI).

## Demande (Angel ken #2319)

Dans `products`, Defender range toute DLL `libcrypto`/`libssl` sous le produit `openssl`, quel que soit le logiciel qui l'embarque. Sur le parc Arcantel, OpenSSL fait l'essentiel du score des postes. Mesure du 02.12.2026 : sans OpenSSL, 10 hôtes non-OK sur 11 repasseraient OK.

Une bonne partie de ces copies vient de composants Microsoft (`winsxs` Edge WebView/Copilot, Office Click-to-Run, `WindowsApps`, OneDrive). Seul Microsoft peut les mettre à jour. D'autres sont des caches ou des résidus dans les profils (`.nuget\packages`, `Temp`). On veut les sortir du score sans perdre les copies sur lesquelles on peut agir (Cygwin, PHP, `System32`…). Le filtre doit donc porter sur le **chemin**, pas sur le produit.

## Spécification

- `--exclude-file FILE` sur `products`. Une règle par ligne : `<glob produit> <glob chemin>`. `#` ouvre un commentaire, les lignes vides sont ignorées.
  - Exemple : `openssl  *\windows\winsxs\*`
  - Comparaison insensible à la casse. `\` est littéral : ce n'est pas un échappement.
- **Règle conservatrice** (le même principe que `--verify-paths`) : un produit n'est exclu que si **tous** ses chemins correspondent à une règle.
  - Un seul chemin hors règle et le produit compte en entier.
  - Une entrée sans chemin (MSI) n'est jamais exclue.
- L'exclusion s'applique après la vérification des chemins (`--verify-paths`). Un produit déjà retiré comme `stale` n'est pas compté deux fois.
- Sortie : une section `Excluded entries` (produit, score, règle qui a joué).
- Perfdata : ajout de `excluded=<score>` et `excluded_count=<n>`.
  - `raw` reste le score brut complet.
  - `products` = brut − stale − excluded.
- Fichier illisible ou règle invalide : UNKNOWN explicite. On ne retombe jamais en silence sur « rien d'exclu ».
- Option `-v` : afficher la règle qui a joué pour chaque chemin.

## Côté Angel (après la release, suivi dans ken #2319)

- Fichier versionné : `monitor/nagios/check_msdefender_products.exclude`. Le chemin exact sur monitor-02 est à fixer.
- Ajout de `--exclude-file` aux deux `command_line` dans `monitor/nagios/objects/msdefender.cfg`.
- Pas de commit de cette ligne tant que la version qui connaît l'option n'est pas déployée (`semacli run nagios_check_msdefender`). Sinon le check sort en UNKNOWN.

Règles prévues :

    openssl  *\windows\winsxs\*
    openssl  *\microsoft office\root\office16\*
    openssl  *\program files\windowsapps\*
    openssl  *\appdata\local\microsoft\onedrive\*
    openssl  *\microsoft\copilot\application\*
    openssl  *\.nuget\packages\*
    openssl  *\appdata\local\temp\*
    openssl  *\squirreltemp\*

SharePoint (`conversionservices`) reste **compté** : décision de l'opérateur du 02.12.2026.

## Critères d'acceptation

- Tests : tous les chemins couverts → exclu ; chemins mêlés → compté ; aucun chemin → compté ; fichier absent → UNKNOWN ; interaction avec `stale`.
- La chaîne qualité et le gate bloquant passent. Release PyPI.

## Résolution

### Modifications

- `check_msdefender/services/products_exclusions.py` (nouveau) : `parse_exclusions` / `load_exclusions` (format, erreurs), `ExclusionRule.matches`, `ProductsExclusions.match` (règle conservatrice), `excluded_lines` (section `Excluded entries`).
- `check_msdefender/services/products_service.py` : paramètre `exclusions=`, exclusion après la vérification, ligne 1 et perfdata étendues, `stale_value` = somme des scores stale.
- `check_msdefender/cli/commands/products.py` : option `--exclude-file FILE`, fichier lu avant tout appel API.
- `check_msdefender/core/models.py` : `ProductsResult.excluded_value` / `excluded_count`.
- `tests/unit/test_products_exclusions.py` (22 tests), README (section `--exclude-file`), ARCHITECTURE.md.

### Comportements obtenus

- Une règle par ligne. Le glob chemin = le reste de la ligne, espaces compris (`*\microsoft office\root\office16\*`). `#` ouvre un commentaire en début de ligne ou après un blanc. Un `c#\` collé dans un chemin reste donc intact.
- Comparaison via `fnmatchcase` sur des chaînes en minuscules : insensible à la casse, `\` littéral.
- Ligne 1 : `N vulnerable products, score: T (raw R, K stale excluded: S, E excluded by rule: X)`. Sans exclusion ni stale, elle est inchangée.
- Section `Excluded entries (n products, score: s)` : produit, score, règle(s) qui ont joué (`glob glob (line N)`). Avec `-v`, chaque chemin est affiché avec `<- règle`.
- Perfdata : `excluded=` et `excluded_count=` dès que l'option est active, même à 0. `raw` reste le brut complet. `products = raw − stale − excluded`.
- Sans `--exclude-file`, sortie et perfdata identiques à avant.

### Garde-fous

- Un produit n'est exclu que si **tous** ses chemins (disque et registre) sont couverts par une règle dont le glob produit nomme l'entrée. Un seul chemin hors règle et il compte en entier. Une entrée sans chemin n'est jamais exclue.
- Les produits `stale` sont écartés avant l'exclusion : pas de double compte.
- Fichier illisible ou ligne invalide : `ConfigurationError`, puis `UNKNOWN: exclude file <path>...` (exit 3), avant tout appel API.
- Qualité : 274 tests passés, ruff, flake8, pyright, refurb et vulture propres. Gate palier 1 PASS, couverture 89.66 %.

### Livraison

- Commit `6476b92` feat(products): add --exclude-file to drop vendor-managed paths from the score #1257.
- Release `943dbde` chore: release version 1.4.35 : PyPI, tag `1.4.35`. Gate SonarCloud PASS, tests d'intégration verts.
- Doc : README, section `--exclude-file` ; ARCHITECTURE.md, paragraphe `products_exclusions.py`.

### Non fait ici (suivi côté Angel, ken #2319)

- Déployer 1.4.35 sur monitor-02 (`semacli run nagios_check_msdefender`).
- Versionner `monitor/nagios/check_msdefender_products.exclude` et fixer son chemin sur monitor-02.
- Ajouter `--exclude-file` aux deux `command_line` de `msdefender.cfg`, seulement **après** le déploiement : sinon le check sort en UNKNOWN.
---

[← retour à services](index.md) · [voir log](../log/2026-12-02.md)
