---
wiki:
  sections:
    - id: cli
      title: CLI
    - id: core
      title: Core
    - id: services
      title: Services
    - id: quality
      title: Quality & Release
---

# Architecture

`check_msdefender` est un plugin Nagios qui interroge l'API Microsoft
Defender for Endpoint et convertit les réponses en statuts
OK/WARNING/CRITICAL/UNKNOWN avec perfdata.

## CLI (`check_msdefender/cli/`)

Groupe Click avec une commande par check : `alerts`, `incidents`,
`lastseen`, `onboarding`, `vulnerabilities`, `machines`, `products`,
`detail`. Chaque commande porte ses seuils par défaut (`-w`/`-c`),
charge la configuration, construit le `DefenderClient` (avec le timeout
de `[settings]`) et délègue au service via `NagiosPlugin`.

## Core (`check_msdefender/core/`)

- `config.py` — localisation et lecture du `check_msdefender.ini`
  (répertoire courant puis `/usr/local/etc/nagios`), accès typé aux
  réglages (`get_timeout`, défaut 30 s).
- `auth.py` — credentials Azure AD (client secret ou certificat).
- `defender.py` — `DefenderClient`, client HTTP de l'API Defender
  (machines, alertes paginées OData, vulnérabilités TVM, produits).
  Une `requests.Session` rejoue les réponses transitoires (429/500/502/
  503/504) : 3 tentatives, backoff 0 s puis 4 s, `Retry-After` respecté
  mais plafonné à 5 s, soit ≤ 10 s d'attente par appel, pour tenir dans
  le `service_check_timeout` Nagios même à deux appels. Les timeouts et
  erreurs de connexion ne sont pas rejoués (30 s chacun ferait exploser
  ce budget). L'échec résiduel devient une `DefenderAPIError` d'une ligne
  (`MS Defender API 503 … after 3 attempts: GET …`).
- `path_probe.py` — `CommandPathProbe`, l'oracle « ce chemin
  existe-t-il encore sur l'hôte ? » : une commande configurable
  (`[verify] command`, gabarit `{host}`, lancée sans shell), les chemins
  sur stdin, un verdict `PRESENT`/`ABSENT`/`DENIED`/`ERROR` par ligne.
  Toute panne lève `PathProbeError` — « pas de réponse » ne doit jamais
  ressembler à « rien trouvé ».
- `nagios.py` — `NagiosPlugin` et `DefenderScalarContext` : évaluation
  des seuils (les seuils numériques sont passés en chaîne à
  `nagiosplugin`, sinon un 0 falsy serait avalé), sortie détaillée et
  perfdata. Un service peut ajouter des métriques graphées (`metrics`),
  des métriques à seuils propres (`bounded_metrics`, ex. `rce_critical`)
  et forcer l'état d'une métrique sans seuil (`metric_states`).
- `rce_ports.py` — table `tag` MSRC → ports du composant, pour
  `vulnerabilities --rce`.

## Services (`check_msdefender/services/`)

Un service par check, interface commune `get_result()` →
`{"value": int, "details": [str]}`. La valeur alimente les seuils
Nagios ; les détails forment la sortie multiligne. Les alertes et
incidents ignorent le statut `Resolved` par design.

`products_verifier.py` date les entrées de l'export Defender contre le
disque réel de la machine (`products --verify-paths`) : une entrée ne
sort du score que si l'hôte ne la confirme plus **sans ambiguïté**
(tous les chemins absents, ou fichier présent en version supérieure).
Chemin illisible, sonde en échec, entrée sans chemin ⇒ produit compté.
Le score brut, ce qui a été retiré et le nombre de non-vérifiés partent
en perfdata (`raw`/`stale`/`unverified`) à côté du score comparé aux
seuils. La sortie annonce toujours la vérification
(`path verification: N paths, A absent, U unreadable`) et annote chaque
chemin affiché du verdict de la sonde, les `PRESENT` en tête : le chemin
lu est celui qui maintient le produit au score.

`products_exclusions.py` applique les règles de l'opérateur
(`products --exclude-file`, `<glob produit> <glob chemin>` par ligne) :
un produit ne sort du score que si **tous** ses chemins sont couverts
par une règle ; entrée sans chemin ⇒ comptée. Appliqué après la
vérification (un `stale` n'est pas compté deux fois). Fichier illisible
ou règle invalide ⇒ `ConfigurationError` ⇒ UNKNOWN. Perfdata
`excluded`/`excluded_count` ; `products = raw − stale − excluded`.

`vulnerabilities --rce` (`rce_assessment.py`) ne garde que les CVE que
MSRC classe RCE et donne à chacune un niveau : type d'accès lu dans le
vecteur CVSS MSRC (`pre-auth`/`auth`/`client`), port publié (table
`rce_ports` × `exposure_file.py`, directives `publish`/`mitigate`),
exploitation active (CISA KEV ou `exploited` MSRC), palliatif déclaré.
L'état du service est le pire niveau. Les listes MSRC et KEV viennent
d'un cache local (`intel_service.py`) que seul `intel update` remplit,
une fois par jour par cron sur le serveur Nagios : le check ne
télécharge jamais rien. Cache absent ou fichier d'exposition invalide ⇒
UNKNOWN avant tout appel à Defender ; cache périmé ⇒ au moins WARNING.

## Quality & Release

`publish.sh` orchestre le pipeline : formatage (ruff, docformatter),
typage (pyright), lint (flake8, refurb, vulture, interrogate), tests
pytest avec couverture, ratchet de métriques (`doc/quality-history.csv`),
tests d'intégration, gate SonarCloud, puis bump de version, build,
publication PyPI, tag et push.
