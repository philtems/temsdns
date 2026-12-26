# temsdns — Manuel utilisateur

**Version 2.0.0** — Philippe TEMESI — https://www.tems.be — 2026

`temsdns` est un serveur DNS multi-zone orienté DNSBL, avec transport UDP/TCP,
EDNS0, forwarding d’accès contrôlé ou résolution récursive directe depuis les
serveurs racine, cache local, limitation de débit par client et journalisation.

Ce manuel décrit les paramètres de configuration, les fichiers utilisés et le
comportement du serveur. Il ne couvre pas l’installation ni la compilation.

---

## 1. Vue d’ensemble du fonctionnement

Pour chaque requête reçue, `temsdns` applique l’ordre suivant :

1. Rejet silencieux si le client est dans `deny-file`.
2. Contrôle du format de la requête (opcode `QUERY`, une seule question, classe `IN`).
3. Limiteur de débit par IP cliente, sauf si le client est exempté.
4. Blocage de domaines (`blocked-domains-file`) : si le client est concerné
   (blocage global ou liste de clients) et que le nom correspond à un motif du
   fichier (et que le client n'est pas dans les exceptions) :
   - requête de type `A` (1) : réponse `NOERROR` avec l'adresse `127.0.0.66` ;
   - autres types : réponse `REFUSED`.
5. Si le nom demandé appartient à une zone locale configurée (zone DNSBL ou
   zone autoritaire statique, la plus spécifique l'emporte) :
   - pour une zone statique : sélection de la vue selon l'IP cliente (préfixe
     le plus long, sinon vue par défaut), réponse autoritaire, sans forwarding ;
   - pour une zone DNSBL : réponse autoritaire de la zone, sans forwarding.
6. Sinon, le domaine est externe :
   - si le client n’est pas autorisé par `allow-forward` / `allow-forward-file` :
     réponse `REFUSED` ;
   - si `RD=0` : réponse depuis le cache si présente, sinon `REFUSED` ;
   - si le cache contient une réponse valide : réponse depuis le cache ;
   - sinon : requête vers les forwarders configurés s’il y en a, sinon
     résolution récursive directe depuis les serveurs racine si `recursion = true`
     (ou bascule vers la racine si `recursive-fallback = true` et que les
     forwarders échouent), mise en cache éventuelle et réponse au client ;
   - si aucun forwarder n’est utilisable et que la récursion est désactivée :
     réponse `SERVFAIL`.

Les zones locales (DNSBL et statiques) sont toujours prioritaires sur le
forwarding. Une requête sous une zone locale qui ne correspond à aucun
enregistrement reçoit une réponse autoritaire (`NXDOMAIN`, `NODATA` ou `NOTIMP`
selon le cas) et n’est jamais transmise aux forwarders.

---

## 2. Fichier de configuration principal

Le fichier principal est un fichier INI, généralement
`/etc/temsdns/temsdns.conf` (un exemple complet est fourni dans
`temsdns.conf.example`).

### 2.1 Syntaxe générale

```ini
# Commentaire
; Autre forme de commentaire

[global]
interface = 0.0.0.0:53

[domain "dnsbl.example.com"]
response = 127.0.0.2
self = 192.0.2.10
```

Règles de syntaxe :

- Les sections reconnues sont `[global]`, `[rate-limit]` et
  `[domain "nom"]`.
- Les noms de clés sont insensibles à la casse.
- Les lignes vides et les lignes commençant par `#` ou `;` sont ignorées.
- Les clés répétées sont conservées dans l’ordre de déclaration pour les
  options multi-valeurs (`txt`, `mx`, `source`, `source-file`, `rule`, etc.).
- Les booléens acceptent : `true`, `yes`, `1`, `on` et `false`, `no`, `0`, `off`.
- Certaines options acceptent une liste séparée par des virgules ; les espaces
  autour des éléments sont ignorés.
- Les valeurs `txt` entourées de guillemets simples ou doubles sont débarrassées
  des guillemets externes.
- Une clé inconnue dans `[global]` ou une section `[domain]` produit un
  avertissement dans les logs, sans empêcher le démarrage.
- En mode fichier de configuration, les sections `[domain "..."]` et
  `[zone "..."]` sont optionnelles : une configuration limitée à `[global]`
  démarre le serveur sans zone locale (résolution récursive/forwarding et
  cache uniquement).

---

## 3. Section `[global]`

Toutes les options ci-dessous peuvent être placées dans `[global]`. Les options
de rate limiting peuvent aussi être placées dans `[rate-limit]` avec leurs noms
courts (`enabled`, `rate`, `burst`, etc.).

### 3.1 Écoute et exécution

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `interface` | adresse ou `adresse:port` | `0.0.0.0:53` | Adresse d’écoute UDP et TCP. Si le port est omis, le port 53 est utilisé. IPv6 : `[2001:db8::1]:53` ou `2001:db8::1` (port 53). |
| `daemon` | booléen | `false` | Démarre en arrière-plan. Le fichier PID est `/tmp/temsdns.pid`. Ignoré sous Windows (utiliser le service natif, section 9.1). |
| `verbose` | booléen | `false` | Active les logs de niveau `DEBUG`. |
| `event-log` | booléen | `false` (`true` en service Windows) | Recopie aussi les journaux dans l’Event Log Windows (journal Application, source `temsdns`). Sans effet hors Windows. |
| `log` | chemin | aucun | Fichier du journal principal du serveur. Les logs sont aussi envoyés sur la sortie standard. |
| `log-rotate-lines` | entier | `0` (désactivé) | Nombre de lignes à partir duquel le fichier courant est compressé et remplacé par un nouveau fichier vide. |
| `log-rotate-days` | entier | `0` (désactivé) | Ancienneté maximale du fichier courant en jours avant compression et remplacement par un nouveau fichier vide. |
| `log-rotate-keep` | entier ou `unlimited` | `0` (illimité) | Nombre maximal d'archives `.bz2` conservées par fichier journal ; les plus anciennes sont supprimées. |
| `log-rotate-archive-dir` | chemin | dossier de chaque journal | Dossier de destination des archives `.bz2`. Par défaut, chaque archive est placée dans le même dossier que le journal dont elle provient. Alias : `log-rotate-dir`, `log-archive-dir`. |
| `stats-interval` | secondes | `0` (désactivé) | Intervalle de journalisation des statistiques internes. `0` désactive ce résumé périodique. |

### 3.2 Chargement et rechargement des listes

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `reload` | minutes | `0` (désactivé) | Intervalle de rechargement automatique des sources de zones, de la whitelist globale, des fichiers `allow-forward-file` et des fichiers de blocage de domaines. `SIGHUP` déclenche aussi un rechargement immédiat. |

### 3.3 Contrôle d’accès et whitelist DNSBL

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `deny-file` | chemin | aucun | Fichier d’IP/CIDR interdits. Un client présent dans ce fichier est ignoré silencieusement (aucune réponse DNS). Prioritaire sur tout le reste. |
| `no-request-limit` | liste d’IP/CIDR séparés par des virgules | aucun | Clients exemptés du limiteur de débit. |
| `no-request-limit-file` | chemin | aucun | Fichier d’IP/CIDR exemptés du limiteur de débit (une entrée par ligne). |
| `whitelist` | liste de sources | aucun | Sources de la whitelist globale DNSBL : fichiers locaux ou URL `http://` / `https://`, séparés par des virgules. Peut être répété. Les IP de cette whitelist ne sont jamais déclarées bloquées par les zones DNSBL. |
| `whitelist-source` | alias de `whitelist` | aucun | Même comportement. |
| `max-requests` | entier | `0` | Compatibilité : plafond de requêtes par minute et par client. Voir la section rate limiting pour l’interaction avec `[rate-limit]`. `0` = illimité si aucun autre réglage de débit n’est fourni. |

Une erreur de lecture de `deny-file` ou `no-request-limit-file` est journalisée
mais n’empêche pas le démarrage. Une erreur de chargement de la whitelist au
démarrage est en revanche bloquante.

### 3.4 Forwarding et ACL de forwarding

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `allow-forward` | liste d’IP/CIDR séparés par des virgules | vide | Clients autorisés à interroger des domaines externes (non locaux). Peut être répété. Si la liste totale est vide, tout forwarding est refusé. |
| `allow-forward-file` | liste de fichiers séparés par des virgules | aucun | Fichiers contenant une IP ou un CIDR par ligne pour autoriser le forwarding. Peut être répété. |
| `allow-any` | booléen | `false` | Autorise les requêtes de type `ANY` pour les domaines externes (forwarding/récursion). Désactivé par défaut : `ANY` externe reçoit `REFUSED` (action `ANY_DISABLED`). Les zones statiques restent régies par leur option `allow-any` par vue. Alias : `allow-any-queries`. |
| `forwarder` / `forwarders` | liste d’adresses séparées par des virgules | aucun | Serveurs DNS amont : `IP` (port 53 par défaut) ou `IP:port`. IPv6 nu = port 53, ou `[adresse]:port`. Peut être répété. |
| `forward-timeout-ms` | millisecondes | `2000` | Délai maximal par tentative UDP/TCP vers un amont. Minimum 1. |
| `forward-attempts` | entier | `2` | Nombre total de tentatives avant de renvoyer `SERVFAIL`. Les amonts sont choisis en round-robin. Minimum 1. |
| `forward-max-concurrent` | entier | `256` | Nombre maximal de requêtes amont simultanées (plafond global), utilisé aussi pour la récursion. Minimum 1. |
| `recursion` | booléen | `true` | Active la résolution récursive itérative directe depuis les serveurs racine lorsque `forwarders` est vide, ou en secours si `recursive-fallback = true`. |
| `recursive-fallback` | booléen | `false` | Si `true` et que des forwarders sont configurés, tente la résolution récursive depuis la racine lorsque tous les forwarders échouent (`SERVFAIL`/timeout). |
| `root-servers` / `root-hints` | liste d’adresses séparées par des virgules | hints IPv4 intégrés | Serveurs racine explicites : `IP` (port 53) ou `IP:port`. Si absent ou vide, les 13 adresses IPv4 des serveurs racine sont utilisées. Peut être répété. |
| `recursor-cache` / `recursor-cache-enabled` | booléen | `true` | Active le cache interne du résolveur récursif (délégations NS et adresses de NS). Désactivable aussi avec `recursor-cache-ttl = 0`. |
| `recursor-cache-ttl` / `recursor-cache-max-ttl` | secondes | `3600` | Durée maximale de conservation d’une entrée du cache récursif. La durée effective est le minimum entre le TTL DNS de l’enregistrement et cette valeur. `0` désactive le cache. |
| `recursor-cache-max-entries` | entier | `10000` | Nombre maximal d’entrées par cache interne du résolveur (délégations et adresses de NS). |

Le forwarding n’autorise jamais un client non listé à interroger les zones
locales : ces dernières restent régies uniquement par `deny-file` et le
limiteur de débit.

#### Résolution récursive depuis la racine

Lorsqu’aucun forwarder n’est configuré et que `recursion = true` (valeur par
défaut), `temsdns` résout lui-même les domaines externes de façon itérative :

1. interrogation d’un serveur racine avec `RD=0` ;
2. suivi des délégations `NS` et utilisation des adresses « glue » fournies ;
3. résolution récursive de l’adresse d’un serveur NS si aucun glue n’est fourni ;
4. poursuite jusqu’au serveur faisant autorité pour le nom demandé ;
5. suivi des chaînes `CNAME` (avec détection de boucles et profondeur maximale).

Le serveur répond avec les réponses `A`, `AAAA`, `CNAME`, `NS`, etc. du serveur
faisant autorité, et met en cache la réponse finale via le cache local. Le
résolveur récursif conserve aussi en mémoire les délégations `NS` (serveurs et
TTL) ainsi que les adresses de NS avec un plafond de durée réglable via
`recursor-cache-ttl` : une requête ultérieure sous une zone déjà déléguée
rejoint directement ses serveurs au lieu de repartir de la racine. Si une
délégation en cache échoue, elle est invalidée et la résolution reprend depuis
la racine. Chaque échange avec un serveur faisant autorité utilise
`forward-timeout-ms` ; la
résolution complète est bornée dans le temps et en profondeur (16 niveaux). La
résolution récursive ne valide pas DNSSEC (elle transmet `DO`/`CD` mais ne
positionne pas `AD`).

Ordre de sélection pour un domaine externe :

1. si `forwarders` est non vide : forwarding d’abord ;
2. si le forwarding échoue et `recursive-fallback = true` et `recursion = true` :
   récursion depuis la racine ;
3. si `forwarders` est vide et `recursion = true` : récursion depuis la racine ;
4. sinon : `SERVFAIL`.

### 3.5 Cache local

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `cache` / `cache-enabled` | booléen | `true` | Active le cache des réponses provenant des forwarders ou de la résolution récursive. |
| `cache-max-entries` | entier | `10000` | Nombre maximal d’entrées en cache. |
| `cache-min-ttl` | secondes | `0` | TTL minimal appliqué aux réponses mises en cache. `0` désactive ce plancher. |
| `cache-max-ttl` | secondes | `86400` | TTL maximal appliqué aux réponses mises en cache. `0` désactive ce plafond. |
| `cache-negative-ttl` | secondes | `60` | TTL de repli pour les réponses négatives (`NXDOMAIN` ou `NODATA`) lorsqu’aucun SOA n’est disponible pour calculer le TTL. |

Le cache ne stocke que les réponses `NOERROR` ou `NXDOMAIN` non tronquées, avec
un TTL non nul. Les TTL sont décrémentés à chaque lecture. Les réponses des
zones locales ne passent pas par ce cache.

### 3.6 Journalisation des requêtes et des IP bloquées

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `query-log` | chemin | aucun | Fichier de journal des requêtes DNS. Écriture asynchrone via un canal borné de 4096 lignes ; si le canal est plein, les nouvelles lignes sont abandonnées plutôt que de bloquer les requêtes. Le fichier est créé/tronqué au démarrage. |
| `dbl-save` | chemin | aucun | Fichier où sont enregistrées, sans doublon pour la session, les IP reconnues bloquées par une source DNSBL distante (`dnsbl://`). Le fichier est créé/tronqué au démarrage. |

### 3.7 Rate limiting dans `[global]`

Les clés suivantes existent en version longue dans `[global]`, ou en version
courte dans `[rate-limit]` :

| Clé longue `[global]` | Clé courte `[rate-limit]` | Type | Défaut | Description |
|---|---|---|---|---|
| `rate-limit` | `enabled` | booléen | activé si `max-requests > 0` ou si un réglage explicite est présent | Active/désactive le limiteur. |
| `rate-limit-rate` | `rate` | décimal | `10.0` | Débit soutenu en requêtes par seconde et par IP cliente. |
| `rate-limit-burst` | `burst` | entier | `20` | Taille de la rafale immédiate par IP cliente. |
| `rate-limit-max-delay-ms` | `max-delay-ms` | millisecondes | `300` | Retard maximal accordé pour lisser une requête en excès. Au-delà : `REFUSED`. `0` interdit tout retard. |
| `rate-limit-cooldown` | `cooldown` | secondes | `10` | Durée de refus après dépassement ayant conduit à un `REFUSED`. `0` désactive le cooldown. |
| `rate-limit-ipv6-prefix` | `ipv6-prefix` | entier 0–128 | `64` | Préfixe utilisé pour regrouper les clients IPv6. `128` limite par adresse IPv6 exacte. |
| `rate-limit-max-buckets` | `max-buckets` | entier | `100000` | Nombre maximal de seaux de clients suivis simultanément. |
| `rule` / `rate-rule` | `rule` | chaîne | aucun | Règle CIDR individuelle. Répétable. Voir section 5. |

### 3.8 Blocage de domaines

Un fichier texte contient des domaines à bloquer, un par ligne :

```text
# commentaires et lignes vides ignorés
domain.tld
www.domain.tld
*.domain.tld
```

- `domain.tld` et `www.domain.tld` : correspondance exacte avec le nom demandé
  (insensible à la casse et au point final).
- `*.domain.tld` : correspond à tous les sous-domaines (`www.domain.tld`,
  `a.b.domain.tld`) mais **pas** à `domain.tld` lui-même.
- Les lignes vides et commençant par `#` ou `;` sont ignorées. Une ligne
  invalide est journalisée et ignorée.

Réponse pour un domaine bloqué :

- requête DNS de type `A` (type 1) : `NOERROR` avec un enregistrement `A`
  `127.0.0.66` (TTL 300 s) ;
- tout autre type de requête (`AAAA`, `TXT`, `MX`, etc.) : `REFUSED`.

Le blocage s'applique après le limiteur de débit et avant les zones locales et
le forwarding. Le journal des requêtes indique `[source:blocked-domain]`.

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `blocked-domains-file` | chemin | aucun | Fichier texte des domaines bloqués. Sans ce paramètre, la fonction est désactivée. |
| `blocked-domains-clients` | liste d'IP/CIDR séparés par des virgules | vide | Si renseigné (ou via le fichier), le blocage ne s'applique qu'à ces clients. Répétable. |
| `blocked-domains-clients-file` | liste de fichiers séparés par des virgules | aucun | Fichiers de clients ciblés (une IP/CIDR par ligne). Répétable. |
| `blocked-domains-exceptions` | liste d'IP/CIDR séparés par des virgules | vide | Clients jamais bloqués par cette fonction. Répétable. |
| `blocked-domains-exceptions-file` | liste de fichiers séparés par des virgules | aucun | Fichiers d'exceptions (une IP/CIDR par ligne). Répétable. |

Fonctionnement :

- Si aucune liste de clients (`blocked-domains-clients` /
  `blocked-domains-clients-file`) n'est renseignée, le blocage est **global**.
  Les `exceptions` permettent alors d'exempter des IP ou plages de clients.
- Si une liste de clients est renseignée, seuls ces clients sont bloqués. Les
  exceptions restent prioritaires si elles sont aussi configurées.
- Les fichiers de domaines, de clients et d'exceptions sont rechargés par
  `SIGHUP` et par `reload`. En cas d'erreur de chargement lors d'un
  rechargement, les données précédentes sont conservées.
- Un fichier de clients ou d'exceptions illisible ou contenant une entrée
  invalide est une erreur au démarrage.

### 3.9 Zones autoritaires statiques

Des mini-zones autoritaires peuvent être déclarées avec des sections
`[zone "apex"]`. Elles répondent aux requêtes pour leurs noms sans forwarding
ni récursion.

Configuration :

```ini
; Vue par défaut (aucune option clients)
[zone "example.com"]
file = /etc/temsdns/zones/example.com.default.zone
ttl = 300
allow-any = false

; Vue ciblée pour certains clients (même zone déclarée une seconde fois)
[zone "example.com"]
view = "interne"
clients = 10.0.0.0/8, 192.168.1.0/24
clients-file = /etc/temsdns/zones/example.com.clients.txt
file = /etc/temsdns/zones/example.com.interne.zone
ttl = 600
allow-any = true
```

Choix de la vue :

- Plusieurs sections `[zone "apex"]` peuvent déclarer le même domaine.
- Une déclaration sans `clients` ni `clients-file` est la vue par défaut. Il en
  faut exactement une par zone (erreur sinon).
- Les autres déclarations sont des vues ciblées ; `clients` et `clients-file`
  acceptent IP et CIDR (IPv4/IPv6).
- Pour un client donné, on retient le réseau contenant son IP ayant le préfixe
  le plus long (`/27` avant `/16`). Sans correspondance, la vue par défaut est
  utilisée.
- Un même réseau client ne peut pas apparaître deux fois dans une zone.
- Une zone statique ne peut pas avoir le même apex qu'une zone DNSBL.

Format d'un fichier de zone : un enregistrement par ligne, les champs pouvant
être séparés par des espaces ou des tabulations. Les lignes vides et celles
commençant par `#` ou `;` sont ignorées.

```text
# owner  [ttl]  TYPE  rdata
@        300    A     192.0.2.10
www             A     192.0.2.20
www      600    AAAA  2001:db8::20
@               MX    10 mail.example.com.
@               TXT   "v=spf1 mx -all"
blog            CNAME www
partenaire      CNAME cible.example.org.
_ldap._tcp      SRV   10 5 389 ldap.example.com.
inverse         PTR   www.example.com.
*               A     192.0.2.99
```

- TTL optionnel ; sinon le `ttl` de la vue est utilisé (défaut 300 s).
- `@` désigne le sommet de zone ; `www` est relatif à l'apex.
- Une cible MX/CNAME/PTR/SRV sans point final est relative à la zone ; avec
  point final, elle est absolue (externe ou autre zone locale).
- `SRV` attend `priorité poids port cible` ; la cible `.` (racine) est
  acceptée et signifie « service indisponible ».
- Wildcard simple supporté en tant que **propriétaire** : `*` pour
  `*.example.test`, ou `*.sous-zone`. Il répond pour tout nom sous la zone qui
  n'a aucun enregistrement explicite ; le nom demandé est utilisé comme
  propriétaire dans la réponse. Un enregistrement explicitement déclaré reste
  prioritaire (même si le type demandé est absent : `NODATA`, pas de repli sur
  le wildcard). Si plusieurs wildcards correspondent, le plus spécifique
  (`*.sous-zone`) l'emporte. `*` n'est accepté que comme label complet le plus
  à gauche et est interdit dans les cibles.
- Types supportés : `A`, `AAAA`, `MX`, `TXT`, `CNAME`, `PTR`, `SRV`. `SOA` et
  `NS` sont synthétisés pour l'apex (NS = apex).
- Un seul `CNAME` par nom, sans coexistence avec un autre type, et interdit au
  sommet de zone.
- Les boucles `CNAME` internes sont détectées au chargement.

Comportement des réponses :

- `A`, `AAAA`, `MX`, `TXT`, `PTR`, `SRV` : réponse autoritaire `AA=1`, `RA=1`
  avec les enregistrements de la vue sélectionnée. Tous les `SRV`/`PTR` du
  propriétaire sont renvoyés (`SRV` comporte priorité, poids, port et cible,
  y compris la cible racine `.`).
- `ANY` : `REFUSED` par défaut ; autorisé uniquement si `allow-any = true` sur
  la vue. Il renvoie alors tous les enregistrements du nom dans cette vue.
- Nom inexistant dans la zone → `NXDOMAIN` avec `SOA` en autorité.
- Nom existant sans le type demandé (ou type non supporté) → `NODATA`
  (`NOERROR`, sans réponse, avec `SOA` en autorité).
- `CNAME` :
  - requête `CNAME` → renvoie l'enregistrement `CNAME` ;
  - cible locale (dans une zone statique locale) → le `CNAME` est suivi
    localement avec la vue du même client et les enregistrements de la cible
    sont ajoutés ;
  - cible externe → seul le `CNAME` est renvoyé, sans résolution externe ni
    `SERVFAIL` si la cible externe ne fonctionne pas.
- Les réponses des zones statiques ne passent pas par le cache de forwarding
  et ne dépendent pas de `allow-forward`.
- Le journal des requêtes indique `[source:static]` ou
  `[source:static:<libellé>]` si `view` est renseigné.

---

## 4. Section `[rate-limit]`

Exemple complet :

```ini
[rate-limit]
enabled = true
rate = 10
burst = 20
max-delay-ms = 300
cooldown = 10
ipv6-prefix = 64
max-buckets = 100000

rule = 192.168.1.0/24, rate=20, burst=40, max-delay-ms=200
rule = 192.168.1.50, rate=50, burst=100, cooldown=5
rule = 10.0.0.0/8, unlimited
```

### 4.1 Syntaxe des règles `rule`

```text
CIDR [, rate=N] [, burst=N] [, max-delay-ms=N] [, cooldown=N] [, unlimited]
```

- `unlimited` seul (ou `unlimited=true`) signifie aucune limite pour les IP
  correspondantes.
- Les paramètres non précisés dans une règle prennent les valeurs internes
  `rate=10`, `burst=20`, `max-delay-ms=300`, `cooldown=10` (ces valeurs par
  défaut de règle sont indépendantes des valeurs globales `rate`, `burst`, etc.).
- Une règle s’applique **individuellement à chaque IP cliente** de la plage,
  jamais globalement à la plage entière.
- En cas de plusieurs règles correspondantes, la règle avec le préfixe le plus
  long gagne. À spécificité égale, la première règle déclarée gagne.

### 4.2 Comportement du limiteur

- Algorithme : seau de jetons par IP cliente.
- IPv4 : clé = adresse exacte. IPv6 : adresse masquée par `ipv6-prefix`.
- Dans la limite de la rafale, les requêtes passent immédiatement.
- Au-delà, la requête est retardée de façon asynchrone si le délai nécessaire
  est inférieur ou égal à `max-delay-ms`, sans bloquer les autres clients.
- Si le délai nécessaire dépasse `max-delay-ms`, la requête reçoit `REFUSED`
  et le client reste refusé pendant `cooldown` secondes.
- `no-request-limit` / `no-request-limit-file` exemptent complètement un client.
- Le limiteur s’applique avant le cache, le forwarding et les zones locales.
- Les seaux inactifs depuis plus de 5 minutes peuvent être purgés lorsque la
  table atteint `max-buckets`.
- Compatibilité `max-requests` : si aucune option explicite de rate limiting
  (`rate`, `burst`, `max-delay-ms`, `cooldown` ou `rule`) n’est fournie et que
  `max-requests > 0`, le serveur utilise un plafond immédiat de
  `max-requests` requêtes par minute avec un cooldown de 60 secondes. Dès qu’un
  réglage explicite est présent, ce sont les paramètres `rate-limit-*` /
  `[rate-limit]` qui s’appliquent.

---

## 5. Sections `[domain "..."]`

Chaque section décrit une zone DNSBL locale. Une ou plusieurs sections sont
possibles.

```ini
[domain "dnsbl.example.com"]
response = 127.0.0.2
self = 192.0.2.10
txt = "IP @dotted is listed in our blocklist"
txt = "Contact: abuse@example.com"
mx = mail.example.com,10
mx = backup-mail.example.com,20
source = /etc/temsdns/lists/blocklist.txt
source = https://lists.example.com/blocklist.txt
source = dnsbl://zen.spamhaus.org
source-file = /etc/temsdns/sources/dnsbl1.list
```

| Paramètre | Type | Défaut | Description |
|---|---|---|---|
| `response` | IPv4 | `127.0.0.2` | Adresse A renvoyée lorsqu’une IP est bloquée dans cette zone. |
| `self` | IPv4 | `127.0.0.2` | Adresse A renvoyée pour les requêtes sur le domaine de la zone lui-même. Sert aussi d’adresse additionnelle pour NS. |
| `txt` | texte | aucun | Enregistrement TXT du domaine de la zone. Répétable. Pour les requêtes TXT de listing, seul le premier enregistrement TXT est utilisé. Substitutions : `@` ou `@dotted` → IP pointée, `@reversed` → IP inversée. |
| `mx` | `serveur,priorité` | aucun | Enregistrement MX du domaine de la zone. Répétable. La priorité est un entier 16 bits. |
| `source` | source | aucun | Source de blocklist : fichier local, URL `http://` / `https://` ou `dnsbl://domaine`. Répétable. |
| `source-file` | chemin | aucun | Fichier texte contenant une source par ligne. Répétable. |

Si `source-file` est utilisé, chaque ligne non vide et ne commençant pas par
`#` doit être :

- une URL `http://...` ou `https://...` ;
- une source `dnsbl://domaine` ;
- ou un chemin de fichier local existant.

Les autres lignes sont ignorées avec un avertissement.

---

## 6. Comportement DNS des zones locales

### 6.1 Requêtes sur le domaine de la zone

Pour le nom exact de la zone (insensible à la casse) :

| Type demandé | Réponse |
|---|---|
| `A` | `self` (TTL 300 s) |
| `NS` | NS vers le domaine de la zone (TTL 86400 s) + additional A = `self` |
| `SOA` | SOA avec `mname=zone`, `rname=hostmaster.zone`, serial 1, refresh 7200, retry 3600, expire 86400, minimum 300 |
| `MX` | tous les MX configurés (TTL 3600 s) |
| `TXT` | tous les TXT configurés (TTL 3600 s) |
| autre | `NOERROR` sans réponse (`NODATA`) avec SOA en section autorité |

### 6.2 Requêtes de listing sous la zone

Pour un nom situé sous la zone, les quatre derniers labels avant la zone sont
interprétés comme une IP inversée : `1.2.0.192.dnsbl.example.com` correspond à
`192.0.2.1`.

- `A` :
  - IP bloquée → `NOERROR` avec `response` (TTL 300 s) ;
  - IP non bloquée, whitelistée ou invalide → `NXDOMAIN` avec SOA en autorité.
- `TXT` :
  - IP bloquée et TXT configuré → premier TXT avec substitution (TTL 3600 s) ;
  - IP non bloquée, whitelistée, ou bloquée sans TXT configuré → `NXDOMAIN`.
- Autre type : `NOTIMP`.
- Requête de test : le motif d’octets `2.0.0.127`, par exemple
  `2.0.0.127.dnsbl.example.com`, est toujours considéré comme positif et renvoie
  `response`.

Une IP présente dans la whitelist globale n’est jamais bloquée. Les sources
locales (fichiers, HTTP/HTTPS) sont testées avant les sources `dnsbl://`.

### 6.3 Sources de blocklist

**Fichier local / URL HTTP(S)** : une IP ou un CIDR IPv4 par ligne. Les lignes
vides et commençant par `#` sont ignorées. Les lignes invalides sont
journalisées et ignorées. Les téléchargements HTTP(S) ont un délai de 30 s.

**Source `dnsbl://domaine`** : le serveur interroge en temps réel
`x.x.x.x.domaine` (octets de l’IP inversés) sur les serveurs NS du domaine
distant, avec repli sur `8.8.8.8`, `1.1.1.1`, `9.9.9.9` si la découverte NS
échoue :

- réponse A → IP bloquée ;
- `NXDOMAIN` → IP non bloquée ;
- erreur/timeout → IP non bloquée.

Les résultats DNSBL distants sont mis en cache 5 minutes par zone et les
informations NS 1 heure. Une IP bloquée via `dnsbl://` est enregistrée dans
`dbl-save` si configuré.

### 6.4 Correspondance des zones

La recherche de zone utilise la frontière de label et le suffixe le plus long.
Ainsi `evil-example.com` ne correspond pas à la zone `example.com`, tandis que
`x.sub.example.test` correspond à `sub.example.test` si cette zone existe, sinon
à `example.test`.

---

## 7. Fichiers texte de contrôle d’accès

### 7.1 Fichier `allow-forward-file`

Une IP ou un CIDR par ligne :

```text
# Clients autorisés pour les domaines externes
127.0.0.1
192.168.1.0/24
2001:db8::/32
```

- IPv4, IPv6 et CIDR acceptés.
- Lignes vides et commentaires `#` ignorés.
- Une ligne invalide ou un fichier illisible provoque une erreur au démarrage.
- Lors d’un rechargement, la nouvelle liste est construite avant remplacement ;
  en cas d’erreur, l’ancienne liste est conservée.
- Rechargé par `SIGHUP` et par `reload`.

### 7.2 Fichier `deny-file`

Une IP ou un CIDR par ligne. Lignes invalides ignorées avec avertissement. Un
client correspondant reçoit aucune réponse et sa requête est journalisée avec
`ACTION:DENIED` si `query-log` est actif.

### 7.3 Fichier `no-request-limit-file`

Une IP ou un CIDR par ligne. Les clients correspondants ne sont pas soumis au
limiteur de débit. Lignes invalides ignorées avec avertissement.

### 7.4 Fichiers/sources de whitelist globale

`whitelist` / `whitelist-source` accepte des chemins locaux ou des URL
`http://` / `https://` (téléchargement avec timeout de 30 s). Chaque source
contient une IP ou un CIDR **IPv4 uniquement** par ligne. Toute ligne invalide
ou IPv6 provoque une erreur de chargement : au démarrage cela empêche le
lancement, et lors d’un rechargement la whitelist précédente est conservée. La
whitelist globale empêche une IP d’être déclarée bloquée par les zones DNSBL.

### 7.5 Fichier `source-file` d’une zone

Une source par ligne : chemin local, URL HTTP/HTTPS ou `dnsbl://domaine`.
Lignes vides et `#` ignorés.

---

## 8. Fichiers journaux

### 8.1 Journal principal (`log`)

Format :

```text
[AAAA-MM-JJ HH:MM:SS][NIVEAU] message
```

Niveaux : `INFO`, `WARN`, `ERROR`, et `DEBUG` si `verbose = true`. Également
écrit sur la sortie standard.

Lorsque `stats-interval` est actif, une ligne `Stats:` est émise
périodiquement, et une dernière ligne est émise lors d’un arrêt propre :

```text
Stats: queries=... local=... forwarded=... recursive=... cache_hits=...
cache_misses=... cache_entries=... cache_evictions=... refused=...
rate_limited=... forward_denied=... denied=... delayed=... servfail=...
form_err=... malformed=... rate_buckets=... domain_blocked=...
```

Signification des compteurs :

| Compteur | Signification |
|---|---|
| `queries` | requêtes DNS de type `QUERY` reçues |
| `local` | requêtes traitées par une zone locale |
| `forwarded` | requêtes envoyées aux forwarders |
| `recursive` | résolutions récursives directes depuis la racine |
| `cache_hits` | réponses servies depuis le cache |
| `cache_misses` | recherches de cache sans résultat |
| `cache_entries` | entrées actuellement en cache |
| `cache_evictions` | entrées évincées par la borne de taille |
| `refused` | réponses `REFUSED` |
| `rate_limited` | requêtes refusées par le limiteur |
| `forward_denied` | requêtes externes refusées par `allow-forward` |
| `denied` | clients rejetés par `deny-file` |
| `delayed` | requêtes retardées par le limiteur |
| `servfail` | réponses `SERVFAIL` |
| `form_err` | requêtes `FORMERR` |
| `malformed` | paquets UDP/TCP illisibles |
| `rate_buckets` | nombre de seaux de clients suivis |
| `domain_blocked` | requêtes bloquées par `blocked-domains-file` |

### 8.2 Journal des requêtes (`query-log`)

Une ligne par requête :

```text
[AAAA-MM-JJ HH:MM:SS] IP_CLIENT domaine TYPE STATUT [source:SOURCE]
```

Exemples :

```text
[2026-01-15 10:30:45] 192.0.2.10 dnsbl.example.com A NXDOMAIN
[2026-01-15 10:30:46] 192.0.2.10 1.2.0.192.dnsbl.example.com A A_RESPONSE 127.0.0.2 [source:local]
[2026-01-15 10:30:47] 192.0.2.10 www.example.org A A_RESPONSE 203.0.113.7 [source:forward]
[2026-01-15 10:30:48] 192.0.2.10 www.example.org A A_RESPONSE 203.0.113.7 [source:cache]
```

Statuts possibles : `A_RESPONSE IP`, `NS_RESPONSE`, `SOA_RESPONSE`,
`MX_RESPONSE IP`, `TXT_RESPONSE "texte"`, `NXDOMAIN`, `NOTIMP`, `REFUSED`,
`ERROR_n`, `RESPONSE`, ou `ACTION:<raison>` (`DENIED`, `EXEMPT`, `RATE_LIMITED`,
`DELAYED`, `FORWARD_DENIED`, `RD0_REFUSED`, `ANY_DISABLED`, `BAD_CLASS`). La source est
indiquée pour `local`, `test`, `dnsbl:domaine`, `forward`, `recursive`,
`cache` ou `no-forwarder`.

L’écriture est asynchrone. Si la file de 4096 lignes est saturée, les nouvelles
lignes sont abandonnées et comptabilisées en interne.

### 8.3 Fichier `dbl-save`

Une IP IPv4 par ligne, sans doublon pour la session, lorsque l’IP est trouvée
bloquée par une source `dnsbl://` distante.

### 8.4 Nettoyage et rotation des journaux

La rotation s’applique à l’ensemble des fichiers de sortie possibles de
l’application, lorsqu’ils sont configurés :

- `log` (journal principal du serveur) ;
- `query-log` (journal des requêtes DNS) ;
- `dbl-save` (fichier des IP bloquées par une source DNSBL distante).

Configuration dans `[global]` :

```ini
log-rotate-lines = 100000
log-rotate-days = 7
log-rotate-keep = 12
# Facultatif : par défaut, même dossier que chaque journal
log-rotate-archive-dir = /var/log/temsdns/archives
```

- La rotation est active dès que `log-rotate-lines > 0` ou
  `log-rotate-days > 0`.
- Si les deux seuils sont définis, la rotation est déclenchée dès que **l’un
  des deux** est atteint (nombre de lignes OU ancienneté).
- Le nombre de lignes est vérifié après chaque écriture ; l’ancienneté est
  contrôlée par une tâche de fond toutes les 60 secondes.
- Un fichier vide n’est pas archivé : son compteur d’ancienneté redémarre à la
  première écriture.
- Lors d’une rotation, le fichier courant est fermé, renommé puis compressé
  en arrière-plan au format bzip2 au niveau maximal (`-9`). Un nouveau fichier
  vide est immédiatement ouvert au chemin d’origine : le serveur DNS continue
  d’écrire sans redémarrage.
- Les archives utilisent le format
  `<nom-du-fichier>.<AAAA MM JJ-HHMMSS>-<sequence>.bz2`, par exemple
  `queries.log.20261217-160000-000000.bz2`. Par défaut, elles sont placées dans
  le même répertoire que le fichier actif ; `log-rotate-archive-dir` permet de
  les regrouper dans un dossier dédié.
- `log-rotate-keep` fixe le nombre d’archives `.bz2` conservées par fichier
  journal dans le dossier d’archivage ; les plus anciennes sont supprimées.
  `0` ou `unlimited` conserve toutes les archives.
- Une ligne `Log rotated: ...` est journalisée dans le journal principal après
  compression réussie.

Les fichiers d’entrée (`allow-forward-file`, `deny-file`,
`no-request-limit-file`, whitelist, sources et `source-file`) ne sont pas
concernés : ils ne sont jamais renommés ni compressés.

---

## 9. Fichier d’environnement de service (`/etc/default/temsdns`)

Le script SysV (`scripts/sysvinit/temsdns`) utilise un fichier
d’environnement `/etc/default/temsdns` contenant des variables shell.
L’unité systemd (`scripts/systemd/temsdns.service`) utilise quant à elle
directement le fichier de configuration INI `/etc/temsdns/temsdns.conf`
(`--config /etc/temsdns/temsdns.conf --daemon`).

### Prérequis systemd

L'unité s'exécute en root, comme en ligne de commande : aucun utilisateur ni
dossier supplémentaire n'est requis.

| Variable | Équivalent CLI / configuration |
|---|---|
| `DOMAINS` | `-D ...` |
| `RESPONSE_IP` | `-r ...` |
| `SELF_IP` | `-s ...` |
| `SOURCES` | `-f ...` |
| `TXT` | `--txt ...` |
| `QUERY_LOG` | `--query-log ...` |
| `DBL_SAVE` | `--dbl-save ...` |
| `RATE_LIMIT` | `--max-requests ...` |
| `NO_LIMIT` | `--no-request-limit ...` |
| `INTERFACE` | `-i ...` |
| `VERBOSE` | `-v` |
| `DAEMON_OPTS` | assemblage de toutes les options passées au binaire `temsdns` |

Un exemple est fourni dans `scripts/systemd/temsdns.conf`.

---

## 9.1 Service Windows (Windows 10/11 et Windows Server)

Le binaire `temsdns.exe` intègre nativement le support du Service Control
Manager (SCM) de Windows, sans outil externe (NSSM/WinSW). Le service est
déclaré sous le nom `temsdns` (« temsdns DNS Server »), démarre
automatiquement, dépend du service `Tcpip` et redémarre en cas d’échec après
5 s, 30 s puis 60 s.

### Emplacements par défaut sous Windows

| Élément | Emplacement |
|---|---|
| Binaire | `C:\Program Files\temsdns\temsdns.exe` |
| Configuration | `%ProgramData%\temsdns\temsdns.conf` |
| Journaux | `%ProgramData%\temsdns\logs\temsdns.log` |
| Données / état / clés / zones | `%ProgramData%\temsdns\data\` |

Si `--config` n’est pas fourni sous Windows et que
`%ProgramData%\temsdns\temsdns.conf` existe, il est chargé automatiquement.
Les options de zone en ligne de commande (`-D`, `-r`, `-s`, `--txt`, `--mx`,
`-f`, `-F`) sont alors refusées pour éviter toute ambiguïté.

En mode service, le mode démon (`daemon = true`) est ignoré et la
journalisation dans l’Event Log Windows (journal Application, source
`temsdns`) est activée en plus du fichier `log`. Sans `log` configuré, le
service utilise `%ProgramData%\temsdns\logs\temsdns.log`. La clé
`event-log = true|false` (section `[global]`) ou les options `--event-log` /
`--no-event-log` permettent de contrôler cet envoi.

### Gestion du service

Les commandes doivent être exécutées dans un terminal administrateur :

```powershell
temsdns service install --config C:\ProgramData\temsdns\temsdns.conf
temsdns service install --account LocalService
temsdns service install --account "NT AUTHORITY\NetworkService"
temsdns service install --account "DOMAIN\svc-temsdns" --password "Secret"
temsdns service install --start-type demand --start
temsdns service start
temsdns service stop
temsdns service restart
temsdns service status
temsdns service reload
temsdns service uninstall
```

- Compte par défaut : `LocalSystem` (`--account` accepte `LocalSystem`,
  `LocalService`, `NetworkService` ou un compte personnalisé avec
  `--password`). `--start-type` accepte `auto` (défaut), `demand` ou
  `disabled`.
- `service install` crée les dossiers `%ProgramData%\temsdns`,
  `...\logs` et `...\data`, vérifie la présence du fichier de configuration,
  enregistre la source d’événements `temsdns` et configure les actions de
  récupération SCM.
- `service uninstall` arrête puis supprime le service et retire la source
  d’événements ; les fichiers de `%ProgramData%\temsdns` sont conservés.
- `service status` affiche l’état, le PID, le type de démarrage, le chemin de
  l’exécutable, le compte et les dépendances.
- `service reload` (équivalent de `SIGHUP`) envoie le code de contrôle
  personnalisé SCM `128` ; il est également possible d’utiliser
  `sc control temsdns 128`. Le service doit être à l’état `Running`.

### Scripts PowerShell

Les scripts `scripts/windows/install-service.ps1` et
`scripts/windows/uninstall-service.ps1` préparent les dossiers, copient
`temsdns.exe` dans `C:\Program Files\temsdns`, créent une configuration
initiale à partir de `scripts/windows/temsdns.conf.example` si nécessaire,
puis appellent `temsdns service install` / `uninstall` :

```powershell
.\scripts\windows\install-service.ps1 -BinaryPath .\temsdns.exe -Start
.\scripts\windows\uninstall-service.ps1 -RemoveData
```

---

## 10. Options en ligne de commande

Options globales du serveur `temsdns` :

| Option | Description |
|---|---|
| `--config FILE` | Utilise un fichier de configuration INI. Incompatible avec les options de zone (`-D`, `-r`, `-s`, `--txt`, `--mx`, `-f`, `-F`). |
| `-i`, `--interface INTERFACE` | Interface d’écoute, ex. `0.0.0.0:53`. |
| `-v`, `--verbose` | Mode verbeux (`DEBUG`). |
| `-d`, `--daemon` | Mode démon. |
| `--no-daemon` | Force le non-daemon (prioritaire sur `--daemon` et la config). |
| `--event-log` / `--no-event-log` | Active/désactive la copie des journaux vers l’Event Log Windows (actif par défaut en mode service Windows). |
| `-l`, `--log FILE` | Journal principal. |
| `service install\|uninstall\|start\|stop\|restart\|status\|reload` | Gestion du service Windows (voir section 9.1). |
| `--log-rotate-archive-dir DIR` | Dossier de destination des archives `.bz2` (défaut : dossier de chaque journal). |
| `-R`, `--reload MINUTES` | Intervalle de rechargement automatique, `0` = désactivé. |
| `--stats-interval SECONDS` | Intervalle des statistiques, `0` = désactivé. |
| `--query-log FILE` | Journal des requêtes. |
| `--dbl-save FILE` | Fichier de sauvegarde des IP bloquées par DNSBL distant. |
| `--max-requests COUNT` | Plafond de requêtes par minute et par IP (`0` = illimité). |
| `--no-request-limit IP,RANGE,...` | Liste d’IP/CIDR exemptés du limiteur. |
| `--no-request-limit-file FILE` | Fichier d’IP/CIDR exemptés. |
| `--deny-file FILE` | Fichier d’IP/CIDR interdits. |
| `--whitelist SOURCE` | Source de whitelist globale (fichier ou URL), répétable. |
| `--allow-forward IP,CIDR,...` | Clients autorisés pour les domaines externes, répétable. |
| `--allow-forward-file FILE` | Fichier de clients autorisés pour le forwarding, répétable. |
| `--allow-any` | Autorise les requêtes `ANY` pour les domaines externes (refusées par défaut). |
| `--forwarder IP:PORT` | Serveur DNS amont, répétable. |

Options de zone (uniquement sans `--config`) :

| Option | Description |
|---|---|
| `-D`, `--domain DOMAIN` | Nom de la zone DNSBL, répétable. |
| `-r`, `--response IP` | IP réponse pour les IP bloquées, répétable. |
| `-s`, `--self-ip IP` | IP réponse pour le domaine de la zone, répétable. |
| `--txt TEXT` | Enregistrement TXT pour la zone, répétable. |
| `--mx SERVER,PRIORITY` | Enregistrement MX pour la zone, répétable. |
| `-f`, `--file SOURCE` | Source de blocklist, répétable. |
| `-F`, `--file-list FILE` | Fichier de sources, répétable. |

Règles du mode ligne de commande :

- Les nombres de `-D`, `-r` et `-s` doivent être identiques.
- Si aucun domaine n’est fourni : valeur par défaut `dnsbl.tems.be`, réponse et
  self `127.0.0.2`.
- Les sources fournies avec `-f` / `-F` sont réparties entre les zones, la
  dernière zone recevant les sources restantes.
- Les options globales passées en CLI remplacent les valeurs correspondantes du
  fichier de configuration. Les options de zone sont interdites avec
  `--config`.
- Un boolean de configuration peut être inversé en CLI via `--no-daemon` ; pour
  le reste, une option CLI absente laisse la valeur du fichier s’appliquer.

### Outil `temsdns-query`

| Option | Description |
|---|---|
| `-d`, `--domain DOMAIN` | Zone DNSBL à interroger (obligatoire), ex. `dnsbl.tems.be`. |
| `-s`, `--server SERVER` | Serveur DNS à interroger, défaut `127.0.0.1:53`. |
| `-t`, `--timeout SECONDS` | Timeout de la requête, défaut `5`. |
| `-v`, `--verbose` | Logs verbeux. |
| `-q`, `--quiet` | Sortie minimale : `CLEAN`, `BLOCKED:x.x.x.x` ou `ERROR:...`. Incompatible avec `-v`. |
| adresse IP positionnelle | IP IPv4 à tester (obligatoire). |

L’outil construit la requête inversée `x.x.x.x.domaine` et interroge en UDP. En
mode normal il interprète aussi les codes `127.0.0.2` à `127.0.0.9` comme
raisons usuelles de blocage.

---

## 11. Priorité et comportement de réponse

1. `deny-file` : aucune réponse.
2. Requête non conforme : `FORMERR`/`NOTIMP`, ou paquet ignoré si illisible.
3. Classe différente de `IN` : `REFUSED`.
4. Limiteur de débit : `Allow`, `Delay` (réponse asynchrone retardée) ou
   `REFUSED`.
5. Blocage de domaines : si le domaine est bloqué pour ce client, `A` renvoie
   `127.0.0.66` et les autres types `REFUSED`.
6. Zone locale (DNSBL ou statique, la plus spécifique l'emporte) : réponse
   autoritaire (`AA=1`, `RA=1`). Pour une zone statique, la vue est choisie
   selon l'IP cliente et `ANY` peut être refusé selon `allow-any` de la vue.
7. Domaine externe non autorisé : `REFUSED`.
8. Domaine externe autorisé, `ANY` et `allow-any = false` (défaut) : `REFUSED`
   (`ANY_DISABLED`).
9. Domaine externe autorisé, cache présent : réponse cache (`RA=1`).
9. `RD=0` sans cache : `REFUSED`.
10. Forwarding sans cache : réponse upstream, mise en cache si cacheable. En cas
    d’échec de tous les amonts et si `recursive-fallback = true`, bascule vers la
    résolution récursive depuis la racine.
11. Sans forwarder et avec `recursion = true` : résolution récursive directe
    depuis les serveurs racine, mise en cache si cacheable.
12. Sans forwarder utilisable et récursion désactivée, ou échec de tous les
    amonts : `SERVFAIL`.

Le serveur répond en UDP et TCP sur la même adresse et le même port. Les
réponses UDP trop grandes sont tronquées avec `TC=1` selon la taille EDNS
négociée (plafonnée à 1232 octets par le serveur) ; les clients peuvent alors
retenter en TCP. Les requêtes EDNS sont traitées avec `DO` transmis aux
forwarders ou aux serveurs faisant autorité en récursion et répercuté dans la
réponse. Les options EDNS inconnues ne sont pas propagées.

---

## 12. Récapitulatif des fichiers

| Fichier / source | Rôle | Format |
|---|---|---|
| `temsdns.conf` (exemple `temsdns.conf.example`) | Configuration principale du serveur | INI : `[global]`, `[rate-limit]`, `[domain "..."]`, `[zone "..."]`, `[replication]`, `[replication-slave "..."]` |
| `state-file` (maître) | Version, digest et horodatage du dernier snapshot publié | `version=`, `digest=`, `generated_at=` |
| `storage-dir` (esclave) | Dernier snapshot répliqué valide et métadonnées | `static-snapshot.tmr` (format binaire `TMST`) |
| `key-file` (maître/esclave) | Clé partagée de réplication | Octets bruts, espaces/retours de ligne de début/fin ignorés |
| Fichiers de zones statiques (`file` dans `[zone "..."]`) | Enregistrements autoritaires par vue | `owner [ttl] TYPE rdata`, un par ligne, espaces/tabulations |
| `clients-file` d'une vue statique | Clients ciblés par la vue | IP/CIDR, une par ligne |
| `/etc/default/temsdns` (exemple `scripts/systemd/temsdns.conf`) | Variables d’environnement du script SysV | `CLE=VALEUR` shell |
| `/etc/temsdns/temsdns.conf` | Configuration du serveur lancé par l’unité systemd | INI : `[global]`, `[rate-limit]`, `[domain "..."]`, `[zone "..."]`, `[replication]`, `[replication-slave "..."]` |
| `allow-forward-file` | Clients autorisés à interroger les domaines externes | IP/CIDR IPv4 ou IPv6, une par ligne |
| `blocked-domains-file` | Domaines bloqués (`A` → 127.0.0.66, autres → `REFUSED`) | `domain.tld`, `www.domain.tld` ou `*.domain.tld`, un par ligne |
| `blocked-domains-clients-file` | Clients ciblés par le blocage de domaines | IP/CIDR, une par ligne |
| `blocked-domains-exceptions-file` | Clients exemptés du blocage de domaines | IP/CIDR, une par ligne |
| `deny-file` | Clients totalement interdits | IP/CIDR, une par ligne |
| `no-request-limit-file` | Clients exemptés du limiteur | IP/CIDR, une par ligne |
| Sources `whitelist` | IP jamais bloquées par les DNSBL | Fichier local ou URL ; IP/CIDR IPv4, une par ligne |
| `source` (zone) | Listes d’IP bloquées | Fichier local ou URL ; IP/CIDR IPv4, une par ligne |
| `source` `dnsbl://domaine` | DNSBL interrogée en temps réel | Domaine distant |
| `source-file` (zone, exemple `scripts/examples/sources.txt.example`) | Liste de sources d’une zone | Une source par ligne |
| `query-log` | Journal des requêtes DNS | Lignes texte horodatées |
| `dbl-save` | IP bloquées par DNSBL distant | Une IPv4 par ligne |
| `log` | Journal principal du serveur | Lignes texte horodatées |
| `*.bz2` (rotation) | Archives compressées des journaux `log`, `query-log` et `dbl-save` | bzip2 niveau 9 |

## 13. Signaux et rechargement

| Signal | Effet |
|---|---|
| `SIGHUP` | Recharge immédiatement les sources des zones DNSBL, les fichiers des zones statiques, la whitelist globale, les fichiers `allow-forward-file` et les fichiers de blocage de domaines. Les erreurs sont journalisées ; le service continue avec les données précédentes en cas d’échec. |
| `SIGTERM` / `SIGINT` | Arrêt propre : journalise le résumé des statistiques, ferme les écouteurs UDP/TCP et quitte avec le code 0. |
| Contrôle SCM `128` (Windows) | Rechargement immédiat aux mêmes conditions que `SIGHUP` (`temsdns service reload` ou `sc control temsdns 128`). |
| `reload` (configuration) | Rechargement périodique en arrière-plan aux mêmes conditions que `SIGHUP`. |

Sur un maître avec réplication activée, un rechargement réussi des zones
statiques (par `reload` ou `SIGHUP`) déclenche la détection de changement et
la publication/propagation selon `propagate-delay-minutes`.

Le rechargement des zones remplace les données d’une zone de façon atomique
après chargement. Pour une zone statique, toutes ses vues sont rechargées
ensemble ; en cas d’erreur, l’ancienne version complète de la zone est
conservée. Si une source d’une zone DNSBL échoue (fichier absent, HTTP en
erreur), l’erreur est journalisée et les données issues des autres sources
valides sont appliquées. Le cache de forwarding n’est pas vidé par `SIGHUP`.

---

## 14. Limites connues de la version 2.0.0

- Les zones DNSBL locales et leurs réponses de listing utilisent uniquement
  IPv4 (`response`, `self`, sources IPv4, requêtes de listing A). Les zones
  statiques supportent `A`, `AAAA`, `MX`, `TXT`, `CNAME`, `PTR` et `SRV`.
- Les zones statiques ne supportent pas les transferts de zone
  (`AXFR`/`IXFR`), les délégations ni les noms non terminaux vides. Les
  wildcards sont volontairement limités à un catch-all simple `*` / `*.sous-zone`
  (propriétaire uniquement). Les `CNAME` vers des cibles externes ne sont pas
  poursuivis par le serveur.
- Le forwarding et la résolution récursive transmettent les types de requêtes
  pris en charge par Hickory DNS. Le serveur ne valide pas DNSSEC : il transmet
  `DO`/`CD` et le bit `AD` de l’amont en forwarding, mais ne positionne pas
  `AD` en résolution récursive.
- La résolution récursive part des hints IPv4 intégrés (surchargeables via
  `root-servers`) et met en cache les délégations/NS de façon réglable
  (`recursor-cache-ttl`, `recursor-cache-max-entries`), en plus de la réponse
  finale dans le cache local. Ce cache interne du résolveur est en mémoire et
  n’est pas persistant au redémarrage.
- Le cache est un cache de réponses par clé `(nom, type, classe, DO, CD)` ; il
  ne constitue pas un cache RRset par nom pour des requêtes différentes.
- `query-log` abandonne des lignes si la file interne est saturée.
- `allow-forward-file` autorise le forwarding mais ne restreint pas l’accès aux
  zones DNSBL locales ; seuls `deny-file` et le limiteur de débit s’appliquent à
  ces dernières.
- La réplication propriétaire (voir §15) ne concerne que les zones statiques,
  fonctionne uniquement sur TCP/53, sans compression ni transfert incrémental,
  avec une seule session active à la fois côté esclave et une seule clé par
  pair. Les zones DNSBL, journaux et réglages ne sont jamais répliqués.

---

## 15. Réplication des zones statiques

`temsdns` embarque un protocole de réplication propriétaire (spécification
détaillée dans `SPEC_REPLICATION.md`) permettant à un serveur **maître** de
pousser l’ensemble de ses **zones statiques** vers un ou plusieurs serveurs
**esclaves**, sur **TCP/53** (le même port et le même listener que le DNS
normal, UDP et TCP). Le protocole repose sur une extension DNS privée :
QNAME `_temsdns-repl.invalid.`, QTYPE `65280`, option EDNS `65080` contenant
une trame binaire `TMR1`.

### 15.1 Périmètre

- **Répliqué** : zones statiques uniquement (domaine, vues, réseaux clients
  résolus, TTL, `allow-any`, libellés de vue, enregistrements `A`, `AAAA`,
  `MX`, `TXT`, `CNAME`, `PTR`, `SRV`).
- **Non répliqué** : zones DNSBL et leurs sources, whitelist, logs, rotation,
  `query-log`, `dbl-save`, rate limiting, forwarding, cache, blocage de
  domaines, interface d’écoute, clés et toute autre option locale.
- Le maître est l’unique autorité. L’esclave suit toujours le maître : une
  suppression de zone sur le maître la supprime chez l’esclave, et un maître
  relancé avec une configuration plus ancienne fait revenir l’esclave à cet
  ancien état.
- Snapshot global complet, encodé de façon canonique (`TMZS`) et identifié par
  un SHA-256 (`digest`). Le maître ne transfère que si le digest diffère de
  celui de l’esclave. Un numéro de version séquentiel et un horodatage
  l’accompagnent à titre informatif.

### 15.2 Configuration côté maître

Section `[replication]` :

| Clé | Défaut | Rôle |
|---|---|---|
| `enabled` | `false` | Active la réplication. |
| `role` | — | `master` ou `slave` (obligatoire si `enabled = true`). |
| `verify-minutes` | `5` | Intervalle de vérification périodique en minutes ; `0` désactive le cycle périodique. |
| `propagate-delay-minutes` | `1` | Délai de regroupement avant publication/propagation d’un changement ; `0` = immédiat. |
| `state-file` | `/var/lib/temsdns/replication-master.state` | Fichier d’état persistant (version, digest, horodatage). |
| `master-id` | `temsdns-master` | Identifiant textuel du maître (1 à 64 octets), utilisé dans les preuves. |

Sections `[replication-slave "nom"]` (répétables, une par esclave) :

| Clé | Défaut | Rôle |
|---|---|---|
| `address` | — | Adresse IP littérale de l’esclave (IPv4 ou IPv6), obligatoire. |
| `port` | `53` | Port TCP de l’esclave. |
| `security` | — | `ip`, `key` ou `both` (doit correspondre à l’esclave). |
| `encrypt` | `true` si `key`/`both`, sinon `false` | Chiffrement AES-256-GCM ; doit correspondre à l’esclave. |
| `key-id` | vide | Identifiant de clé à faire correspondre à l’esclave. |
| `key` / `key-file` | — | Clé partagée (exclusivement l’un des deux) ; requise pour `key`/`both`, interdite pour `ip`. |

Les options propres au rôle esclave sont refusées en rôle maître :
`slave-id`, `security`, `encrypt`, `key-id`, `key`, `key-file`,
`allowed-masters`, `storage-dir`, `max-snapshot-bytes`. Les options maître
(`verify-minutes`, `propagate-delay-minutes`, `state-file`, `master-id`) sont
refusées en rôle esclave.

### 15.3 Configuration côté esclave

Section `[replication]` :

| Clé | Défaut | Rôle |
|---|---|---|
| `enabled` | `false` | Active la réplication. |
| `role` | — | `slave`. |
| `slave-id` | `temsdns-slave` | Identifiant de l’esclave (1 à 64 octets). |
| `security` | — | `ip`, `key` ou `both` (obligatoire). |
| `encrypt` | `true` si `key`/`both`, sinon `false` | Chiffrement AES-256-GCM ; interdit avec `ip`. |
| `key-id` | vide | Identifiant de clé attendu du maître. |
| `key` / `key-file` | — | Clé partagée ; obligatoire pour `key`/`both`, interdite pour `ip`. |
| `allowed-masters` | vide | Liste d’IP/CIDR (séparés par virgules, clé répétable) autorisés ; requise pour `ip`/`both`, interdite pour `key`. |
| `storage-dir` | `/var/lib/temsdns/replication-slave` | Répertoire de persistance du snapshot (`static-snapshot.tmr`). |
| `max-snapshot-bytes` | `16777216` (16 Mio) | Taille maximale acceptée du payload ; borne de configuration 64 Mio. |

En rôle esclave avec réplication activée :

- toute déclaration locale `[zone "..."]` est une **erreur de configuration** :
  les zones statiques servies sont exclusivement celles du maître ;
- aucun `[replication-slave "..."]` n’est autorisé ;
- les sections `[domain "..."]` (DNSBL) et les autres réglages restent locaux ;
- le dernier snapshot valide est chargé au démarrage avant toute connexion
  réseau et continue d’être servi même si le maître est injoignable ;
- un snapshot absent/corrompu est ignoré (avertissement) et l’esclave démarre
  sans zone statique répliquée.

### 15.4 Modes de sécurité

| `security` | Authentification | Chiffrement |
|---|---|---|
| `ip` | IP source du maître dans `allowed-masters` (côté esclave) | Interdit (`encrypt = false`). |
| `key` | HMAC-SHA256 mutuel par challenge/réponse (nonces 32 octets) | `encrypt = true` par défaut : AES-256-GCM ; `false` : trame en clair authentifiée HMAC. |
| `both` | HMAC mutuel **et** IP source dans `allowed-masters` | Idem `key`. |

- Les deux extrémités doivent avoir le même `security`, le même `encrypt` et le
  même `key-id` (si renseigné).
- `key-file` lit les octets bruts et ignore les espaces/retours de ligne de
  début/fin (CR, LF, espace, tabulation). `key` inline est débarrassé des
  guillemets et des espaces de début/fin.
- Utilisez de préférence une clé aléatoire d’au moins 32 octets, une clé par
  paire, et un fichier de clé en permissions `0600`. Un avertissement est
  journalisé si la clé fait moins de 16 octets. L’outil `temsdns-keygen`
  (§15.7) automatise la génération et la vérification des fichiers de clé.
- Le mode `ip` seul ou le mode clair sont autorisés mais déconseillés sur
  Internet : ils n’apportent ni confidentialité ni preuve cryptographique
  d’identité.

### 15.5 Fonctionnement et fichiers

- Le maître calcule le snapshot canonique et son digest, le compare à son état
  persistant, et publie une nouvelle version uniquement si le digest change.
  Au démarrage, si le fichier d’état est absent/invalide, le maître repart
  d’une version 1 ; si le digest diffère de l’état chargé, il incrémente la
  version.
- Après un rechargement réussi des zones statiques (`reload` ou `SIGHUP`), le
  maître détecte le changement et attend `propagate-delay-minutes` (les
  changements successifs dans la fenêtre sont regroupés). Si le contenu revient
  au digest publié avant publication, aucune version ni propagation n’a lieu.
- À chaque changement publié, au démarrage, et toutes les `verify-minutes`
  minutes, le maître ouvre une session TCP vers chaque esclave (séquentiellement
  en v1), fait le handshake, compare les digests, et n’envoie le snapshot
  complet en chunks (30 000 octets demandés, négociables à la baisse) que si
  nécessaire. Les échecs sont journalisés et retentés au cycle suivant.
- L’esclave accepte une seule session de réplication à la fois (`BUSY` pour une
  session concurrente). Il écrit le snapshot en staging, vérifie taille,
  SHA-256 et validité canonique, persiste atomiquement le fichier
  `static-snapshot.tmr` (temporaire + `fsync` + `rename`), puis remplace
  atomiquement les zones servies. En cas d’échec, l’ancien snapshot reste
  servi et stocké.
- Si l’esclave reçoit le même digest avec une version/horodatage maître
  différents, il adopte ces métadonnées sans retransférer le snapshot.
- Les réponses DNS normales (UDP et TCP) continuent d’être servies pendant les
  transferts. Les requêtes de réplication UDP sont ignorées silencieusement ;
  en TCP elles sont routées avant ACL, rate-limit, cache et forwarding et ne
  sont pas comptées dans les statistiques de requêtes DNS normales.
- Limites v1 : pas de compression, pas de transfert incrémental/par zone, pas
  de reprise de transfert interrompu, une clé active par pair (rotation
  manuelle), une seule session esclave à la fois.

### 15.6 Exemple minimal

**Maître :**

```ini
[zone "static.example.org"]
file = /etc/temsdns/zones/static.example.org.zone
ttl = 300

[replication]
enabled = true
role = master
verify-minutes = 5
propagate-delay-minutes = 1
state-file = /var/lib/temsdns/replication-master.state
master-id = "master.example.net"

[replication-slave "secondary-1"]
address = 203.0.113.20
port = 53
security = both
encrypt = true
key-id = "2026-01"
key-file = /etc/temsdns/replication-secondary-1.key
```

**Esclave :**

```ini
[replication]
enabled = true
role = slave
slave-id = "secondary-1"
security = both
encrypt = true
key-id = "2026-01"
key-file = /etc/temsdns/replication-master.key
allowed-masters = 203.0.113.10, 2001:db8::10
storage-dir = /var/lib/temsdns/replication-slave
max-snapshot-bytes = 16777216

; Zones DNSBL et autres réglages locaux éventuels ici.
; Aucune section [zone "..."] n'est autorisée sur un esclave.
```

Pensez à ouvrir **TCP/53** en entrée sur l’esclave (et en sortie sur le maître)
et à vérifier qu’aucun équipement intermédiaire ne bloque les messages DNS
portant le QTYPE privé `65280` ou l’option EDNS `65080`.

### 15.7 Outil `temsdns-keygen`

Installer `temsdns` fournit aussi le petit binaire `temsdns-keygen`, qui
génère et vérifie les clés partagées sans jamais afficher leur contenu.

**Générer une clé pour un pair :**

```bash
temsdns-keygen generate \
  -o /etc/temsdns/replication-secondary-1.key \
  --peer secondary-1 \
  --key-id 2026-12 \
  --security both
```

- génère 32 octets aléatoires via le CSPRNG d’OpenSSL ;
- crée le fichier en permissions `0600` (répertoire parent créé si besoin) ;
- refuse d’écraser un fichier existant, sauf avec `--force` (écriture
  atomique) ;
- affiche l’empreinte SHA-256 de la clé, le `key-id` (par défaut
  `AAAA-MM` courant), et des extraits de configuration maître/esclave prêts à
  adapter ;
- options d’affichage : `--no-encrypt` (`encrypt = false`), `--security key|both`,
  `--slave-key-file <chemin>` (chemin affiché dans l’extrait esclave).

**Copier la clé sur l’esclave par un canal sûr** (elle doit être identique des
deux côtés, avec les mêmes `security`, `encrypt` et `key-id`), puis :

```bash
chmod 600 /etc/temsdns/replication-master.key
```

**Vérifier qu’un ensemble de fichiers contient bien la même clé :**

```bash
temsdns-keygen verify \
  /etc/temsdns/replication-secondary-1.key \
  /chemin/copie-sur-esclave/replication-master.key
```

La commande affiche pour chaque fichier le nombre d’octets utiles, l’empreinte
SHA-256 et les permissions, signale les clés courtes (< 16 octets) ou les
permissions trop larges, puis retourne un code de sortie non nul si les clés
diffèrent. Elle compare aussi la clé après suppression des espaces/retours de
ligne de début/fin, comme le fait le chargeur de configuration.
