# Spécification — Réplication propriétaire des zones statiques (`temsdns`)

**Version du document :** 1.0  
**Statut :** implémentée (v1)  
**Portée :** réplication maître → esclaves des zones statiques uniquement

---

## 1. Objet et périmètre

`temsdns` doit pouvoir répliquer automatiquement ses **zones statiques** depuis un serveur **maître** vers un ou plusieurs serveurs **esclaves**, via le port DNS **53 en TCP**, avec un protocole propriétaire encapsulé dans des messages DNS.

### 1.1 Dans le périmètre

- Réplication des zones statiques uniquement : domaine, vues, réseaux clients, TTL, `allow-any`, libellés de vue et enregistrements.
- Sens unique : **le maître pousse vers les esclaves**. C'est toujours le maître qui initie la connexion TCP vers chaque esclave.
- Transfert d'un **snapshot global complet** de toutes les zones statiques, lorsque son contenu a changé.
- L'esclave suit toujours le maître, y compris pour :
  - supprimer des zones absentes du nouveau snapshot ;
  - revenir à un contenu plus ancien si le maître redémarre avec une configuration antérieure.
- Détection de changement par digest SHA-256 global ; vérification périodique en minutes ; délai de propagation en minutes.
- Numéro de version séquentiel et horodatage informatifs.
- Modes de sécurité configurables :
  - authentification par IP, par clé partagée, ou les deux ;
  - transfert en clair ou chiffré (uniquement avec clé partagée).
- Persistance locale côté maître (état de version) et côté esclave (dernier snapshot valide).
- Application atomique côté esclave, conservation de l'ancien snapshot en cas d'échec.

### 1.2 Hors périmètre (v1)

- DNSBL, sources, logs, whitelist, blocked domains, rate-limit, forwarding, cache et tout autre réglage : **restent locaux à chaque nœud**.
- Réplication depuis plusieurs maîtres, élection de maître, réplication maître ↔ maître, cascade maître → esclave → sous-esclave.
- Transfert incrémental/delta par zone, tombstones, reprise d'un transfert interrompu.
- Traversée de NAT (les esclaves doivent être joignables directement par le maître).
- Compression du snapshot (champ réservé dans le protocole, non utilisé en v1).
- Plusieurs clés actives simultanément par pair (rotation manuelle en v1).
- UDP pour la réplication (UDP/53 reste utilisé uniquement pour le DNS normal).

---

## 2. Principes de fonctionnement

### 2.1 Modèle de convergence

- Le maître détient **l'état désiré complet** de l'ensemble des zones statiques répliquées.
- L'esclave ne fusionne jamais : à chaque snapshot valide reçu, il **remplace intégralement** son ensemble de zones statiques répliquées par celui du snapshot.
- Un snapshot vide (0 zone) est valide : il supprime toutes les zones statiques répliquées de l'esclave.
- L'esclave n'utilise jamais la version ou l'horodatage pour refuser l'état du maître. Le maître authentifié fait toujours autorité.
- « Tout transférer » s'entend **logiquement** : un snapshot global indivisible. **Physiquement**, il est découpé en chunks de transport, mais l'ensemble est vérifié et appliqué comme une seule transaction. Un échec sur un chunk annule tout le transfert.

### 2.2 Vocabulaire

| Terme | Définition |
|---|---|
| Snapshot | Contenu canonique complet de l'ensemble des zones statiques à un instant donné. |
| Digest | SHA-256 du snapshot canonique (avec préfixe de séparation de domaine). |
| Version | Compteur séquentiel `u64` attribué par le maître à chaque snapshot publié dont le digest diffère du précédent. |
| Publication | Attribution d'une version + horodatage à un snapshot devenu l'état courant du maître. |
| Session | Une connexion TCP maître → esclave, de `HELLO` à la fermeture. |
| Transfert | Envoi d'un snapshot complet dans une session (`SNAPSHOT_BEGIN` → `CHUNK`* → `COMMIT`). |
| Pair | Serveur distant configuré (esclave vu du maître, maître vu de l'esclave). |

### 2.3 Vue d'ensemble d'une session

```text
Maître (client TCP)                               Esclave (serveur TCP/53)
        |                                                    |
        |---- TCP connect ---------------------------------->|
        |---- HELLO (nonce_master, mode, id) --------------->|
        |<--- CHALLENGE (nonce_slave, preuve serveur) -------|
        |---- AUTH (preuve client) ------------------------->|
        |<--- AUTH_OK ---------------------------------------|
        |                                                    |
        |---- SYNC_STATE (version, generated_at, digest) --->|
        |<--- STATE_REPLY (UP_TO_DATE | NEED_SNAPSHOT) ------|
        |                                                    |
        | [si NEED_SNAPSHOT]                                 |
        |---- SNAPSHOT_BEGIN (transfer_id, total_len, ...)-->|
        |<--- BEGIN_OK --------------------------------------|
        |---- CHUNK (index 0..n-1) ------------------------->|
        |<--- CHUNK_ACK (index suivant attendu) -------------|
        |---- ...                                           |
        |---- COMMIT (transfer_id, digest) ----------------->|
        |<--- COMMIT_OK (version, digest, applied_at) -------|
        |                                                    |
        |---- fermeture TCP -------------------------------->|
```

Le maître ouvre une nouvelle connexion TCP pour chaque session de vérification/propagation. Aucune session persistante n'est maintenue entre deux cycles.

---

## 3. Snapshot canonique des zones statiques

### 3.1 Contenu répliqué

Pour chaque zone statique définie sur le maître (sections `[zone "..."]`), on réplique l'état **résolu** (après lecture des fichiers de zone et des fichiers `clients-file`) :

- `domain` : nom de zone normalisé (minuscules ASCII, sans point final) ;
- une **vue par défaut** (celle sans clients) et zéro ou plusieurs **vues clients** ;
- pour chaque vue :
  - `is_default` ;
  - `label` optionnel (`view`) ;
  - `default_ttl` (`ttl`) ;
  - `allow_any` ;
  - si vue client : liste des réseaux clients résolus (`clients` + contenu de `clients-file`), en CIDR IPv4/IPv6 ;
  - enregistrements issus du fichier de zone : owner absolu, type, TTL, RDATA.

Les fichiers texte et les noms de fichiers ne sont **pas** répliqués. Les enregistrements SOA et NS synthétisés à la volée par `StaticZones` ne sont pas stockés dans le snapshot : l'esclave les synthétise de la même manière à partir du domaine et du TTL par défaut.

Types d'enregistrements supportés en v1 (ceux acceptés par le parseur de zones statiques actuel) :

- `A` (1), `AAAA` (28), `CNAME` (5), `PTR` (12), `MX` (15), `TXT` (16), `SRV` (33).
- Tout autre type dans un snapshot reçu doit être rejeté (`SNAPSHOT_INVALID`).
  Les pairs plus anciens qui ne connaissent pas `PTR`/`SRV` rejettent donc un
  snapshot qui en contient : mettre à jour maître et esclaves ensemble si ces
  types sont utilisés.

### 3.2 Règles de canonisation

Toutes les valeurs binaires sont en **gros-boutiste (big-endian)**.

**Noms DNS (`CanonicalName`) :**

- encodage wire DNS complet, non compressé, terminé par l'octet racine `0x00` ;
- labels en minuscules ASCII, sauf le label `*` autorisé uniquement comme
  label le plus à gauche du **owner** d'un enregistrement (wildcard simple) ;
- longueur totale ≤ 255 octets ;
- pas de compression de pointeurs.

**Réseaux clients :**

- encodage : `family u8` (`4` = IPv4, `6` = IPv6), `prefix_len u8`, puis `4` ou `16` octets d'adresse réseau (bits hors préfixe à zéro) ;
- liste triée par `(family, prefix_len, octets)` croissant, sans doublon.

**Enregistrements :**

- owner : `CanonicalName` ;
- type : `u16` ;
- classe : implicitement IN (non stockée) ;
- TTL : `u32` ;
- RDATA : encodage wire DNS **canonique**, sans compression, noms internes en minuscules :
  - `A` : 4 octets ;
  - `AAAA` : 16 octets ;
  - `CNAME` : `CanonicalName` de la cible ;
  - `PTR` : `CanonicalName` de la cible ;
  - `MX` : préférence `u16` + `CanonicalName` de l'échange ;
  - `SRV` : priorité `u16` + poids `u16` + port `u16` + cible `CanonicalName`
    (la cible racine est encodée par le nom vide, soit l'octet `0x00`) ;
  - `TXT` : une ou plusieurs character-strings DNS (`len u8` + octets), en préservant exactement les octets et la casse du texte.
- Les doublons exacts ne sont ni ajoutés ni supprimés silencieusement : le snapshot reflète les enregistrements résolus par le parseur.

**Tri :**

- zones triées par `domain` en ordre lexicographique d'octets ASCII ;
- dans chaque zone : la vue par défaut d'abord, puis les vues clients triées par `(label absent/présent, octets du label, liste de réseaux canonique)` ;
- dans chaque vue : les enregistrements sont aplatis (tous owners confondus) et triés par `(owner wire bytes, type, ttl, rdata bytes)` lexicographiquement.

### 3.3 Encodage binaire du snapshot (`SNAPSHOT_PAYLOAD`)

Encodage binaire explicite, sans dépendance à une bibliothèque de sérialisation externe.

Primitives :

| Primitive | Encodage |
|---|---|
| `u8`, `u16`, `u32`, `u64` | entier non signé big-endian |
| `STR16` | `u16` longueur en octets + octets UTF-8 (longueur max 255) |
| `BYTES32` | 32 octets bruts |
| `Bytes32` | `u32` longueur + octets |
| `CanonicalName` | nom wire DNS canonique |

Structure :

```text
SNAPSHOT_PAYLOAD =
    magic            4 octets  "TMZS" (0x54 0x4D 0x5A 0x53)
    schema_version   u16       = 1
    reserved         u16       = 0 (doit être ignoré si 0, rejeté sinon)
    zone_count       u32
    Zone[zone_count]

Zone =
    domain           CanonicalName
    view_count       u16       (>= 1)
    View[view_count]           (exactement 1 vue is_default=1, les autres =0)

View =
    is_default       u8        (0 ou 1)
    label_present    u8        (0 ou 1)
    label            STR16     (si label_present = 1, sinon longueur 0)
    default_ttl      u32
    allow_any        u8        (0 ou 1)
    network_count    u32       (0 pour la vue par défaut ; >= 1 pour une vue client)
    Network[network_count]
    record_count     u32
    Record[record_count]

Network =
    family           u8        (4 ou 6)
    prefix_len       u8        (0..32 pour IPv4, 0..128 pour IPv6)
    address          [4 ou 16] octets selon family

Record =
    owner            CanonicalName
    rtype            u16
    ttl              u32
    rdata_len        u32
    rdata            [rdata_len] octets
```

Contraintes de validation à la réception :

- `magic == "TMZS"`, `schema_version == 1`, `reserved == 0` ;
- `zone_count == 0` est autorisé (snapshot vide) ;
- pas de domaine de zone dupliqué ;
- exactement une vue par défaut par zone ; au moins une vue par zone ;
- vue par défaut : `network_count == 0` ; vue client : `network_count >= 1` ;
- réseaux uniques et triés, préfixes valides ;
- `is_default`, `label_present`, `allow_any` ∈ {0, 1} ;
- noms DNS valides, longueur ≤ 255 ;
- types v1 uniquement et RDATA valide pour le type ;
- tailles cohérentes, pas de données traînant après la dernière zone ;
- listes triées comme spécifié en §3.2 (un snapshot non canonique est rejeté ou re-canonisé ? **Choix v1 : rejeté** avec `SNAPSHOT_INVALID`, car le digest a été calculé sur la forme canonique).

### 3.4 Digest global

```text
DIGEST_INPUT = ASCII("temsdns-static-snapshot-v1") || 0x00 || SNAPSHOT_PAYLOAD
digest       = SHA-256(DIGEST_INPUT)
```

- Le digest porte **uniquement** sur `SNAPSHOT_PAYLOAD`. La version, les horodatages et les identifiants n'entrent jamais dans le digest.
- Un snapshot vide a un digest bien défini (celui de `SNAPSHOT_PAYLOAD` vide : `"TMZS"`, `schema_version=1`, `reserved=0`, `zone_count=0`).
- Deux contenus identiques mais définis dans un ordre différent dans les fichiers sources produisent le même digest.
- Une modification quelconque d'un champ répliqué change le digest.

### 3.5 Version et horodatage

Métadonnées de publication, gérées par le maître :

- `version` : `u64` séquentiel, jamais dans le payload/digest ;
- `generated_at` : timestamp Unix UTC en secondes (`u64`), date de génération/publication du snapshot ;
- `master_id` / `slave_id` : identifiants textuels informatifs et utilisés dans les preuves d'auth ;
- `applied_at` : timestamp Unix UTC local de l'esclave au moment de l'application (jamais transmis par le maître).

Règles :

- Une nouvelle version n'est incrémentée que lorsqu'un snapshot est **publié** avec un digest différent du dernier digest publié par le maître.
- Si le digest recalculé est identique au dernier digest publié, la version et `generated_at` du snapshot publié sont conservées.
- L'horodatage est informatif : il ne sert jamais à ordonner, expirer ou rejeter un snapshot.
- Les délais (vérification, propagation, retry) utilisent les horloges locales et les timers du processus.

---

## 4. Transport et encapsulation DNS

### 4.1 Transport

- **TCP uniquement**, sur le port d'écoute DNS du serveur (`interface`, port 53 par défaut), en partageant le `TcpListener` existant.
- Une connexion TCP transporte une ou plusieurs transactions DNS request/response successives (comportement déjà supporté par `run_tcp` / `handle_tcp_connection`).
- Chaque requête/réponse de réplication est un **message DNS standard** transportant exactement **une trame de protocole** dans une option EDNS privée.
- Le maître est le client TCP ; l'esclave est le serveur TCP.

### 4.2 Message DNS de réplication

| Champ | Valeur |
|---|---|
| Opcode | `QUERY` (0) |
| QNAME | `_temsdns-repl.invalid.` (fixe, minuscules) |
| QTYPE | `65280` (`0xFF00`, plage privée) |
| QCLASS | `IN` (1) |
| QR | 0 pour requête maître → esclave, 1 pour réponse |
| RD / RA / AD / CD | 0 |
| EDNS | version 0, une option de code **65080** (`0xFE38`) contenant une trame `TMR1` |
| Section answer | vide |
| RCODE | `NOERROR` dès qu'une trame de réponse est présente ; les erreurs applicatives sont dans la trame `ERROR` |

Règles :

- Une requête UDP portant QTYPE 65280 est **ignorée silencieusement** (pas de réponse).
- En TCP, une requête avec QNAME/QTYPE/QCLASS correspondants est routée vers le handler de réplication **avant** :
  - les compteurs de statistiques DNS normales,
  - l'ACL `deny`, le rate-limiter, le blocage de domaines,
  - la recherche de zones, le cache, le forwarding et la journalisation des requêtes.
- Une requête de réplication n'est jamais forwardée ni mise en cache.
- Si la réplication n'est pas activée en rôle `slave`, une requête de réplication TCP reçoit une réponse DNS `REFUSED` sans trame.
- Si la trame EDNS est absente, dupliquée ou de taille invalide : réponse DNS `FORMERR` (ou trame `ERROR` si le header de trame est lisible) et fermeture de la connexion.
- L'ID DNS de chaque requête est choisi aléatoirement par le maître ; la réponse doit porter le même ID.
- Taille maximale de la trame (header + body + tag) : **32 768 octets**. Une option EDNS dépassant cette taille est rejetée (`MALFORMED_FRAME`).

### 4.3 Trame binaire `TMR1` (enveloppe)

Toutes les trames, en-tête de handshake et messages de session, partagent l'enveloppe suivante :

```text
Offset  Taille  Champ
0       4       magic = "TMR1" (0x54 0x4D 0x52 0x31)
4       2       version = 1 (u16 BE)
6       1       msg_type (u8)
7       1       flags (u8)
8       8       session_id (u64 BE)
16      4       seq (u32 BE)
20      4       body_len (u32 BE)
24      body_len body (octets)
24+...  tag     (0, 16 ou 32 octets selon flags/mode)
```

`flags` :

| Bit | Masque | Nom | Signification |
|---|---|---|---|
| 0 | 0x01 | `ENCRYPTED` | `body` est chiffré (AEAD AES-256-GCM) |
| 1 | 0x02 | `AUTHENTICATED` | un tag d'authentification de 32 octets (HMAC-SHA256) suit `body` |
| 2..7 | 0xFC | — | réservés, doivent être à 0 |

Règles par phase :

- **Handshake** (`HELLO`, `CHALLENGE`, `AUTH`, `AUTH_OK`, et `ERROR` éventuel pendant le handshake) :
  - `flags = 0`, `seq = 0`, `body` en clair, aucun tag ;
  - `session_id` est généré aléatoirement par le maître (non nul) dans `HELLO`, puis recopié par l'esclave dans toutes ses réponses.
- **Session authentifiée** (messages 5 à 13) :
  - mode `ip` : `flags = 0`, body en clair, aucun tag ;
  - mode `key`/`both` sans chiffrement : `flags = AUTHENTICATED`, body en clair, tag HMAC-SHA256 de 32 octets ;
  - mode `key`/`both` avec chiffrement : `flags = ENCRYPTED | AUTHENTICATED`, body chiffré de même longueur, tag GCM de 16 octets.
- `seq` : le maître commence à 1 pour `SYNC_STATE` et incrémente de 1 pour chaque requête suivante ; chaque réponse de l'esclave (y compris `ERROR`) recopie le `seq` de la requête. Toute trame avec un `seq` inattendu ou un `session_id` différent est rejetée.
- `body_len` ne comprend ni le header de 24 octets ni le tag.

### 4.4 Encodage des corps de messages

Primitives utilisées dans les corps :

- entiers big-endian ;
- `STR16` : `u16 len` + octets UTF-8 (max 255) ;
- `BYTES32` : 32 octets ;
- `u64` timestamp Unix UTC secondes.

#### Messages de handshake

**1 — `HELLO` (maître → esclave)**

```text
security        u8      1=ip, 2=key, 3=both
encrypt         u8      0=clair, 1=chiffré
master_id       STR16   non vide, max 64 octets
nonce_master    BYTES32 aléatoire (CSPRNG)
key_id          STR16   vide si mode ip, sinon identifiant de clé configuré
```

**2 — `CHALLENGE` (esclave → maître)**

```text
security        u8      doit correspondre à la config esclave
encrypt         u8      doit correspondre à la config esclave
slave_id        STR16   non vide, max 64 octets
nonce_slave     BYTES32 aléatoire (CSPRNG)
server_proof    BYTES32 preuve serveur, ou 32 zéros si security=ip
```

**3 — `AUTH` (maître → esclave)**

```text
client_proof    BYTES32 preuve client (32 zéros si security=ip)
```

**4 — `AUTH_OK` (esclave → maître)**

Corps vide (longueur 0).

#### Messages de session (authentifiés/chiffrés selon le mode)

**5 — `SYNC_STATE` (maître → esclave)**

```text
snapshot_schema u16     = 1
version         u64
generated_at    u64
digest          BYTES32
payload_len     u64     taille totale du SNAPSHOT_PAYLOAD canonique
reserved        u16     = 0
```

**6 — `STATE_REPLY` (esclave → maître)**

```text
status          u8      0 = UP_TO_DATE, 1 = NEED_SNAPSHOT
stored_version  u64     version actuellement stockée par l'esclave (info)
stored_digest   BYTES32 digest actuellement stocké par l'esclave (info)
```

Si aucun snapshot n'est stocké, `stored_version = 0` et `stored_digest` = 32 octets nuls.

**7 — `SNAPSHOT_BEGIN` (maître → esclave)**

```text
transfer_id     u64     aléatoire non nul, unique pour ce transfert
snapshot_schema u16     = 1
version         u64
generated_at    u64
digest          BYTES32
total_len       u64     = payload_len annoncé dans SYNC_STATE
chunk_size      u32     taille max des données d'un CHUNK (<= 32768)
compression     u8      = 0 en v1 (autre valeur => erreur)
reserved        u16     = 0
```

**8 — `BEGIN_OK` (esclave → maître)**

```text
transfer_id     u64
chunk_size      u32     taille de chunk acceptée (<= chunk_size maître)
```

**9 — `CHUNK` (maître → esclave)**

```text
transfer_id     u64
index           u32     index 0-based du chunk
offset          u64     offset cumulé attendu dans le payload
data_len        u32     longueur des données (<= chunk_size négocié)
data            [data_len] octets
```

**10 — `CHUNK_ACK` (esclave → maître)**

```text
transfer_id     u64
index           u32     index du chunk acquitté
next_index      u32     index attendu pour le chunk suivant
received_len    u64     nombre total d'octets déjà reçus
```

**11 — `COMMIT` (maître → esclave)**

```text
transfer_id     u64
digest          BYTES32 doit égaler le digest de SNAPSHOT_BEGIN
```

**12 — `COMMIT_OK` (esclave → maître)**

```text
transfer_id     u64
version         u64
digest          BYTES32
applied_at      u64     timestamp local de l'esclave
zone_count      u32
```

**13 — `ERROR` (dans les deux sens)**

```text
code            u16
message         STR16   message lisible, sans secret, max 255 octets
```

#### Codes d'erreur

| Code | Nom | Signification |
|---|---|---|
| 0x0001 | `INVALID_VERSION` | Version de protocole non supportée. |
| 0x0002 | `MALFORMED_FRAME` | Trame/enveloppe/payload mal formé ou taille invalide. |
| 0x0003 | `AUTH_FAILED` | Preuve HMAC invalide ou clé incorrecte. |
| 0x0004 | `FORBIDDEN_PEER` | IP source non autorisée (mode `ip`/`both`). |
| 0x0005 | `SECURITY_MISMATCH` | Modes `security`/`encrypt`/`key_id` incompatibles. |
| 0x0006 | `UNEXPECTED_MESSAGE` | Message hors séquence ou type inattendu. |
| 0x0007 | `BUSY` | Une session de réplication est déjà active. |
| 0x0008 | `SNAPSHOT_TOO_LARGE` | `total_len` ou `payload_len` dépasse la limite de l'esclave. |
| 0x0009 | `CHUNK_OUT_OF_ORDER` | Index, offset ou taille de chunk inattendu. |
| 0x000A | `DIGEST_MISMATCH` | SHA-256 du snapshot reçu différent du digest annoncé. |
| 0x000B | `SNAPSHOT_INVALID` | Payload non canonique, non conforme au schéma ou invalide. |
| 0x000C | `IO_ERROR` | Échec d'écriture/persistance côté esclave. |
| 0x000D | `INTERNAL_ERROR` | Erreur interne. |

Règle générale : après un `ERROR`, la session est abandonnée et la connexion TCP fermée (sauf `ERROR` de handshake où la fermeture suit immédiatement). Côté esclave, tout staging est jeté et l'ancien snapshot reste servi et stocké.

---

## 5. Sécurité

### 5.1 Modes d'authentification et de chiffrement

Deux réglages indépendants :

| `security` | Authentification | Clé requise | `encrypt` |
|---|---|---|---|
| `ip` | IP source du maître dans `allowed-masters` côté esclave | Non (interdite) | Doit être `false`/absent |
| `key` | Preuves HMAC mutuelles (challenge/réponse) | Oui | `true` (défaut) ou `false` |
| `both` | HMAC mutuel **et** IP source dans `allowed-masters` | Oui | `true` (défaut) ou `false` |

- Les deux extrémités doivent configurer le même `security`, le même `encrypt` et le même `key-id` (si renseigné). Un désaccord est rejeté au handshake avec `SECURITY_MISMATCH` (ou `AUTH_FAILED` si la preuve échoue).
- `encrypt = false` avec `key`/`both` : body en clair mais authentifié/intègre par HMAC-SHA256 sur chaque trame.
- `encrypt = true` avec `key`/`both` : chiffrement et intégrité par AES-256-GCM.
- Le mode `ip` seul et/ou en clair est autorisé pour répondre au besoin, mais documenté comme **non recommandé sur Internet** : il n'apporte ni confidentialité ni preuve cryptographique d'identité.

### 5.2 Preuves d'authentification (modes `key` et `both`)

Soit `K` les octets bruts de la clé partagée (voir §5.5), `sid` le `session_id` encodé sur 8 octets BE, `nm` = `nonce_master`, `ns` = `nonce_slave`, et `STR16(x)` l'encodage défini en §4.4.

```text
server_proof = HMAC-SHA256(
    K,
    ASCII("temsdns-repl-v1/server-proof") || 0x00 || sid || nm || ns ||
    STR16(master_id) || STR16(slave_id) || STR16(key_id)
)

client_proof = HMAC-SHA256(
    K,
    ASCII("temsdns-repl-v1/client-proof") || 0x00 || sid || nm || ns ||
    STR16(master_id) || STR16(slave_id) || STR16(key_id)
)
```

Déroulement :

1. Le maître envoie `HELLO` avec `nm`, `master_id`, `key_id`, mode et chiffrement.
2. L'esclave vérifie le mode/`encrypt`/`key_id`, vérifie l'IP source si `security` vaut `ip` ou `both`, génère `ns`, calcule `server_proof`, l'envoie dans `CHALLENGE` avec `slave_id`.
3. Le maître vérifie `slave_id`/mode/`key_id`, recalcule et compare `server_proof` en temps constant, calcule `client_proof` et l'envoie dans `AUTH`.
4. L'esclave recalcule et compare `client_proof` en temps constant ; si valide, répond `AUTH_OK`.

Les comparaisons de preuves et de tags utilisent une comparaison à temps constant. Les nonces sont générés par un CSPRNG (32 octets). Un nonce ne doit jamais être réutilisé pour une même clé. Un échec d'authentification est loggué sans divulguer la clé, la preuve attendue ou reçue.

### 5.3 Clés de session et protection des messages

À partir de `nm`, `ns` et `K` :

```text
K_m2s = HMAC-SHA256(K, ASCII("temsdns-repl-v1/session-m2s") || 0x00 || sid || nm || ns)
K_s2m = HMAC-SHA256(K, ASCII("temsdns-repl-v1/session-s2m") || 0x00 || sid || nm || ns)
```

Chaque direction utilise sa propre clé : `K_m2s` pour les trames maître → esclave, `K_s2m` pour esclave → maître.

**Mode authentifié sans chiffrement (`encrypt = false`) :**

```text
tag = HMAC-SHA256(K_dir, header_24_octets || body)
```

Le tag complet de 32 octets est ajouté à la fin de la trame (`flags = AUTHENTICATED`).

**Mode chiffré (`encrypt = true`) :**

- Chiffrement : **AES-256-GCM** avec clé `K_dir` (32 octets).
- Nonce GCM (12 octets) : `0x00000000 || seq` (4 octets zéro + `seq` u32 BE). L'unicité est garantie par la clé de session unique par connexion et l'incrément de `seq` par direction.
- AAD : les 24 octets du header `TMR1`.
- `body` du champ `body` = ciphertext de même longueur que le plaintext.
- Tag GCM (16 octets) ajouté en fin de trame (`flags = ENCRYPTED | AUTHENTICATED`).

Toute trame de session reçue avec un tag invalide, un chiffrement invalide, des flags incohérents avec le mode négocié ou un `seq` incorrect entraîne `AUTH_FAILED`/`MALFORMED_FRAME` puis la fermeture de la session.

### 5.4 Filtrage IP

- Côté esclave, `allowed-masters` est une liste d'IP ou CIDR IPv4/IPv6.
- En `security = ip` ou `both`, l'IP source TCP de la connexion doit appartenir à `allowed-masters` ; sinon réponse `ERROR(FORBIDDEN_PEER)` si la trame est lisible, puis fermeture.
- L'allowlist est vérifiée **avant** de générer des nonces ou de traiter des données volumineuses.
- Côté maître, l'adresse de l'esclave est celle configurée dans sa section `[replication-slave]` (littéral IP ; pas de résolution DNS).

### 5.5 Gestion des clés

- Clé inline (`key = "..."`) ou fichier (`key-file = /chemin`).
- `key-file` : contenu lu, les espaces/retours de ligne (`CR`, `LF`, espace, tabulation) en début et fin sont supprimés ; le reste constitue les octets bruts de la clé.
- La clé inline est débarrassée des guillemets et des espaces de début/fin ; ses octets UTF-8 constituent `K`.
- Longueur recommandée : ≥ 32 octets aléatoires. Un avertissement est loggué si `len(K) < 16`.
- Une clé différente par esclave est recommandée (compromission limitée à un pair).
- Aucune clé, preuve ou contenu chiffré n'apparaît dans les logs.
- Les fichiers de clé devraient avoir des permissions restrictives (`0600`) ; un avertissement est loggué si le fichier est lisible par le groupe/les autres.
- Rotation v1 : procédure manuelle (mise à jour coordonnée des deux côtés) ; un `key_id` permet de repérer un désaccord de version de clé dans les logs. Plusieurs clés simultanées sont réservées à une évolution ultérieure.

### 5.6 Limitation des abus

- Une seule session de réplication active à la fois par esclave (`ERROR(BUSY)` pour une connexion supplémentaire).
- Les échecs d'auth/IP sont comptés et loggués avec un anti-flood (par IP source, par exemple max 1 log détaillé toutes les 30 s ; compteur agrégé).
- Les limites de taille (`max-snapshot-bytes`) et de trame (32 768 octets) sont vérifiées avant allocation.
- Le handler de réplication a ses propres délais : timeout de lecture/écriture par requête 10 s, durée max de session 5 min, inactivité max 30 s (aligné sur TCP existant). À défaut, la session est fermée et le staging jeté.

---

## 6. Comportement du maître

### 6.1 État local et détection des changements

- Au démarrage, après le chargement initial des zones statiques, le maître calcule le `SNAPSHOT_PAYLOAD` canonique et son digest.
- Il charge son fichier d'état (`state-file`) contenant `version`, `digest`, `generated_at` du dernier snapshot publié.
  - Si le fichier est absent ou invalide : avertissement, `version = 0`, pas de digest publié.
  - Si le digest courant diffère du digest publié (ou pas de digest publié) : publication d'un nouveau snapshot (`version += 1`, `generated_at = maintenant`), écriture atomique du fichier d'état.
  - Sinon : réutilisation de la version et de `generated_at` existants.
- Après chaque rechargement réussi des zones statiques (`StaticZones::reload()`, ou rechargement global SIGHUP), le maître recalcule le digest :
  - si identique au snapshot publié courant : rien à faire ;
  - si différent : marquer un changement et planifier la propagation.
- Un rechargement en erreur ne doit jamais publier un état partiel : on réplique l'état effectivement retenu en mémoire par `StaticZones` après le reload (qui conserve les anciennes zones en cas d'échec de lecture).
- Le snapshot envoyé est une **capture immuable** prise au moment de la publication ; des changements pendant un transfert vers un esclave ne modifient pas le snapshot en cours et déclenchent une nouvelle publication/synchro ultérieure.

### 6.2 Délai de propagation et publication

- Lorsqu'un changement est détecté, un timer de `propagate-delay-minutes` démarre (s'il n'est pas déjà actif). Les changements supplémentaires détectés avant l'échéance sont regroupés dans le même snapshot.
- À l'échéance, le maître recalcule le snapshot courant :
  - si le digest est identique au snapshot publié : aucun envoi, pas de nouvelle version (un changement détecté puis annulé avant publication ne crée pas de version) ;
  - si différent : publication (`version += 1`, `generated_at = maintenant`, persistance du state-file), puis tentative de synchronisation vers tous les esclaves configurés.
- `propagate-delay-minutes = 0` : publication et propagation immédiates après détection du changement.
- Un échec de persistance du state-file est loggué en erreur ; la publication peut continuer en mémoire mais le risque de réutilisation de version après redémarrage est signalé.

### 6.3 Planification des vérifications et retries

Trois déclencheurs de session vers les esclaves :

1. **Démarrage du maître** : après chargement initial / publication éventuelle, une session de vérification est tentée vers chaque esclave (sans attendre `propagate-delay-minutes`). Si le digest est déjà à jour côté esclave, aucun transfert.
2. **Changement publié** : après le délai de propagation, session vers chaque esclave.
3. **Vérification périodique** : toutes les `verify-minutes` minutes, session vers chaque esclave, même sans changement détecté localement. Sert à :
   - rattraper les esclaves qui étaient hors ligne lors d'une propagation ;
   - retenter les transferts échoués ;
   - réaligner un esclave redémarré ou modifié manuellement.

Règles :

- `verify-minutes = 0` désactive la vérification périodique (les sessions n'ont lieu qu'au démarrage et sur changement publié).
- Les sessions vers les esclaves sont exécutées séquentiellement en v1 (une connexion au plus par esclave à la fois, pas de sessions concurrentes vers le même esclave).
- Un échec (connexion refusée, timeout, erreur protocole/auth, esclave down) est loggué et retenté au prochain cycle de vérification. Un changement en attente n'est pas perdu : le snapshot publié courant reste l'état désiré.
- Le maître ne conserve pas d'état par esclave sur disque : à chaque session, le `SYNC_STATE` + `STATE_REPLY` détermine si un transfert est nécessaire.
- Si le maître redémarre avec une configuration plus ancienne : le digest diffère du dernier publié, une nouvelle version est publiée et les esclaves reçoivent cet ancien contenu (retour arrière voulu). Si le fichier d'état a aussi été restauré et que la version redescend, l'esclave accepte quand même le snapshot car seul le digest décide du transfert.

### 6.4 Déroulement d'une session côté maître

1. Connexion TCP vers `address:port` de l'esclave (timeout de connexion 10 s).
2. Envoi `HELLO`, réception `CHALLENGE`, vérification de la preuve serveur, envoi `AUTH`, réception `AUTH_OK`.
3. Envoi `SYNC_STATE` avec le snapshot publié courant.
4. Réception `STATE_REPLY` :
   - `UP_TO_DATE` : session terminée avec succès ; log debug/info.
   - `NEED_SNAPSHOT` : vérifier que `payload_len` ≤ limite connue/local ; envoyer `SNAPSHOT_BEGIN`, attendre `BEGIN_OK`, puis envoyer les `CHUNK` séquentiellement (index 0..n-1, taille ≤ `chunk_size` négocié, offset cumulé) en attendant chaque `CHUNK_ACK`.
5. Après le dernier chunk acquitté, envoyer `COMMIT` avec le digest ; attendre `COMMIT_OK`.
6. Fermer la connexion.
7. Logguer le résultat par esclave : succès (`version`, digest court), déjà à jour, ou erreur (code + message tronqué).

En cas de `ERROR` ou d'échec réseau, fermer la connexion et abandonner la session pour cet esclave.

---

## 7. Comportement de l'esclave

### 7.1 Démarrage et état courant

- Au démarrage, l'esclave tente de charger le dernier snapshot persistant depuis `storage-dir` :
  - vérifie le format, le digest et la validité du payload ;
  - en cas de succès, charge les zones statiques répliquées en mémoire et les sert immédiatement, même si le maître est injoignable ;
  - en cas d'absence/fichier invalide/corrompu : log erreur, démarre sans zones statiques répliquées, les zones DNSBL/locales non statiques continuent de fonctionner.
- L'esclave n'a pas de fichier de configuration `[zone "..."]` statique local lorsque la réplication est activée en rôle `slave` : voir §8.2.
- Le snapshot courant en mémoire est remplacé atomiquement, jamais muté en place.

### 7.2 Réception d'une session

1. Acceptation TCP via le listener existant ; détection QTYPE 65280/QNAME/QCLASS.
2. Vérification que la réplication est activée en rôle `slave`, sinon `REFUSED` DNS.
3. Vérification qu'aucune autre session de réplication n'est active, sinon `ERROR(BUSY)`.
4. Handshake `HELLO` → `CHALLENGE` → `AUTH` → `AUTH_OK` selon le mode configuré (§5).
5. Réception `SYNC_STATE` :
   - comparer le digest reçu avec le digest du snapshot stocké ;
   - si identique : mettre à jour les métadonnées locales (`master_id`, `version`, `generated_at`) pour refléter celles du maître et les persister (best-effort ; un échec de persistance est loggué sans empêcher la réponse) ; répondre `STATE_REPLY(UP_TO_DATE, ...)` ;
   - si différent : répondre `STATE_REPLY(NEED_SNAPSHOT, ...)`, puis attendre `SNAPSHOT_BEGIN`.
6. À la réception de `SNAPSHOT_BEGIN` :
   - vérifier que `version`, `generated_at`, `digest` et `total_len` correspondent exactement à ceux du `SYNC_STATE` précédent (sinon `UNEXPECTED_MESSAGE`/`MALFORMED_FRAME`) ;
   - valider `snapshot_schema == 1`, `compression == 0`, `total_len` ≤ `max-snapshot-bytes`, `chunk_size` > 0 et ≤ 32768, `transfer_id != 0` ;
   - mémoriser les métadonnées et créer un staging vide associé au `transfer_id` ;
   - répondre `BEGIN_OK` avec le `chunk_size` accepté.
7. À chaque `CHUNK` :
   - vérifier `transfer_id`, `index == next_index`, `offset == received_len`, `data_len <= chunk_size`, `received_len + data_len <= total_len` ;
   - sinon `ERROR(CHUNK_OUT_OF_ORDER)` et abandon ;
   - ajouter les données au staging (mémoire) ; répondre `CHUNK_ACK`.
8. À `COMMIT` :
   - vérifier `transfer_id` et que `received_len == total_len` ;
   - parser et valider `SNAPSHOT_PAYLOAD` selon §3.3 ;
   - recalculer `SHA-256("temsdns-static-snapshot-v1\0" || payload)` et vérifier l'égalité avec le digest de `SYNC_STATE`/`SNAPSHOT_BEGIN`/`COMMIT` ;
   - en cas d'échec : `ERROR(DIGEST_MISMATCH)` ou `ERROR(SNAPSHOT_INVALID)`, jeter le staging, conserver l'ancien snapshot ;
   - si valide : **persister d'abord** atomiquement le nouveau fichier snapshot (voir §8.1), puis remplacer atomiquement le snapshot en mémoire, puis répondre `COMMIT_OK` (`version`, `digest`, `applied_at`, `zone_count`) ;
   - si la persistance échoue : `ERROR(IO_ERROR)`, jeter le staging, conserver en mémoire et sur disque l'ancien snapshot.
9. Fermeture TCP ; tout staging non validé est jeté.

Pendant toute la session, les requêtes DNS normales continuent d'être servies avec l'ancien snapshot jusqu'au swap atomique final.

### 7.3 Cohérence et concurrence

- Une seule session de réplication active : pas de staging concurrent.
- Un snapshot n'est visible des requêtes DNS qu'après validation complète et persistance réussie.
- Si le maître se déconnecte ou timeout avant `COMMIT_OK`, rien n'est appliqué.
- Si un `SNAPSHOT_BEGIN` arrive avec le même `transfer_id` qu'un transfert abandonné, il remplace le staging précédent (nouveau staging vide).

---

## 8. Persistance locale

### 8.1 Formats de fichiers

**Fichier d'état du maître (`state-file`, défaut `/var/lib/temsdns/replication-master.state`)** :

Format texte simple, clé=valeur, UTF-8 :

```text
version=42
digest=<64 caractères hexadécimaux minuscules>
generated_at=1797523200
```

Écriture atomique : fichier temporaire dans le même répertoire, `write` + `sync_all`, `rename` sur le fichier cible, puis fsync du répertoire si possible. Créer le répertoire parent si nécessaire. En cas de fichier absent/corrompu : log warning et redémarrage logique à version 0.

**Fichier snapshot de l'esclave (`storage-dir`, défaut `/var/lib/temsdns/replication-slave`)** :

Fichier unique `static-snapshot.tmr` :

```text
magic           4 octets  "TMST"
format_version  u16       = 1
reserved        u16       = 0
version         u64
generated_at    u64
applied_at      u64
digest          BYTES32
payload_len     u64
payload         [payload_len] octets (SNAPSHOT_PAYLOAD canonique)
```

- Validation au chargement : magic, format_version, cohérence `payload_len`, SHA-256 du payload = `digest`, payload valide selon §3.3.
- Écriture atomique : `static-snapshot.tmr.tmp` → `sync_all` → `rename` vers `static-snapshot.tmr` → fsync du répertoire.
- Le répertoire `storage-dir` est créé au besoin ; avertissement si permissions trop larges.
- Un snapshot « vide » (payload `zone_count=0`) est un fichier valide : il représente l'absence de zones statiques répliquées.

### 8.2 Séparation avec les zones locales

- Sur un **maître**, les zones statiques locales définies dans `[zone "..."]` sont la source répliquée ; rien n'est importé.
- Sur un **esclave** avec réplication activée :
  - l'ensemble des zones statiques servies est **exclusivement** le dernier snapshot répliqué valide (ou vide si aucun) ;
  - toute déclaration locale `[zone "..."]` dans la configuration de l'esclave est une **erreur de configuration** au démarrage (message explicite), pour éviter toute ambiguïté/conflit et garantir que l'esclave suit toujours le maître ;
  - les zones DNSBL et tous les autres réglages restent locaux et indépendants.
- Sur un serveur sans réplication activée (`enabled = false` ou section absente), le comportement actuel est inchangé.

---

## 9. Observation et journalisation

Logs (sans jamais exposer clés, preuves, tags ni contenu complet) :

**Maître :**

- démarrage : digest courant (préfixe court), version, `generated_at`, chemin du state-file ;
- changement détecté : « static zones changed, propagation scheduled in N min » ;
- publication : « static snapshot vN published (digest abc12345…, zones=X) » ;
- par esclave : « replication to <nom> (<ip>:<port>): up-to-date (slave vM) » / « snapshot vN applied by slave (digest …) » / « failed: code=... message=... » ;
- avertissement si un esclave renvoie un `stored_version` supérieur à la version envoyée avec un digest différent (signe probable de restauration de sauvegarde/config).

**Esclave :**

- chargement au démarrage : version, digest court, `applied_at`, nombre de zones ;
- session acceptée/refusée : IP source, raison (`FORBIDDEN_PEER`, `AUTH_FAILED`, `BUSY`, etc.) avec anti-flood ;
- snapshot appliqué : version maître, digest court, taille, nombre de zones, durée ;
- transfert abandonné : raison, taille reçue/attendue ;
- métadonnées mises à jour à digest identique (changement de version maître).

Compteurs internes (au minimum) : sessions réussies/échouées, snapshots appliqués, octets reçus, dernière synchro réussie (timestamp local).

---

## 10. Configuration

Syntaxe INI cohérente avec l'existant : clés insensibles à la casse, booléens `true/yes/1/on` et `false/no/0/off`, commentaires `#` ou `;`, valeurs entre guillemets acceptées. Les options inconnues dans les sections de réplication sont des erreurs de configuration.

### 10.1 Section `[replication]`

| Clé | Rôle | Défaut | Description |
|---|---|---|---|
| `enabled` | master + slave | `false` | Active la réplication. |
| `role` | master + slave | — | `master` ou `slave` (obligatoire si `enabled=true`). |
| `verify-minutes` | master | `5` | Intervalle de vérification périodique en minutes. `0` désactive le cycle périodique. |
| `propagate-delay-minutes` | master | `1` | Délai de regroupement avant publication/propagation d'un changement, en minutes. `0` = immédiat. |
| `state-file` | master | `/var/lib/temsdns/replication-master.state` | Fichier d'état de version du maître. |
| `master-id` | master | `temsdns-master` | Identifiant informatif et utilisé dans les preuves (max 64 octets, non vide). |
| `slave-id` | slave | `temsdns-slave` | Identifiant de l'esclave (max 64 octets, non vide). |
| `security` | slave | — | `ip`, `key` ou `both` (obligatoire si `enabled=true` et `role=slave`). |
| `encrypt` | slave | `true` si `security` ∈ {key, both}, sinon `false` | Chiffrement AES-256-GCM ; interdit avec `security=ip`. |
| `key-id` | slave | vide | Identifiant de clé attendu (comparé à celui du maître). |
| `key` / `key-file` | slave | — | Clé partagée (l'un des deux) ; requis si `security` ∈ {key, both}. |
| `allowed-masters` | slave | vide | Liste IP/CIDR des maîtres autorisés ; requise si `security` ∈ {ip, both} ; interdite si `security=key`. |
| `storage-dir` | slave | `/var/lib/temsdns/replication-slave` | Répertoire du snapshot persistant. |
| `max-snapshot-bytes` | slave | `16777216` (16 Mio) | Taille maximale acceptée du payload snapshot. |

### 10.2 Sections `[replication-slave "nom"]` (maître uniquement)

Répétables, une par esclave. Le nom entre guillemets sert aux logs (non vide, unique).

| Clé | Défaut | Description |
|---|---|---|
| `address` | — | Adresse IP littérale de l'esclave (IPv4 ou IPv6), obligatoire. |
| `port` | `53` | Port TCP de l'esclave. |
| `security` | — | `ip`, `key` ou `both` (obligatoire, doit correspondre à l'esclave). |
| `encrypt` | `true` si `security` ∈ {key, both}, sinon `false` | Doit correspondre à l'esclave. |
| `key-id` | vide | Doit correspondre à l'esclave. |
| `key` / `key-file` | — | Clé partagée (exclusivement l'un des deux) ; requise si `security` ∈ {key, both}, interdite si `ip`. |

Validations au chargement de la configuration :

- `enabled=true` : `role` obligatoire et valide.
- `role=master` : au moins une section `[replication-slave "..."]` (sinon avertissement ; zéro esclave autorisé mais inutile) ; chaque esclave valide ses champs ; pas de `[replication-slave]` en rôle slave.
- `role=slave` : `security` obligatoire ; `key`/`key-file` obligatoires pour `key`/`both` ; `allowed-masters` non vide pour `ip`/`both` ; `key-id` comparé à celui du maître ; `encrypt=true` interdit avec `ip` ; aucune section `[replication-slave]` ; aucune section statique `[zone "..."]` locale.
- Les clés propres à un rôle (`verify-minutes`, `propagate-delay-minutes`, `state-file`, `master-id` pour master ; `security`, `encrypt`, `key-id`, `key`/`key-file`, `allowed-masters`, `storage-dir`, `max-snapshot-bytes`, `slave-id` pour slave) sont refusées si utilisées dans l'autre rôle.
- Valeurs par défaut de `security`/`encrypt` : `security` est obligatoire ; `encrypt` vaut `true` pour `key`/`both` et doit être `false`/omis pour `ip`.
- `key` et `key-file` simultanément présents : erreur.
- `verify-minutes` et `propagate-delay-minutes` : entiers ≥ 0.
- `max-snapshot-bytes` : > 0 et ≤ 64 Mio (limite de sécurité raisonnable, la trame restant ≤ 32 768 octets).

### 10.3 Exemples

**Maître :**

```ini
[replication]
enabled = true
role = master
master-id = "master.example.net"
verify-minutes = 5
propagate-delay-minutes = 1
state-file = /var/lib/temsdns/replication-master.state

; Les zones statiques source sont déclarées normalement :
[zone "static.example.org"]
file = /etc/temsdns/zones/static.example.org.zone
ttl = 300

[replication-slave "secondary-1"]
address = 203.0.113.20
port = 53
security = both
encrypt = true
key-id = "2026-01"
key-file = /etc/temsdns/replication-secondary-1.key

[replication-slave "secondary-2"]
address = 203.0.113.21
security = key
encrypt = false
key-id = "2026-01"
key-file = /etc/temsdns/replication-secondary-2.key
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
allowed-masters = 198.51.100.10, 2001:db8::10
storage-dir = /var/lib/temsdns/replication-slave
max-snapshot-bytes = 16777216

; Les zones DNSBL et autres réglages locaux restent ici, inchangés.
; Aucune section [zone "..."] statique locale n'est autorisée en rôle slave.
```

---

## 11. Intégration prévue dans le code

Indications pour l'implémentation (non normatives sur le découpage exact) :

- **`src/zones/static_zone.rs`** :
  - exposer l'état résolu des zones (domaine, vues, réseaux, enregistrements) sous forme d'un snapshot immuable ;
  - fonctions d'export canonique / calcul digest ;
  - import d'un snapshot validé pour remplacer l'ensemble des zones statiques servies ;
  - garantir que `StaticZones::resolve` fonctionne à l'identique sur les zones importées.
- **`src/replication/`** (nouveau module) :
  - `snapshot.rs` : structure `StaticSnapshot`, encodage/décodage canonique, validation, digest SHA-256 ;
  - `frame.rs` : trame `TMR1`, encoding/décoding, EDNS wrapper ;
  - `crypto.rs` : preuves HMAC, dérivation de clés de session, HMAC/AES-256-GCM (via `openssl`, déjà dépendance) ;
  - `master.rs` : état de publication, state-file, planificateur, client TCP ;
  - `slave.rs` : handler de session, staging, validation, application ;
  - `storage.rs` : format `TMST`, lecture/écriture atomique.
- **`src/config.rs`** : parsing des sections `[replication]` et `[replication-slave "..."]`, structures de config, validations, tests.
- **`src/server.rs` / `src/dns/server.rs`** :
  - brancher l'état de réplication (référence partagée) sur `DNSBLServer` / `StaticZones` ;
  - sur le maître : après chargement initial et dans le hook de rechargement des zones statiques (`start_reloader`, SIGHUP), recalculer le digest et notifier le planificateur ;
  - sur l'esclave : le handler TCP doit intercepter QTYPE 65280 / QNAME `_temsdns-repl.invalid.` **avant** `handle_query_message` (ou au tout début de celui-ci avant compteurs/ACL/rate-limit) et servir le snapshot courant aux requêtes DNS normales ;
  - sur le maître comme sur l'esclave, le serveur DNS normal continue de fonctionner pendant les sessions.
- **`src/dns/transport.rs`** : le `TcpListener` et le framing 2 octets existants sont réutilisés ; prévoir un chemin de dispatch réplication dans `handle_tcp_connection` ou à l'entrée du handler de requête, avec les timeouts dédiés à la réplication.
- **`temsdns.conf.example`**, **`MANUAL.md`**, **`README.md`** : documenter la fonctionnalité et les modes de sécurité.

---

## 12. Limites et constantes v1

| Élément | Valeur |
|---|---|
| Port / transport | TCP/53 (port d'écoute DNS existant) |
| QTYPE privé | 65280 (`0xFF00`) |
| QNAME réservé | `_temsdns-repl.invalid.` |
| Option EDNS privée | 65080 (`0xFE38`) |
| Magic snapshot | `"TMZS"` |
| Magic trame | `"TMR1"` |
| Magic fichier esclave | `"TMST"` |
| Version protocole / trame | 1 |
| Version schéma snapshot | 1 |
| Taille max trame `TMR1` | 32 768 octets |
| Taille max données `CHUNK` | 32 768 octets (négociable à la baisse) |
| Taille max snapshot défaut | 16 Mio (`max-snapshot-bytes` modifiable) |
| Timeout connexion maître | 10 s |
| Timeout lecture/écriture par requête | 10 s |
| Timeout inactivité TCP | 30 s |
| Durée max session | 5 min |
| Sessions simultanées par esclave | 1 |
| `verify-minutes` défaut | 5 |
| `propagate-delay-minutes` défaut | 1 |
| Identifiants `master_id`/`slave_id` | 1..64 octets UTF-8 |
| `key_id` | 0..64 octets UTF-8 |

---

## 13. Tests d'acceptation (v1)

### 13.1 Snapshot et digest

1. Même ensemble de zones déclaré dans un ordre différent => même payload canonique et même digest.
2. Modification d'un TTL / RDATA / réseau client / label / `allow-any` => digest différent.
3. Suppression d'une zone => digest différent ; snapshot vide valide.
4. Vue par défaut + plusieurs vues clients, réseaux IPv4/IPv6, `clients-file` résolu : aller-retour export/import sans perte de comportement de résolution.
5. Snapshot non canonique (ordre non trié, réseau dupliqué, type inconnu, longueur incohérente, magic/schéma invalide) => rejet `SNAPSHOT_INVALID`.
6. Les métadonnées (`version`, `generated_at`) ne modifient pas le digest.

### 13.2 Protocole et sécurité

1. Session complète en mode `ip`, `key` + clair, `key` + chiffré, `both` + chiffré.
2. Mauvaise clé / mauvaise preuve / preuve altérée => `AUTH_FAILED`, aucun snapshot appliqué.
3. IP source hors `allowed-masters` en mode `ip`/`both` => `FORBIDDEN_PEER`.
4. Rejeu d'une trame de session ou `seq` inattendu => rejet, fermeture.
5. Trame altérée (bit flip dans header/body/tag) => rejet en mode `key`/`both` (HMAC ou GCM).
6. Mode `security`/`encrypt`/`key_id` différents entre les deux côtés => `SECURITY_MISMATCH`.
7. Deuxième session concurrente => `BUSY`.
8. Requête QTYPE 65280 en UDP => ignorée ; serveur non configuré en slave => `REFUSED`.
9. Requête de réplication non comptée comme requête DNS normale, non logguée comme requête cliente, non forwardée.

### 13.3 Synchronisation de bout en bout

1. Esclave vide, maître avec zones => transfert complet, `COMMIT_OK`, zones servies par l'esclave.
2. Aucun changement => handshake `SYNC_STATE`/`UP_TO_DATE`, aucun `CHUNK`.
3. Modification d'une zone sur le maître + reload => après le délai de propagation, snapshot complet, nouvelle version, digest mis à jour.
4. Suppression d'une zone sur le maître => elle disparaît de l'esclave ; snapshot vide => toutes les zones statiques répliquées disparaissent.
5. Maître redémarré avec une config plus ancienne => l'esclave revient à l'ancien contenu ; version maître éventuellement inférieure acceptée si le digest diffère.
6. Plusieurs modifications dans la fenêtre de délai => un seul snapshot publié/envoyé après le délai.
7. Modification détectée puis annulée avant publication => pas de nouvelle version ni de transfert.
8. Esclave injoignable lors d'une propagation => échec loggué ; au tick `verify-minutes` suivant ou après redémarrage de l'esclave, le snapshot est transféré.
9. Changement détecté pendant un transfert vers un esclave => snapshot en cours reste cohérent ; le cycle suivant transfère le nouveau snapshot.
10. Chunk manquant/hors ordre/offset invalide => `CHUNK_OUT_OF_ORDER`, ancien snapshot conservé.
11. Digest du payload reçu différent => `DIGEST_MISMATCH`, ancien snapshot conservé.
12. Coupure TCP en plein transfert ou avant `COMMIT` => staging jeté, ancien snapshot conservé, retry ultérieur réussi.
13. Échec d'écriture disque au `COMMIT` => `IO_ERROR`, ancien snapshot conservé en mémoire et sur disque.
14. Redémarrage de l'esclave sans maître joignable => dernier snapshot persistant chargé et servi ; zones DNSBL locales intactes.
15. Crash pendant l'écriture du fichier snapshot => au redémarrage, ancien fichier valide ou nouveau fichier valide, jamais un fichier partiel.
16. Esclave avec déclaration locale `[zone "..."]` + réplication activée => erreur de configuration explicite au démarrage.
17. `verify-minutes=0` => pas de session périodique, sessions au démarrage et sur changement publié uniquement.
18. `propagate-delay-minutes=0` => propagation immédiate après changement publié.
19. Requêtes DNS normales (UDP et TCP) servies sans interruption pendant un transfert de snapshot.
20. Snapshot dépassant `max-snapshot-bytes` => `SNAPSHOT_TOO_LARGE`, aucun impact sur l'ancien snapshot.

---

## 14. Évolutions futures (hors v1)

- Compression du snapshot (`compression` déjà réservé dans `SNAPSHOT_BEGIN`).
- Transfert incrémental par zone avec manifeste par zone, si le volume/fréquence des changements le justifie.
- Reprise d'un transfert interrompu.
- Plusieurs clés actives / rotation automatique par `key-id`.
- Vue de statut / commande d'administration (dernière synchro par esclave, forcer une vérification).
- Éventuellement réplication de métadonnées de zones DNSBL si le besoin apparaît, sans mélanger avec les réglages locaux.
