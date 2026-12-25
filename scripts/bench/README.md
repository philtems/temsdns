# Tests de charge DNS

Deux modes sont disponibles dans ce répertoire :

- `run_loadtest.sh` utilise `dnsperf` s'il est installé sur la machine, sinon il
  bascule automatiquement sur `loadtest.py` ;
- `loadtest.py` est un générateur de charge UDP autonome, sans dépendance
  externe (Python 3 standard uniquement).

## Exemples

```bash
# 10 secondes, 16 clients concurrents sur un domaine local/caché
scripts/bench/run_loadtest.sh 127.0.0.1 53 example.test 10 16

# Forcer des requêtes différentes pour mesurer le forwarding/cache miss
python3 scripts/bench/loadtest.py \
    --server 127.0.0.1 --port 53 --domain remote.test \
    --random-subdomains --duration 10 --concurrency 16

# Sortie JSON exploitable par un outil de suivi
python3 scripts/bench/loadtest.py --domain example.test --duration 5 --json
```

Le script Python affiche le nombre de requêtes, le QPS, les codes de réponse
DNS, les timeouts et les percentiles de latence (`p50`, `p95`, `p99`).

Pendant le test, les statistiques internes du serveur sont journalisées à
l'intervalle `stats-interval` configuré (`Stats: queries=... cache_hits=...`).
