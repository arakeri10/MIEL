# Contrat d'interface — Pipeline ↔ Module d'enrichissement CTI

**Version :** 0.1  
**Responsables :** Pipeline/Extraction ↔ CTI/Enrichissement  
**Objectif :** découpler l'enrichissement du format Cowrie et définir une interface commune pour AbuseIPDB, VirusTotal et de futurs fournisseurs.

---

## 1. Principe

Le module CTI ne reçoit pas de logs Cowrie bruts.

Il reçoit des **observables normalisés**.

```text
Cowrie
  ↓
Pipeline / Extraction
  ↓
Observable normalisé
  ↓
Enrichissement CTI
  ↓
Résultat normalisé
```

Cela permet de réutiliser le même module avec une future source telle que Dionaea.

---

## 2. Types d'observables supportés

MVP :

```text
ip
url
sha256
```

Exemple de requête logique :

```json
{
  "observable_id": 123,
  "type": "ip",
  "value": "203.0.113.10",
  "priority": "normal"
}
```

---

## 3. Règles de routage

### AbuseIPDB

Utilisé principalement pour :

```text
IP
```

### VirusTotal

Utilisé pour :

```text
SHA-256
URL
IP selon disponibilité du quota
```

La politique exacte de priorité doit être configurable.

---

## 4. Réponse normalisée

Les fournisseurs externes ont des formats différents.  
Le module CTI doit renvoyer au reste de MIEL une structure commune.

Exemple :

```json
{
  "observable_id": 123,
  "provider": "abuseipdb",
  "status": "enriched",
  "requested_at": "2026-10-08T10:00:00Z",
  "completed_at": "2026-10-08T10:00:01Z",
  "data": {
    "score": 82
  },
  "error": null,
  "cache_hit": false
}
```

Exemple VirusTotal :

```json
{
  "observable_id": 456,
  "provider": "virustotal",
  "status": "enriched",
  "data": {
    "malicious": 4,
    "suspicious": 1,
    "harmless": 60
  },
  "error": null,
  "cache_hit": false
}
```

---

## 5. États obligatoires

Un enrichissement possède exactement un état courant parmi :

```text
pending
enriched
not_found
quota_reached
error
```

### États finaux

Dans la logique du projet, sont considérés comme finaux :

```text
enriched
not_found
```

Les autres états peuvent nécessiter une nouvelle tentative.

---

## 6. Cache

Avant tout appel externe :

```text
1. rechercher un résultat encore valide en cache ;
2. si présent → le réutiliser ;
3. sinon → appeler le fournisseur.
```

Le cache doit éviter de consommer inutilement les quotas gratuits.

Le TTL est configurable par fournisseur et par type d'observable.

Exemple de variables :

```env
ABUSEIPDB_CACHE_TTL_HOURS=24
VT_CACHE_TTL_HOURS=24
```

---

## 7. Quotas

Un dépassement de quota ne doit jamais bloquer la collecte Cowrie.

Comportement attendu :

```text
quota atteint
  ↓
status = quota_reached
  ↓
observable conservé
  ↓
nouvelle tentative ultérieure
```

Les observables doivent pouvoir être priorisés.

Priorité indicative :

```text
1. SHA-256 / URL
2. IP nouvelles ou suspectes
3. IP déjà vues / faible priorité
```

La politique exacte appartient au responsable CTI.

---

## 8. Timeouts et erreurs

Tout appel API doit avoir un timeout explicite.

Exemple de configuration :

```env
ENRICHMENT_TIMEOUT_SECONDS=10
```

Cas à gérer :

```text
timeout
erreur DNS
HTTP 401/403
HTTP 404
HTTP 429
HTTP 5xx
réponse invalide
```

Aucune de ces erreurs ne doit faire tomber le pipeline principal.

---

## 9. Retry

Les erreurs temporaires doivent être rejouables.

Stratégie recommandée :

```text
retry avec délai croissant
nombre maximal de tentatives configurable
```

Exemple :

```env
ENRICHMENT_MAX_RETRIES=5
```

Une erreur permanente doit être distinguée d'une erreur temporaire.

---

## 10. Secrets

Variables minimales :

```env
VT_API_KEY=...
ABUSEIPDB_API_KEY=...
```

Règles :

- jamais commitées ;
- jamais imprimées dans les logs ;
- fournies au runtime par l'environnement ;
- `.env.example` contient uniquement des placeholders.

---

## 11. Qualification

Après enrichissement, un observable peut être évalué par les règles MIEL.

Exemple logique :

```text
AbuseIPDB score >= seuil
OU
VirusTotal malicious >= seuil
→ classification = malicious
```

Les seuils doivent être configurables et non codés en dur.

Chaque résultat doit conserver :

```text
rule_id
rule_version
reason
qualified_at
```

Exemple :

```json
{
  "classification": "malicious",
  "rule_id": "IP-MAL-01",
  "rule_version": "1.0",
  "reason": "AbuseIPDB score >= 75",
  "qualified_at": "2026-10-08T10:02:00Z"
}
```

---

## 12. Découplage du fournisseur

Le reste du pipeline ne doit pas dépendre directement des réponses JSON de VirusTotal ou AbuseIPDB.

Interface logique recommandée :

```text
Provider
 ├── enrich(observable)
 ├── supports(type)
 └── normalize(response)
```

Implémentations :

```text
AbuseIPDBProvider
VirusTotalProvider
```

Cette structure facilite l'ajout futur de :

```text
ThreatFox
URLhaus
GreyNoise
MISP
```

sans modifier tout le pipeline.

---

## 13. Journalisation

Le module CTI doit journaliser :

```text
provider
observable_id
status
latency
cache_hit
retry_count
error_code
```

Ne jamais journaliser :

```text
clé API complète
mot de passe
secret
```

---

## 14. Critères d'acceptation

- IP enrichie via AbuseIPDB ;
- SHA-256 enrichi via VirusTotal ;
- URL enrichie via VirusTotal ;
- résultat normalisé indépendamment du fournisseur ;
- cache fonctionnel ;
- quota simulé sans blocage du pipeline ;
- timeout simulé ;
- retry fonctionnel ;
- secret absent détecté proprement ;
- qualification traçable et versionnée.
