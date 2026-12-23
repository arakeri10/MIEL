# MIEL — Analyse RGPD (ENF-24)

Analyse courte du traitement de données personnelles réalisé par le honeypot MIEL
(projet étudiant). Elle s'appuie sur l'existant : cahier des charges (`docs/cahier-des-charges.md`,
ENF-01, ENF-07, EF-04, EF-08, §5), `docs/CONTEXTE.md` §7, schéma `postgres/migrations/`,
clients CTI `app/enrichment/API/`.

## 1. Finalité

Finalité unique et limitée : **sécurité informatique et pédagogie**. On observe les attaques
automatisées visant les services SSH/Telnet leurres, on extrait des indicateurs de
compromission (IoCs) et on produit des statistiques pour le projet. Aucune autre exploitation
n'est faite : pas de profilage, pas de prospection, pas de revente, pas de réutilisation des
identifiants capturés (CdC §5). Le système reste strictement passif vis-à-vis des attaquants
(CdC ENF-07). Le filtrage sortant (section 5) empêche toute utilisation comme rebond.

Base légale envisagée : intérêt légitime (art. 6.1.f), puisqu'il s'agit de sécurité des réseaux
(considérant 49). L'information individuelle des personnes concernées, des attaquants identifiés
par leur seule adresse IP, est impossible ou exige des efforts disproportionnés (art. 14.5.b).

## 2. Données collectées et minimisation

| Donnée | Où | Caractère personnel |
|---|---|---|
| IP et port source, version du client SSH, horodatages | `sessions`, `events` | IP = donnée personnelle indirecte |
| Identifiants et mots de passe tentés, commandes saisies | `events.raw_event`, `behavioral_artifacts` | possible (mots de passe réels réutilisés) |
| Observables : IP, URL, SHA-256 | `observables` | IP uniquement |
| Réputation CTI (score, pays, détections) | `enrichments`, `qualifications` | rattachée à une IP |
| Fichiers déposés (payloads) | volume `cowrie-downloads` (quarantaine) | non, en principe |

Mesures de minimisation en place :

- Seules des données techniques sont collectées : aucun nom, e-mail ou identité civile n'est recherché ni rapproché.
- Les mots de passe sont masqués à l'affichage (`mask_secret()`, migration 001). Grafana n'expose que la forme masquée (CdC EF-08) via des vues en lecture seule `grafana_*`, avec un rôle `miel_grafana` en lecture seule.
- Grafana n'écoute que sur `127.0.0.1:3000`, accès anonyme et inscription désactivés. PostgreSQL n'est publié sur aucun port de l'hôte.
- Les payloads restent en quarantaine dans la DMZ : jamais exécutés, analysés uniquement par empreinte (CdC EF-04), le volume n'est pas monté dans le pipeline.

## 3. Pas de diffusion nominative

Les résultats ne sortent de l'équipe que sous forme agrégée (statistiques, IoCs qualifiés) :
dashboard non public, rapport journalier à usage interne (équipe, encadrants). Aucune donnée
n'est publiée en rapport avec une personne identifiée. Un partage futur d'IoCs (phase 2 :
MISP/STIX) devra faire l'objet d'une nouvelle analyse avant mise en œuvre.

## 4. Tiers destinataires : AbuseIPDB et VirusTotal

Seuls des **identifiants d'observables** sont transmis, par requêtes HTTPS GET :

- AbuseIPDB : `GET /api/v2/check?ipAddress=<IP>` (`app/enrichment/API/abuseipdb.py`) ;
- VirusTotal : `GET /api/v3/...` sur une IP, une URL ou une empreinte SHA-256 (`app/enrichment/API/virustotal.py`).

**Jamais de payload** : aucun fichier n'est envoyé (pas d'upload, analyse par empreinte
uniquement, EF-13 de la grille de suivi / EF-04 du CdC), ni de mot de passe ou de commande. Les
conditions d'utilisation des comptes gratuits sont respectées (quotas, cache,
`docs/enrichment-api.md`). Au niveau réseau (ENF-05), le conteneur pipeline ne peut joindre que
ces deux API (`/etc/nftables/miel-egress.nft`).

## 5. Sécurité du traitement (rappel)

- Isolation en zones DMZ et analyse (CdC ENF-01).
- Flux sortants filtrés par une table nftables `inet miel_egress`, persistée par `miel-egress.service` :
  - Cowrie (DMZ) n'a aucun accès direct à Internet (anti-rebond) ;
  - le backend n'a que le DNS et le HTTPS vers les API CTI.
- Secrets hors du code (`.env`, non versionné).

## 6. Durée de conservation et purge automatique

- Politique configurable : `RETENTION_JOURS` dans `.env` (défaut et valeur actuelle : **90 jours**).
- Purge automatique : `/etc/cron.d/miel-purge`, chaque jour à 03:30, exécute `scripts/purge_retention.py --execute`, journalisé dans `logs/purge.log`.
  - Données supprimées : les sessions dont la dernière activité, et chacun des événements, ont plus de N jours, avec leurs événements, liens observables et artefacts (dont les mots de passe tentés).
  - L'âge retenu est celui de l'attaque, pas la date d'insertion en base.
  - Simulation : `sudo python3 scripts/purge_retention.py --dry-run`.
- Les IoCs et agrégats (`observables`, `qualifications`, `enrichments`) sont conservés pour la phase 2, comme le prévoient le CdC §5 et CONTEXTE.md §7.
- Ce dispositif respecte la contrainte du CdC §5 (journaux bruts purgés au plus tard 90 jours après la soutenance du 17/12/2026) et va plus loin : la rétention glissante de 90 jours s'applique dès maintenant.

## 7. Purges déjà effectuées

Le 09/12/2026, des données sans rapport avec la finalité ont été supprimées de la base :

- les IP locales ;
- les IP de documentation RFC 5737 utilisées en test ;
- une IP de VPN ;
- une session de test.

Avant chaque purge, un dump a été réalisé. Ces dumps sont conservés dans `backups/`
(`miel-db-AVANT-purge-*-20261209-*.dump`), avec des sauvegardes de base et de journaux du même jour.

## 8. Points ouverts

- La purge automatique ne couvre que la base. Restent hors de son périmètre :
  - les journaux bruts Cowrie (volume `cowrie-logs`, fichiers tournés) ;
  - les payloads (`cowrie-downloads`) ;
  - les dumps de `backups/`, y compris ceux d'avant purge, qui contiennent encore les données purgées ;
  - les exports de `logs-export/` (non ignoré par `.gitignore` : à ne pas versionner).

  Ces éléments doivent être supprimés au plus tard le 17/03/2027 (CdC §5), ou intégrés à une purge équivalente.
- La conservation sans limite des IoCs (adresses IP) est justifiée par la phase 2. Elle devra être bornée lorsque la phase 2 sera définie.
