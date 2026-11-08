# MIEL — partie base de données : démo de soutenance

Tout se lance depuis la **racine du dépôt** (là où est `docker-compose.yml`), avec Python 3.8+ et Docker. Aucune bibliothèque Python à installer.

## Avant la soutenance (5 min, à faire ce soir)

```bash
cp .env.example .env                       # puis remplacer les « changer_moi »
python database/miel_db.py start           # démarre la base, crée les tables
python database/miel_db.py test            # 13 tests SQL : doit finir par « tous les tests SQL passent »
python -m unittest database/tests/test_miel_db.py   # 11 tests de l'export/import : doit finir par « OK »
```

Ajouter `exports/` dans `.gitignore` : les CSV contiennent les mots de passe tentés en clair.

## Déroulé de la démo (≈ 3 min)

| Étape | Commande | Ce qu'on montre |
|---|---|---|
| 1 | `python database/miel_db.py start` | La base démarre et crée seule ses 7 tables, même si le volume Docker existait déjà. |
| 2 | `python database/miel_db.py demo` | 3 attaques fictives arrivent comme via le pipeline. On voit ce que Grafana lira : IP, tentatives avec **mots de passe masqués**, commandes. |
| 3 | `python database/miel_db.py demo` (encore) | Relancer n'ajoute rien : **aucun doublon** (idempotence). |
| 4 | `python database/miel_db.py export` | Un CSV par table + `manifest.json` (nombre de lignes, empreinte SHA-256). |
| 5 | `python database/miel_db.py roundtrip` | Export → base neuve → réimport → comparaison : toutes les tables et vues **IDENTIQUES**. |

## Phrases à dire

- « Le schéma est versionné par migrations. Au démarrage, le script applique celles qui manquent, et on peut le relancer sans risque. »
- « Grafana a un compte en lecture seule qui ne voit que des vues, et les mots de passe n'y apparaissent que masqués. »
- « L'import CSV est tout ou rien. Avant d'écrire, il vérifie l'empreinte des fichiers, les colonnes et la version du schéma. Après, il vérifie les clés et les compteurs. Si un contrôle échoue, la base reste exactement comme avant. »

## Pourquoi « le script ne créait aucune table »

`01_miel_init.sh` crée bien les tables, mais Docker ne lance les scripts de `/docker-entrypoint-initdb.d` **que si le volume de données est vide**. Si la base avait déjà été démarrée une fois (ou sans monter `database/migrations`), le script ne tournait jamais. `miel_db.py start` règle ça : il rejoue toujours l'init, qui saute les migrations déjà appliquées.

## Limites connues (à dire si on demande)

- L'export garde chaque table en mémoire : très bien pour quelques centaines de milliers de lignes, pas fait pour des millions.
- L'import exige le compte admin (`miel_admin`), une base cible avec les mêmes migrations, et une base vide (sinon `--replace`).
- Testé sous Linux avec `postgres:16` et Docker Compose v5. Pas testé sous Windows ou macOS.
