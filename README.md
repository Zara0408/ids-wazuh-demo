# ids-wazuh-demo

*Research prototype: ML detection of malicious network flows, with alerts sent to a
Wazuh SIEM. Results are reported on unseen captures, including the weak ones.*

Démo issue d'un mémoire de Master en sécurité des réseaux (ESGIC, Bamako, 2026).
Elle prend des flux réseau Zeek (`conn.log`), les note avec un modèle XGBoost entraîné
sur IoT-23, puis écrit les alertes en JSON pour qu'un agent Wazuh les remonte dans le
SIEM (règles personnalisées, niveaux de sévérité, corrélation par IP source).

## Ce que le projet est, et n'est pas

- **Est** : un prototype de recherche reproductible, de bout en bout, avec des chiffres
  recalculables (`scripts/evaluate.py`).
- **N'est pas** un IDS prêt pour la production. Sur des captures jamais vues, il génère
  **33,7 % de faux positifs** et un F1 de 0,42. Voir [results/RESULTS.md](results/RESULTS.md).
- **N'analyse pas** le TLS : les variables viennent de Zeek `conn.log` (ports, durée,
  octets, paquets, état de connexion), sans JA3 ni certificat.

## Test en 5 minutes (Windows, macOS, Linux)

```bash
python -m venv .venv
# Windows : .\.venv\Scripts\Activate.ps1      macOS/Linux : source .venv/bin/activate
pip install -r requirements.txt
pytest -q                  # attendu : 3 passed
python scripts/demo.py     # attendu : 49943 flux scorés -> 15590 alertes
```

Résultat attendu de la démo (captures jamais vues à l'entraînement) : détection variable selon
la capture (0 % à 50 %), avec 99,9 % de fausses alertes sur la capture 35-1. Voir
[results/demo_run.txt](results/demo_run.txt). Guide détaillé pour Windows :
[docs/GUIDE_WINDOWS.md](docs/GUIDE_WINDOWS.md) ; pour Kali : [docs/GUIDE_KALI.md](docs/GUIDE_KALI.md).

## Démarrage rapide

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest -q                                 # 3 tests
python scripts/evaluate.py                # recalcule le tableau de résultats
python scripts/replay.py --output ./alerts.json --limit 500 --rate 0
```

Chaque ligne de `alerts.json` ressemble à :

```json
{"ids":{"model":"xgboost-iot23","score":0.9999,"severity":"HIGH","verdict":"MALICIOUS",
"src_ip":"192.168.1.200","dst_ip":"105.152.124.138","dst_port":"23", "...":"..."},
"timestamp":"2026-12-28T00:33:21+00:00"}
```

Sévérité : LOW (score < 0,7), MEDIUM (0,7 à 0,9), HIGH (≥ 0,9). Seuil d'alerte : 0,5.

## Brancher sur Wazuh

1. Sur la machine qui exécute `replay.py`, installer un agent Wazuh (ou utiliser le manager).
2. Ajouter `wazuh/ossec_localfile.xml` dans `ossec.conf`, puis lancer
   `replay.py` avec `--output /var/log/ids-demo/alerts.json`.
3. Sur le manager, copier `wazuh/ids_demo_rules.xml` dans `/var/ossec/etc/rules/`
   et redémarrer : `systemctl restart wazuh-manager`.
4. Vérifier une ligne avec `/var/ossec/bin/wazuh-logtest` : les règles 100100 à 100103
   doivent se déclencher. Les alertes apparaissent ensuite dans Kibana / Wazuh Dashboard.

Les règles n'ont pas été testées contre un manager Wazuh réel dans cet environnement ;
le décodage JSON et les tests de règles sont à valider avec `wazuh-logtest` (étape 4).

## Contenu

| Dossier | Rôle |
|---|---|
| `src/idsdemo/` | chargement des flux, scoring, sévérité |
| `scripts/replay.py` | rejoue des flux et écrit les alertes JSON |
| `scripts/evaluate.py` | recalcule les métriques, dont le test de fuite |
| `wazuh/` | règles personnalisées et bloc `localfile` |
| `models/` | XGBoost et préprocesseur entraînés (scikit-learn 1.6.1, xgboost 3.4.1) |
| `data/` | échantillon stratifié IoT-23 (228 589 flux) |
| `results/` | résultats vérifiés |
| `tests/` | tests automatiques |

## Limites connues

- Généralisation faible entre captures IoT-23 (voir résultats).
- Détection de familles inconnues (Isolation Forest) quasi nulle.
- Rejeu de flux, pas de capture en direct : aucun test sur réseau réel à ce stade.
  Tout test sur un réseau (école, entreprise) exige une autorisation écrite préalable.
- Le Random Forest de référence du mémoire n'est pas inclus (11 Mo) ; la démo utilise XGBoost.

## Données et licence

Échantillon issu d'[IoT-23](https://www.stratosphereips.org/datasets-iot23) (Stratosphere
Laboratory, CC BY 4.0). Ajouter un fichier `LICENSE` (MIT recommandé) avant publication.
