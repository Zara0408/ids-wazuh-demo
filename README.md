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
- **Le modèle IoT-23 n'analyse pas** le TLS : ses variables viennent de Zeek `conn.log`
  (ports, durée, octets, paquets, état de connexion). Le module « trafic chiffré » ajouté
  ensuite (ci-dessous) lit aussi `ssl.log` ; il est décrit avec ses limites.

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

Testé de bout en bout sur **Wazuh 4.14 en Docker** (Kali Linux). Procédure complète :
[docs/GUIDE_WAZUH_DOCKER.md](docs/GUIDE_WAZUH_DOCKER.md).

En résumé : copier `wazuh/ids_demo_rules.xml` dans `/var/ossec/etc/rules/` du manager, y
ajouter le bloc de `wazuh/ossec_localfile.xml` dans `ossec.conf`, redémarrer, puis rejouer
des flux avec `scripts/replay.py`. Les règles 100100 à 100103 doivent se déclencher.

**Résultat vérifié** : après le rejeu de flux IoT-23, le tableau de bord (Threat Hunting,
recherche `rule.groups: ids_demo`) affiche 162 alertes IDS. Les règles 100102 (flux
probablement malveillant, niveau 10) et 100103 (plus de 20 flux HIGH en 60 s depuis la même
IP source, niveau 12) se déclenchent sur un vrai manager.

![Alertes ids_demo dans le tableau de bord Wazuh](docs/img/wazuh-alertes-ids-demo.png)

Ce test rejoue des captures enregistrées : ce n'est pas du trafic en direct.

## Trafic réel avec Zeek

`scripts/live_zeek.py` lit le `conn.log` JSON de Zeek (capture en direct ou fichier pcap),
score chaque connexion et écrit les mêmes alertes pour Wazuh. Il est testé sur un `conn.log`
simulé ; le test sur la vraie sortie de Zeek est décrit dans
[docs/GUIDE_ZEEK_LIVE.md](docs/GUIDE_ZEEK_LIVE.md).

## Trafic chiffré : attaques connues (laboratoire)

Le mémoire classe des applications dans du trafic TLS/QUIC (CESNET) et détecte des botnets
sur IoT-23 sans champs TLS. Ce module ajoute la pièce manquante : détecter des **attaques
connues cachées dans du HTTPS**, avec Zeek `conn.log` + `ssl.log`.

- Un laboratoire Docker **isolé** (`lab/`, réseau 172.28.0.0/24) : serveur web HTTPS, faux
  serveur de commande, trafic normal, et quatre attaques : balise C2 en HTTPS, rafale de
  poignées de main TLS, force brute sur une page de connexion HTTPS, balayage de ports.
  Les scripts d'attaque refusent toute cible hors du laboratoire.
- Des **règles** sur les métadonnées (régularité des intervalles, débit de connexions,
  ports distincts) et un **Random Forest** qui ajoute les champs TLS (version, suite de
  chiffrement, courbe, SNI, reprise de session, ALPN) et des fenêtres glissantes.
- Évaluation capture par capture (jamais de découpage au hasard) et comparaison de trois
  jeux de variables : `conn`, `conn+window`, `conn+window+tls`.
- Alertes dans Wazuh via les règles 100110 à 100123.

**Résultats mesurés** (détail : [results/LAB_TLS.md](results/LAB_TLS.md)).

| Mesure | Résultat |
|---|---|
| Trois captures du laboratoire, chacune testée avec un modèle entraîné sur les deux autres | F1 = 1,000 pour les trois jeux de variables ; faux positifs 0,00 à 0,15 % |
| Règles seules, mêmes captures | rappel 0,973 ; balise C2 seulement 0,64 |
| Trafic normal réel (279 connexions d'une navigation), modèle entraîné sur le laboratoire seul | **67 % de fausses alertes** pour le Random Forest, 0 % pour les règles |
| Même test, modèle entraîné en y ajoutant 620 flux normaux réels d'autres navigations | 0 fausse alerte sur 279 |
| Démo en direct (Zeek sur le laboratoire → détecteur → Wazuh) | 6 477 flux, 10 397 alertes, toutes issues de l'attaquant ; 0 alerte sur les 109 requêtes normales ; les 10 397 alertes sont visibles dans Wazuh |

**À lire avec prudence.**
- Les attaques sont des scripts écrits pour ce laboratoire. Un F1 de 1,000 dit que le modèle
  les reconnaît, pas qu'il reconnaîtrait un malware réel. Aucun malware réel n'a été testé.
- Les variables de connexion seules (`conn`) obtiennent déjà 1,000 : dans ce laboratoire, les
  champs TLS (version, suite de chiffrement, SNI…) n'apportent pas de gain mesurable.
- Le premier test sur du trafic réel a échoué (67 % de fausses alertes) : un modèle entraîné
  sur un trafic normal trop simple prend tout ce qui est nouveau pour une attaque. Il faut
  entraîner avec le trafic normal du réseau visé ; les 0 % ci-dessus viennent d'une seule
  machine et de 279 connexions, un échantillon petit.
- Le modèle publié n'est pas inclus : il est entraîné avec une navigation privée. Les règles,
  elles, ne dépendent pas de ces données.

## Contenu

| Dossier | Rôle |
|---|---|
| `src/idsdemo/` | chargement des flux, scoring, sévérité ; `tls_features.py` et `tls_detect.py` pour le trafic chiffré |
| `scripts/replay.py` | rejoue des flux et écrit les alertes JSON |
| `scripts/live_zeek.py` | score en continu le `conn.log` JSON de Zeek |
| `scripts/evaluate.py` | recalcule les métriques, dont le test de fuite |
| `scripts/live_tls.py` | règles + modèle sur `conn.log` et `ssl.log` de Zeek, alertes pour Wazuh |
| `scripts/build_tls_dataset.py`, `scripts/train_tls.py` | jeu de données du laboratoire, entraînement et rapport |
| `lab/` | laboratoire Docker isolé : serveurs, trafic normal, attaques, enregistrement des captures |
| `wazuh/` | règles personnalisées et bloc `localfile` |
| `models/` | XGBoost et préprocesseur IoT-23 entraînés (scikit-learn 1.6.1, xgboost 3.4.1) ; `tls_rf.joblib` est généré par `train_tls.py` et n'est pas publié |
| `data/` | échantillon stratifié IoT-23 (228 589 flux) |
| `results/` | résultats vérifiés |
| `tests/` | tests automatiques |

## Limites connues

- Généralisation faible entre captures IoT-23 (voir résultats).
- Détection de familles inconnues (Isolation Forest) quasi nulle.
- Démo par rejeu de flux ; le scoring de la sortie réelle de Zeek n'est pas encore validé. Aucun test sur réseau réel à ce stade.
  Tout test sur un réseau (école, entreprise) exige une autorisation écrite préalable.
- Le Random Forest de référence du mémoire n'est pas inclus (11 Mo) ; la démo IoT-23 utilise XGBoost.
- Module trafic chiffré : attaques écrites pour le laboratoire, aucun malware réel testé, un seul poste pour le trafic normal réel ; en
  TLS 1.3 le certificat est chiffré (non utilisé) ; les balises plus lentes qu'environ une
  minute ne sont pas vues par la fenêtre de 120 s ; QUIC n'est pas traité.

## Données et licence

Échantillon issu d'[IoT-23](https://www.stratosphereips.org/datasets-iot23) (Stratosphere
Laboratory, CC BY 4.0). Code sous licence MIT (voir [LICENSE](LICENSE)).
