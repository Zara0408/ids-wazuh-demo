# Résultats vérifiés

Tous les chiffres ci-dessous ont été **recalculés** à partir des fichiers du projet
(`scripts/evaluate.py`) ou lus dans les fichiers de résultats d'origine. Aucun chiffre
n'est repris de mémoire ou d'une présentation.

## IoT-23 : détection binaire (flux Zeek conn.log, sans métadonnées TLS)

Test sur 4 captures **jamais vues** à l'entraînement (35-1, 36-1, 7-1, 8-1 ; 49 943 flux).

| Configuration | Accuracy | Précision | Rappel | F1 | ROC-AUC | Faux positifs |
|---|---|---|---|---|---|---|
| Random Forest (résultats d'origine, `final_test_metrics.csv`) | 0,576 | 0,791 | 0,540 | 0,642 | 0,659 | 33,7 % |
| XGBoost pré-entraîné (ce dépôt) | 0,409 | 0,679 | 0,302 | 0,418 | 0,661 | 33,7 % |
| XGBoost réentraîné, découpage par capture | 0,501 | 0,752 | 0,433 | 0,549 | 0,785 | 33,7 % |
| XGBoost réentraîné, découpage **aléatoire** | 0,991 | 0,999 | 0,988 | 0,993 | 0,9997 | 0,25 % |

| XGBoost réentraîné, découpage **temporel dans chaque capture** (attaques connues) | 0,928 | 0,910 | 0,987 | 0,947 | 0,996 | 17,8 % |

**Attaques connues.** Quand le modèle a déjà vu l'environnement et la famille d'attaque
(70 % premiers flux de chaque capture pour l'entraînement, 30 % suivants pour le test), il
détecte 98,7 % des flux malveillants. Les faux positifs viennent surtout de la capture 7-1
(96 %) ; les autres captures sont à 0-2 %. Réserve : les flux voisins d'une même capture se
ressemblent beaucoup, donc ce score est optimiste. Il décrit un IDS entraîné sur le trafic du
réseau où il est déployé, pas un IDS généraliste.

**Lecture.** Le découpage aléatoire mélange des flux de la même capture entre
entraînement et test. Le modèle reconnaît alors la capture plutôt que l'attaque, et les
scores paraissent excellents. Dès que le test porte sur des captures jamais vues, le F1
tombe à 0,42-0,64. C'est le chiffre qui compte pour un déploiement réel.

## IoT-23 : détection de familles inconnues (Isolation Forest, open-set V2)

Accuracy 0,628 ; rappel des inconnus 0,107 ; F1 inconnus 0,187 ; ROC-AUC 0,500.
Rappel par famille : Okiru 0,0 ; DDoS 0,214. Le modèle ne détecte pas les familles
inconnues de façon utile pour l'instant.

## CESNET (classification d'applications, pas détection d'intrusion)

| Jeu | Tâche | Résultat |
|---|---|---|
| CESNET-TLS XS (15 applications) | classification | RF acc 0,776 / F1-macro 0,782 |
| CESNET-TLS-172, test temporel M10-M12 | classification | acc 0,892 / F1-macro 0,848 |
| CESNET-QUIC22 (20 classes) | classification | XGBoost acc 0,59 / F1-macro 0,45 |

Ces expériences montrent qu'on distingue des applications à partir de métadonnées de
flux chiffrés. Elles ne mesurent pas la détection d'attaques.

## Intégration SIEM

Chaîne documentée dans le mémoire : Zeek → Kafka → Flask → Wazuh 4.5 → Elasticsearch →
Kibana ; 49 943 alertes exportées ; latence bout en bout 902 ms. L'export est statique,
pas du temps réel. Ce dépôt reproduit la dernière étape (alertes JSON → Wazuh) par
rejeu de flux.

## À ne pas citer

- F1 0,9961 / 97,9 % sur IoT-23 : correspond à un découpage aléatoire, pas à des
  captures inconnues.
- Les chiffres « -78 % de faux positifs », « 53 % → 87 % de rappel zéro-day » et
  « < 2 ms » n'ont pas de source dans les fichiers de résultats.
- `open_set_metrics.json` (V1) : ROC-AUC 0,9994 avec rappel 0,16, incohérent.
