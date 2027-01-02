# Détection dans le trafic chiffré — laboratoire

Captures : train_a, train_b, train_c ; seuil du modèle : 0.5. Chaque capture est testée avec un modèle entraîné sur les autres.

## Résultats par flux (évaluation capture par capture)

| Méthode | Précision | Rappel | F1 | Faux positifs (FPR) | AUC |
|---|---|---|---|---|---|
| conn | 1.000 | 1.000 | 1.000 | 0.0015 | 1.000 |
| conn+window | 1.000 | 1.000 | 1.000 | 0.0000 | 1.000 |
| conn+window+tls | 1.000 | 1.000 | 1.000 | 0.0015 | 1.000 |
| règles seules | 1.000 | 0.973 | 0.986 | 0.0000 | — |

## Rappel par attaque

| Méthode | https_bruteforce | port_scan | tls_beacon | tls_flood |
|---|---|---|---|---|
| conn | 1.00 | 1.00 | 0.90 | 1.00 |
| conn+window | 1.00 | 1.00 | 1.00 | 1.00 |
| conn+window+tls | 1.00 | 1.00 | 1.00 | 1.00 |
| règles seules | 0.89 | 0.99 | 0.64 | 0.98 |

## Trafic normal réel (hors laboratoire)

279 flux de /root/zeek-logs. Entraînement avec 620 flux réels normaux de lab/captures/zeek/real_1, lab/captures/zeek/real_2 (poids 5). Aucune attaque n'y est connue ; tout flux signalé est une fausse alerte probable.

| Méthode | Flux signalés | Taux |
|---|---|---|
| conn | 0 | 0.00% |
| conn+window | 0 | 0.00% |
| conn+window+tls | 0 | 0.00% |
| règles seules | 0 | 0.00% |

## À lire avec prudence

- Les attaques viennent de scripts écrits pour ce laboratoire : le modèle apprend ces scripts, pas des malwares réels.
- Le trafic normal du laboratoire est simple (une application, un générateur). Le taux de faux positifs réel se lit dans la section « Trafic normal réel ».
- En TLS 1.3 le certificat est chiffré : les variables TLS utilisées sont la version, la suite de chiffrement, la courbe, le SNI, la reprise de session et l'ALPN.
