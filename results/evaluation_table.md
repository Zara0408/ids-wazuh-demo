| Configuration | Accuracy | Précision | Rappel | F1 | ROC-AUC | FPR |
|---|---|---|---|---|---|---|
| Modèle pré-entraîné, 4 captures jamais vues | 0.4092 | 0.6794 | 0.3018 | 0.4179 | 0.6607 | 0.3367 |
| Réentraîné, découpage PAR CAPTURE | 0.5012 | 0.7524 | 0.4327 | 0.5494 | 0.7845 | 0.3367 |
| Réentraîné, découpage ALÉATOIRE (fuite) | 0.9912 | 0.9987 | 0.9881 | 0.9934 | 0.9997 | 0.0025 |
| Réentraîné, découpage TEMPOREL dans chaque capture (attaques connues) | 0.9284 | 0.9102 | 0.9866 | 0.9469 | 0.9960 | 0.1783 |
