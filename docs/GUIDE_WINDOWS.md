# Guide Windows : tester la démo, puis la publier sur GitHub

Durée : environ 20 minutes. Aucun accès administrateur n'est nécessaire, sauf pour installer Python et Git.

## 0. Ce qu'il faut installer (une seule fois)

1. **Python 3.10, 3.11, 3.12 ou 3.13** : https://www.python.org/downloads/
   Pendant l'installation, **coche « Add python.exe to PATH »**.
2. **Git pour Windows** : https://git-scm.com/download/win (laisse les options par défaut).
3. Ton compte GitHub (tu l'as déjà).

Vérifie dans PowerShell (menu Démarrer, tape « PowerShell ») :

```powershell
python --version
git --version
```

Si `python` ouvre le Microsoft Store, Python n'est pas dans le PATH : réinstalle-le en cochant la case.

## 1. Préparer le dossier

1. Clic droit sur `ids-wazuh-demo.zip`, puis « Extraire tout ».
2. Ouvre PowerShell dans le dossier extrait (clic droit dans le dossier, « Ouvrir dans le Terminal »).
   Le dossier doit contenir `README.md`, `src`, `scripts`, `models`, `data`.

```powershell
cd C:\Users\TON_NOM\Downloads\ids-wazuh-demo
```

## 2. Environnement Python

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Si Windows répond « l'exécution de scripts est désactivée », lance d'abord :

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

Le début de la ligne doit afficher `(.venv)`. Puis :

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Important : les modèles ont été entraînés avec scikit-learn 1.6.1 et xgboost 3.4.1.
Ne change pas ces versions, sinon le chargement peut échouer ou donner d'autres scores.

## 3. Vérifier que tout marche

```powershell
pytest -q
```

Résultat attendu : `3 passed`.

```powershell
python scripts/evaluate.py
```

Tu dois voir le tableau avec 4 lignes. Les valeurs attendues : modèle pré-entraîné F1 0,418 et faux positifs 0,3367 ; découpage aléatoire F1 0,993 ; découpage temporel F1 0,947.

```powershell
python scripts/demo.py
```

Résultat attendu : `49943 flux scorés -> 15590 alertes`, puis le tableau par capture.
Les alertes sont dans `results\demo_alerts.json`.

Pour générer un fichier d'alertes en direct, comme un flux continu :

```powershell
python scripts/replay.py --output alerts.json --limit 500 --rate 20
```

Sur Windows, **donne toujours `--output`** : la valeur par défaut `/var/log/...` n'existe que sous Linux.

## 4. Si ça ne marche pas

| Message | Cause | Solution |
|---|---|---|
| `python` introuvable | Python hors du PATH | Réinstaller en cochant « Add to PATH » |
| `running scripts is disabled` | Politique PowerShell | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` |
| Erreur à l'installation de xgboost ou pyarrow | Python trop récent ou trop ancien | Utiliser Python 3.11 ou 3.12 |
| `InconsistentVersionWarning` ou erreur au chargement | Mauvaise version de scikit-learn | `pip install scikit-learn==1.6.1` |
| `FileNotFoundError: models\...` | Mauvais dossier courant | `cd` dans le dossier qui contient `models` |
| `pytest` introuvable | Environnement non activé | Réactiver `.venv` |

## 5. Publier sur GitHub

1. Sur github.com : **New repository**, nom `ids-wazuh-demo`, public, **sans** README ni .gitignore.
2. Ajoute une licence : dans le dossier, crée un fichier `LICENSE` (texte MIT, modèle sur https://choosealicense.com/licenses/mit/ avec ton nom et l'année 2026).
3. Dans PowerShell, dans le dossier du projet (l'environnement n'a pas besoin d'être activé) :

```powershell
git config --global user.name "Fatoumata Dicko"
git config --global user.email "dickofanta82@gmail.com"
git init
git add .
git commit -m "Prototype IDS ML + Wazuh"
git branch -M main
git remote add origin https://github.com/TON_PSEUDO/ids-wazuh-demo.git
git push -u origin main
```

À la première commande `push`, une fenêtre du navigateur s'ouvre pour te connecter à GitHub.
Si Windows te demande un mot de passe, utilise un **Personal Access Token**
(GitHub, Settings, Developer settings, Personal access tokens, droit `repo`), pas ton mot de passe.

Vérifie ensuite la page du dépôt : le README doit s'afficher. Les fichiers de `models` (4 Mo) et
`data` (10 Mo) passent sans Git LFS, la limite GitHub étant de 100 Mo par fichier.

Le fichier `.gitignore` exclut `.venv` : ne le publie pas.

## 6. Wazuh (plus tard)

Wazuh ne tourne pas directement sous Windows. Il te faut une machine Linux avec environ 8 Go de RAM :
- une **machine virtuelle Ubuntu** (VirtualBox) avec 8 Go de RAM alloués, ou
- **WSL2** (Ubuntu) si ton PC a au moins 16 Go de RAM, ou
- un autre PC sous Ubuntu.

Ensuite, suis la section « Brancher sur Wazuh » du README. Les règles n'ont pas été testées
sur un vrai manager Wazuh : commence par `wazuh-logtest` avec une ligne de `results/demo_alerts.json`.

## 7. Avant un test sur un réseau réel

Obtiens une **autorisation écrite** du responsable du réseau. Commence en mode observation
(aucune action automatique). Les adresses IP sont des données personnelles : limite la durée
de conservation des journaux.
