# Guide Kali Linux : tester la démo, publier sur GitHub, brancher Wazuh

Durée : environ 20 minutes pour la démo, 30 à 40 minutes de plus pour Wazuh.
Les commandes n'ont pas été testées sur un vrai Kali : si une erreur apparaît, note le message exact.

## 0. Récupérer le zip sur Kali

- **Navigateur de Kali** : télécharge `ids-wazuh-demo.zip` (dossier `~/Downloads`).
- **Kali en machine virtuelle** : glisse-dépose le fichier, ou utilise un dossier partagé, ou envoie-le toi par e-mail ou Drive.
- **Via GitHub** (après publication) : `git clone https://github.com/TON_PSEUDO/ids-wazuh-demo.git`

Vérifie la taille (environ 10 Mo) : `ls -la ~/Downloads/ids-wazuh-demo.zip`

## 1. Vérifier la machine

```bash
free -h        # Wazuh : environ 8 Go de RAM recommandés. La démo seule : 4 Go suffisent.
nproc          # 2 cœurs minimum, 4 recommandés pour Wazuh
df -h /        # 30 Go libres pour Wazuh
python3 --version   # 3.10 à 3.13
```

## 2. Préparer le projet

```bash
sudo apt update && sudo apt install -y python3-venv python3-pip git unzip
cd ~/Downloads
unzip ids-wazuh-demo.zip && cd ids-wazuh-demo
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Utilise toujours un `venv` : Kali refuse `pip install` en dehors (erreur « externally-managed-environment »).
Ne change pas scikit-learn 1.6.1 ni xgboost 3.4.1 : les modèles ont été entraînés avec ces versions.
À chaque nouveau terminal : `cd` dans le dossier puis `source .venv/bin/activate`.

## 3. Vérifier que la démo marche

```bash
pytest -q                  # attendu : 3 passed
python scripts/evaluate.py # tableau de résultats (4 lignes)
python scripts/demo.py     # attendu : 49943 flux scorés -> 15590 alertes
```

Les alertes sont dans `results/demo_alerts.json`.

## 4. Publier sur GitHub

1. Sur github.com : New repository, nom `ids-wazuh-demo`, public, sans README.
2. Crée un fichier `LICENSE` (MIT, https://choosealicense.com/licenses/mit/, avec ton nom et 2026).
3. Dans le dossier du projet :

```bash
git config --global user.name "Fatoumata Dicko"
git config --global user.email "dickofanta82@gmail.com"
git init
git add .
git commit -m "Prototype IDS ML + Wazuh"
git branch -M main
git remote add origin https://github.com/TON_PSEUDO/ids-wazuh-demo.git
git push -u origin main
```

Pour le mot de passe, GitHub exige un **Personal Access Token** (GitHub, Settings, Developer settings,
Personal access tokens, droit `repo`). Ton mot de passe de compte ne marche pas.
Le fichier `.gitignore` exclut déjà `.venv`.

## 5. Installer Wazuh sur le même Kali (si 8 Go de RAM)

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

Compte 10 à 20 minutes. À la fin, le script affiche l'utilisateur et le mot de passe du tableau de bord :
**note-les tout de suite**. Le tableau de bord est sur `https://localhost` (ignore l'avertissement de certificat).

Moins de 8 Go de RAM : ne l'installe pas ici. Reste sur les étapes 2 à 4, et monte Wazuh plus tard sur une VM Ubuntu.

## 6. Brancher la démo sur Wazuh

```bash
sudo mkdir -p /var/log/ids-demo
sudo cp wazuh/ids_demo_rules.xml /var/ossec/etc/rules/
sudo chown wazuh:wazuh /var/ossec/etc/rules/ids_demo_rules.xml
sudo nano /var/ossec/etc/ossec.conf
```

Dans `ossec.conf`, colle le contenu de `wazuh/ossec_localfile.xml` juste avant la balise finale `</ossec_config>`,
puis enregistre (Ctrl+O, Entrée, Ctrl+X). Ensuite :

```bash
sudo /var/ossec/bin/wazuh-analysisd -t      # vérifie la syntaxe : aucune erreur attendue
sudo systemctl restart wazuh-manager
python scripts/replay.py --output /tmp/a.json --limit 300 --rate 0
sudo cp /tmp/a.json /var/log/ids-demo/alerts.json
```

## 7. Vérifier que les règles se déclenchent

```bash
head -1 /tmp/a.json | sudo /var/ossec/bin/wazuh-logtest
```

Tu dois voir une règle `100100`, `100101` ou `100102`. Dans le tableau de bord Wazuh, ouvre la section
des événements (Threat Hunting) et recherche `ids_demo` ou `rule.id:100102`.

Pour une démo en direct, avec des alertes qui arrivent au fil de l'eau :

```bash
python scripts/replay.py --output /tmp/live.json --limit 500 --rate 5
sudo tee -a /var/log/ids-demo/alerts.json < /tmp/live.json > /dev/null
```

## 8. Si ça bloque

| Problème | Cause probable | Solution |
|---|---|---|
| `externally-managed-environment` | pip hors venv | `source .venv/bin/activate` |
| Erreur au chargement du modèle | Mauvaise version de scikit-learn | `pip install scikit-learn==1.6.1` |
| `FileNotFoundError: models/...` | Mauvais dossier | `cd` dans `ids-wazuh-demo` |
| Wazuh lent ou qui ne démarre pas | RAM insuffisante | Voir étape 5 : utiliser une VM avec 8 Go |
| `wazuh-analysisd -t` renvoie une erreur | XML mal collé dans `ossec.conf` | Vérifier que le bloc est avant `</ossec_config>` |
| Aucune alerte dans le tableau de bord | Fichier absent ou manager non redémarré | Vérifier `/var/log/ids-demo/alerts.json`, relancer le manager |
| Règle non reconnue par `wazuh-logtest` | Règles non chargées | Vérifier le chemin et le propriétaire (étape 6) |

## 9. Avant un test sur un réseau réel

Autorisation écrite du responsable du réseau, mode observation uniquement, durée de conservation
limitée des journaux (les adresses IP sont des données personnelles).
