# Laboratoire : détecter des attaques connues dans du trafic HTTPS

But : enregistrer du trafic normal et quatre attaques connues dans un laboratoire isolé,
extraire les champs TLS avec Zeek, entraîner le modèle, puis montrer les alertes dans Wazuh.

**État de la validation.** Les scripts ont été testés sur des journaux Zeek synthétiques et sur
la boucle locale. Ils n'ont pas encore tourné avec Docker, Zeek et Wazuh. Ce guide sert à
faire ce premier passage ; envoie-moi toute erreur (photo ou texte) et je corrige.

**Sécurité.** Tout reste dans Docker, sur le réseau 172.28.0.0/24 de ta machine. Les scripts
d'attaque refusent toute autre cible. Ne les dirige jamais vers l'école ou une entreprise.

Chaque commande se tape seule, sans commentaire. Tu es root : `~` vaut `/root`, on utilise
donc des chemins complets.

## 1. Installer la mise à jour

```bash
unzip -o /home/fatoumata/Downloads/maj-lab-tls.zip -d /home/fatoumata/Downloads/ids-wazuh-demo
```
```bash
cd /home/fatoumata/Downloads/ids-wazuh-demo/lab
```
```bash
chmod +x make_certs.sh run_lab.sh zeek_pcap.sh attacks.py benign.py servers.py labclient.py
```
```bash
cd /home/fatoumata/Downloads/ids-wazuh-demo
```
```bash
source .venv/bin/activate
```
```bash
python -m pytest tests -q
```

Résultat attendu : `11 passed`.

## 2. Démarrer le laboratoire

```bash
cd /home/fatoumata/Downloads/ids-wazuh-demo/lab
```
```bash
./make_certs.sh
```
```bash
docker compose up -d
```
```bash
docker compose ps
```

Quatre conteneurs doivent être « running » : victim, c2, benign, attacker. Vérifie que
l'interface réseau du laboratoire existe :

```bash
ip -br a show idslab0
```

Test rapide du trafic normal (10 secondes) :

```bash
docker compose exec -T benign python /lab/benign.py --duration 10
```

Résultat attendu : une ligne `{"role": "benign", "requests": ..., "errors": 0}`.

## 3. Enregistrer trois captures (environ 5 minutes chacune)

Chaque capture contient du trafic normal en continu, puis une balise C2, une rafale TLS, une
force brute et un balayage de ports. Les trois profils changent les paramètres (rythme,
débit, nom de serveur) pour que le modèle soit toujours testé sur des paramètres qu'il n'a
pas vus. Laisse chaque commande finir avant de lancer la suivante.

```bash
./run_lab.sh train_a A
```
```bash
./run_lab.sh train_b B
```
```bash
./run_lab.sh train_c C
```

Chaque commande se termine par « capture terminée ».

## 4. Faire analyser les captures par Zeek

```bash
./zeek_pcap.sh train_a
```
```bash
./zeek_pcap.sh train_b
```
```bash
./zeek_pcap.sh train_c
```

Chaque dossier doit contenir `conn.log` **et** `ssl.log` :

```bash
ls /home/fatoumata/Downloads/ids-wazuh-demo/lab/captures/zeek/train_a
```

## 5. Construire le jeu de données et entraîner

```bash
cd /home/fatoumata/Downloads/ids-wazuh-demo
```
```bash
python scripts/build_tls_dataset.py --names train_a train_b train_c
```
```bash
python scripts/train_tls.py
```

L'entraînement prend quelques minutes. Il écrit `models/tls_rf.joblib` et
`results/LAB_TLS.md` : précision, rappel et faux positifs de chaque jeu de variables, rappel
par attaque, et taux de fausses alertes sur ta navigation réelle (`/root/zeek-logs`). Ouvre
le rapport et envoie-le moi :

```bash
cat results/LAB_TLS.md
```

### 5 bis. Apprendre ce qu'est du trafic normal réel (indispensable)

Avec le trafic normal du laboratoire seul, le Random Forest signalait à tort 67 % des
connexions réelles (188 sur 279). Il faut lui montrer du vrai trafic normal. Enregistre deux
sessions de navigation sur ta machine (remplace `wlan0` par ton interface, `ip -br a`) :

```bash
timeout 300 tcpdump -i wlan0 -w lab/captures/real_1.pcap
```
```bash
timeout 600 tcpdump -i wlan0 -w lab/captures/real_2.pcap
```

Fais-les lire par Zeek (depuis le dossier `lab`) :

```bash
./zeek_pcap.sh real_1
```
```bash
./zeek_pcap.sh real_2
```

Puis réentraîne, en testant sur une troisième navigation (`/root/zeek-logs`) que le modèle n'a
jamais vue :

```bash
python scripts/train_tls.py --real-train lab/captures/zeek/real_1 lab/captures/zeek/real_2 --real-benign /root/zeek-logs
```

Ces captures contiennent les noms des sites visités : elles restent sur ta machine
(`lab/captures/` n'est pas publié). Évite les comptes privés pendant l'enregistrement.

## 6. Ajouter les règles à Wazuh

```bash
docker cp /home/fatoumata/Downloads/ids-wazuh-demo/wazuh/ids_demo_tls_rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/ids_demo_tls_rules.xml
```
```bash
docker exec single-node-wazuh.manager-1 chown wazuh:wazuh /var/ossec/etc/rules/ids_demo_tls_rules.xml
```
```bash
docker restart single-node-wazuh.manager-1
```

Attends environ une minute, puis teste une règle (comme pour la règle 100102) :

```bash
docker exec -it single-node-wazuh.manager-1 /var/ossec/bin/wazuh-logtest
```

Colle cette ligne puis Entrée :

```json
{"ids":{"model":"tls-rules","detector":"rule","reason":"tls_beacon","severity":"HIGH","verdict":"MALICIOUS","src_ip":"172.28.0.50","dst_ip":"172.28.0.20","dst_port":"443"},"timestamp":"2026-12-31T00:00:00+00:00"}
```

Attendu : `Rule id: '100120'`, niveau 10. Les autres lignes à tester : remplace `tls_beacon`
par `tls_burst` (règle 100121), par `port_scan` (100122). Pour le modèle, colle :

```json
{"ids":{"model":"tls-rf","detector":"model","reason":"ml_score","severity":"HIGH","score":0.95,"verdict":"MALICIOUS","src_ip":"172.28.0.50","dst_ip":"172.28.0.10","dst_port":"443"},"timestamp":"2026-12-31T00:00:00+00:00"}
```

Attendu : règle 100112, niveau 10. Quitte avec Ctrl+C.

Si les règles de la première démo ont disparu (après un `docker compose down`), refais
d'abord les étapes de [GUIDE_WAZUH_DOCKER.md](GUIDE_WAZUH_DOCKER.md).

## 7. La démo en direct (quatre onglets de terminal)

Zeek tamponne ses journaux : les alertes peuvent arriver avec quelques secondes de retard.

**Onglet 1 : Zeek en direct sur le laboratoire**

```bash
mkdir -p /root/zeek-live
```
```bash
chmod 777 /root/zeek-live
```
```bash
docker run -d --rm --name zeek-live --network host --cap-add=NET_RAW --cap-add=NET_ADMIN -v /root/zeek-live:/data -w /data zeek/zeek zeek -i idslab0 LogAscii::use_json=T
```

**Onglet 2 : la détection** (laisse-la tourner)

```bash
cd /home/fatoumata/Downloads/ids-wazuh-demo
```
```bash
source .venv/bin/activate
```
```bash
python scripts/live_tls.py --conn /root/zeek-live/conn.log --ssl /root/zeek-live/ssl.log --output /tmp/live_tls.json
```

**Onglet 3 : envoi des alertes à Wazuh** (laisse-le tourner ; il attend et ne rend pas la main)

```bash
tail -n 0 -F /tmp/live_tls.json | docker exec -i single-node-wazuh.manager-1 sh -c 'cat >> /var/log/ids-demo/alerts.json'
```

**Onglet 4 : les scènes**

```bash
cd /home/fatoumata/Downloads/ids-wazuh-demo/lab
```

Scène 1, trafic normal (2 minutes) : peu ou pas d'alertes.

```bash
docker compose exec -T benign python /lab/benign.py --duration 120
```

Scène 2, balise C2 en HTTPS (1 minute) :

```bash
docker compose exec -T attacker python /lab/attacks.py beacon --host 172.28.0.20 --duration 60 --interval 6 --jitter 0.15 --sni cdn.update-check.example
```

Scène 3, rafale de connexions TLS (15 secondes) :

```bash
docker compose exec -T attacker python /lab/attacks.py flood --host 172.28.0.10 --duration 15 --rate 150 --workers 8
```

Scène 4, force brute sur la page de connexion (30 secondes) :

```bash
docker compose exec -T attacker python /lab/attacks.py bruteforce --host 172.28.0.10 --duration 30 --rate 12 --workers 4
```

Scène 5, balayage de ports :

```bash
docker compose exec -T attacker python /lab/attacks.py scan --host 172.28.0.10 --ports 1024 --workers 64
```

Dans le tableau de bord Wazuh (`https://localhost`), Threat Hunting, onglet Events, requête :
`rule.groups: ids_demo_tls`.

## 8. Tout arrêter

```bash
docker rm -f zeek-live
```
```bash
cd /home/fatoumata/Downloads/ids-wazuh-demo/lab
```
```bash
docker compose down
```

## Dépannage

| Symptôme | Cause probable | Action |
|---|---|---|
| `ip -br a show idslab0` ne trouve rien | laboratoire non démarré | `docker compose up -d` dans `lab/` |
| `run_lab.sh` : tcpdump introuvable | outil absent | envoie-moi le message |
| pas de `ssl.log` après Zeek | aucune connexion TLS dans la capture | vérifie `docker compose ps` et le test du trafic normal |
| `live_tls.py` n'affiche rien | Zeek n'a pas encore écrit les journaux | génère du trafic, attends 30 s |
| pas d'alerte dans Wazuh | l'onglet 3 est arrêté ou le manager redémarre | relance l'onglet 3 ; vérifie le compteur de `rule.groups: ids_demo_tls` |
| `train_tls.py` : « au moins deux captures » | une seule capture construite | refais l'étape 5 avec les trois noms |

## Limites à connaître

- Les attaques sont des scripts écrits pour ce laboratoire. Le modèle apprend ces scripts :
  c'est une démonstration, pas la preuve qu'il reconnaîtrait un malware réel.
- Le trafic normal du laboratoire est simple. Le taux de fausses alertes réel se lit dans la
  section « Trafic normal réel » du rapport (ta navigation).
- En TLS 1.3 le certificat est chiffré : on n'utilise que la version, la suite de chiffrement,
  la courbe, le SNI, la reprise de session et l'ALPN.
- Une balise plus lente qu'environ une minute n'est pas vue par la fenêtre de 120 secondes.
- La prochaine étape de preuve : tester sur une capture publique de malware en TLS que le
  modèle n'a jamais vue.
